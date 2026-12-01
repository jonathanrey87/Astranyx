import os
import subprocess

import pytest

from astranyx.evidence.safe_reader import read_bounded

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows only")


def test_native_volume_nested_read(tmp_path):
    nested = tmp_path / "first" / "second"
    nested.mkdir(parents=True)
    (nested / "proof.txt").write_bytes(b"verified")

    assert read_bounded(tmp_path, "first/second/proof.txt", 1024) == b"verified"


def test_rejects_alternate_data_stream(tmp_path):
    original = tmp_path / "proof.txt"
    original.write_bytes(b"public")

    stream = tmp_path / "proof.txt:hidden"
    stream.write_bytes(b"private")

    with pytest.raises(OSError):
        read_bounded(tmp_path, "proof.txt:hidden", 1024)


def test_rejects_missing_root(tmp_path):
    with pytest.raises(OSError):
        read_bounded(tmp_path / "missing", "proof.txt", 1024)


def test_rejects_missing_intermediate_directory(tmp_path):
    with pytest.raises(OSError):
        read_bounded(tmp_path, "missing/proof.txt", 1024)


def test_rejects_unsupported_device_mapping(tmp_path, monkeypatch):
    from astranyx.evidence import windows_reader as reader

    def fake_query(drive, buffer, length):
        buffer.value = r"\Device\Mup"
        return len(buffer.value) + 1

    def unexpected_open(*args):
        pytest.fail("Unsupported device must not be opened")

    monkeypatch.setattr(reader._kernel32, "QueryDosDeviceW", fake_query)
    monkeypatch.setattr(reader, "_open_nt", unexpected_open)

    with pytest.raises(OSError, match="unsupported Windows volume"):
        read_bounded(tmp_path, "proof.txt", 1024)


def test_closes_handles_after_failed_traversal(tmp_path, monkeypatch):
    from astranyx.evidence import windows_reader as reader

    opened = []
    closed = []
    original_open = reader._open_nt
    original_close = reader._CloseHandle

    def tracked_open(*args):
        handle = original_open(*args)
        opened.append(handle.value)
        return handle

    def tracked_close(handle):
        closed.append(handle.value)
        return original_close(handle)

    monkeypatch.setattr(reader, "_open_nt", tracked_open)
    monkeypatch.setattr(reader, "_CloseHandle", tracked_close)

    with pytest.raises(OSError):
        read_bounded(tmp_path, "missing/proof.txt", 1024)

    assert opened
    assert closed == list(reversed(opened))


def test_directory_open_does_not_request_list_access(tmp_path, monkeypatch):
    from astranyx.evidence import windows_reader as reader

    requested = []
    original = reader._NtCreateFile

    def tracked_open(*args):
        requested.append((args[1], args[8]))
        return original(*args)

    monkeypatch.setattr(reader, "_NtCreateFile", tracked_open)
    (tmp_path / "proof.txt").write_bytes(b"verified")

    assert read_bounded(tmp_path, "proof.txt", 1024) == b"verified"
    directories = [
        access for access, options in requested if options & reader.FILE_DIRECTORY_FILE
    ]
    assert directories
    assert all(
        access == reader.FILE_READ_ATTRIBUTES | reader.SYNCHRONIZE
        for access in directories
    )


def test_native_directory_without_listing_permission(tmp_path):
    import csv

    ancestor = tmp_path / "restricted"
    root = ancestor / "evidence"
    root.mkdir(parents=True)
    (root / "proof.txt").write_bytes(b"verified")

    identity = subprocess.check_output(
        ["whoami", "/user", "/fo", "csv", "/nh"], text=True
    )
    sid = next(csv.reader(identity.splitlines()))[1]
    trustee = f"*{sid}"

    # Apply a non-inheriting deny ACE only to this disposable ancestor.
    # RD maps to FILE_LIST_DIRECTORY for directories.
    subprocess.run(
        ["icacls", str(ancestor), "/deny", f"{trustee}:(RD)"],
        check=True,
        capture_output=True,
    )
    try:
        with pytest.raises(PermissionError):
            os.listdir(ancestor)

        assert read_bounded(root, "proof.txt", 1024) == b"verified"
    finally:
        subprocess.run(
            ["icacls", str(ancestor), "/remove:d", trustee],
            check=True,
            capture_output=True,
        )

    assert "evidence" in os.listdir(ancestor)
