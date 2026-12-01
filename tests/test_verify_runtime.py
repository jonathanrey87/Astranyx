import importlib.util
import py_compile
from pathlib import Path
from zipfile import ZipFile

import pytest


@pytest.fixture
def verifier():
    path = Path(__file__).resolve().parents[1] / ".github/scripts/verify_runtime.py"
    spec = importlib.util.spec_from_file_location("verify_runtime", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.verify_runtime


def test_verified_source_and_rejected_bytecode(tmp_path, verifier):
    site = tmp_path / "site"
    package = site / "astranyx"
    package.mkdir(parents=True)
    source = package / "__init__.py"
    original = "VALUE = 1\n"
    source.write_text(original, encoding="utf-8")
    wheel = tmp_path / "test.whl"
    with ZipFile(wheel, "w") as archive:
        archive.writestr("astranyx/__init__.py", source.read_bytes())

    assert verifier(wheel, site) == 1
    source.write_text("VALUE = 2\n", encoding="utf-8")
    py_compile.compile(
        str(source),
        doraise=True,
        invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,
    )
    source.write_text(original, encoding="utf-8")
    with pytest.raises(ValueError, match="Unverified executable bytecode"):
        verifier(wheel, site)
