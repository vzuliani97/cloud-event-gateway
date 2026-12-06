import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import package  # noqa: E402


def test_package_is_reproducible(tmp_path):
    a = package.build(tmp_path / "a.zip")
    b = package.build(tmp_path / "b.zip")
    assert a == b


def test_package_contains_only_the_handler_code(tmp_path):
    package.build(tmp_path / "p.zip")
    names = zipfile.ZipFile(tmp_path / "p.zip").namelist()
    assert "gateway/api.py" in names and "gateway/worker.py" in names
    assert all(n.startswith("gateway/") and n.endswith(".py") for n in names)
