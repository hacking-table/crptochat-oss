"""A distribuição e o binário devem anunciar a mesma versão."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("check_version", ROOT / "packaging" / "check_version.py")
check_version = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_version)


GOOD = '[project]\ndynamic = ["version"]\n[tool.setuptools.dynamic]\nversion = {attr = "crptochat.__version__"}\n'


def test_metadata_comes_from_init():
    assert check_version.check_metadata('__version__ = "1.21.0"', GOOD) is None
    assert "estática" in check_version.check_metadata(
        'version = "1.0.0"', '[project]\nversion = "1.0.0"\n')
    assert "estática" in check_version.check_metadata(
        '__version__ = "1.21.0"', '[project]\nversion = "1.21.0"\n')
    assert "não lê" in check_version.check_metadata(
        '__version__ = "1.21.0"', '[project]\nname = "crptochat"\n')


def test_real_pyproject_uses_dynamic_version():
    problem = check_version.check_metadata(
        (ROOT / "crptochat" / "__init__.py").read_text(),
        (ROOT / "pyproject.toml").read_text())
    assert problem is None
