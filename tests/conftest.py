import shutil

import pytest


@pytest.fixture
def strict_rmtree(monkeypatch):
    """A limpeza nunca derruba o passo: rmtree sem `ignore_errors=True` falha em qualquer chamada (menos nas internas do tempfile)."""
    real = shutil.rmtree

    def rmtree(path, ignore_errors=False, **kw):
        if not ignore_errors and not kw:
            raise OSError(f"limpeza sem ignore_errors: {path}")
        real(path, ignore_errors=ignore_errors, **kw)
    monkeypatch.setattr(shutil, "rmtree", rmtree)
