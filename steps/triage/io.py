"""Arquivos de troca entre os passos da triagem (volume /work) e o hash canônico da auditoria (D-12)."""

import hashlib
import json
import os
import pathlib


def work_dir():
    return pathlib.Path(os.environ.get("WORK_DIR", "/work"))


def read_json(work, name):
    return json.loads((pathlib.Path(work) / name).read_text(encoding="utf-8"))


def write_json(work, name, doc):
    """Regrava o arquivo inteiro: reexecutar o passo (retry do Argo) dá o mesmo resultado."""
    (pathlib.Path(work) / name).write_text(json.dumps(doc), encoding="utf-8")


def digest(doc):
    """sha256 do JSON canônico (chaves ordenadas, sem espaços)."""
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
