"""Passo reproduce do CI fixer (ADR-0023, sem modelo e sem credencial): roda o comando do pacote no commit do evento.

Uso: python -m steps.ci.reproduce [/work]
Entrada: /work/ci/collect.json e /work/ci/logs/ (do collect). Clona o repositório público em /work/repo, no commit do evento.
Saída: /work/ci/reproduce.json e /work/ci/reproduce.log (saída do comando). `outcome`:
  - `same`: falhou aqui com ao menos uma das falhas do CI. Segue para o fix.
  - `passed`: passou aqui. Instabilidade ou problema do GitHub: o notify avisa e para.
  - `different`: falhou aqui por outro motivo (ou estourou o prazo). Vai para uma pessoa, sem fix.
Banco e NATS dos testes vêm por DATABASE_URL e NATS_URL (sidecars do Argo): o pod não tem Docker para o Testcontainers.
"""

import json
import pathlib
import re
import subprocess
import sys

# O mesmo comando do workflow reutilizável da org (.github/.github/workflows/go.yml).
COMMANDS = {"go": ["go", "test", "-race", "./..."]}
TIMEOUT_S = 900  # o mesmo timeout-minutes: 15 do go.yml
GO_FAILURES = (
    (re.compile(r"--- FAIL: (\S+)"), "test:{}"),
    (re.compile(r"FAIL\s+(\S+)\s+\[(?:build|setup) failed\]"), "build:{}"),
    (re.compile(r"WARNING: DATA (RACE)"), "race"),
)
PATTERNS = {"go": GO_FAILURES}


def failures(pack, text):
    """Falhas nomeadas no texto: teste, pacote que não compila, corrida de dados."""
    return {fmt.format(m) for rx, fmt in PATTERNS[pack] for m in rx.findall(text)}


def outcome(ci, code, local):
    if code == 0:
        return "passed"
    return "same" if ci & local else "different"


def checkout(url, sha, dest):
    """Clone raso só do commit do evento (o GitHub aceita fetch por SHA)."""
    dest.mkdir()
    for args in (["init", "-q"], ["fetch", "-q", "--depth", "1", url, sha], ["checkout", "-q", "FETCH_HEAD"]):
        subprocess.run(["git", *args], cwd=dest, check=True, capture_output=True, timeout=300)


def run_pack(pack, repo):
    return subprocess.run(COMMANDS[pack], cwd=repo, capture_output=True, text=True, timeout=TIMEOUT_S)


def main(work="/work", url=None):
    ci = pathlib.Path(work) / "ci"
    collected = json.loads((ci / "collect.json").read_text(encoding="utf-8"))
    if "skip" in collected:
        (ci / "reproduce.json").write_text(json.dumps(collected), encoding="utf-8")
        return
    pack = collected["pack"]
    repo = pathlib.Path(work) / "repo"
    checkout(url or f"https://github.com/{collected['repository']}.git", collected["head_sha"], repo)
    ci_failures = set().union(*(failures(pack, p.read_text(encoding="utf-8")) for p in sorted((ci / "logs").glob("*.log"))))
    try:
        r = run_pack(pack, repo)
        code, text = r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired as e:
        # No prazo estourado a saída parcial vem em bytes (ou None), mesmo com text=True.
        code, text = None, (e.output or b"").decode("utf-8", "replace")
    local = failures(pack, text)
    (ci / "reproduce.log").write_text(text, encoding="utf-8")
    out = {"outcome": "different" if code is None else outcome(ci_failures, code, local), "command": COMMANDS[pack], "exit_code": code,
           "ci_failures": sorted(ci_failures), "local_failures": sorted(local)}
    (ci / "reproduce.json").write_text(json.dumps(out), encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:])
