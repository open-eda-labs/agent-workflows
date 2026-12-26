"""Passo collect do CI fixer (ADR-0023, sem modelo): relê pela API a execução que falhou e baixa o fim do log dos jobs que falharam.

Uso: GITHUB_TOKEN=<token só de leitura> python -m steps.ci.collect [/work]
Entrada: /work/event.json (`ci.failed`). Saída: /work/ci/collect.json e /work/ci/logs/<job_id>.log.
O log é texto não confiável: vai ao modelo só como dado, num passo sem credencial do GitHub (ci-fixer.md).
Travas do ci-fixer.md, em código: repositório fora da lista, branch do próprio agente, fork e execução que não falhou param aqui
com `{"skip": <motivo>}`. O commit vem da API, não do evento: evento que diverge da API é recusado.
"""

import json
import os
import pathlib
import sys
import urllib.request

from steps.common import die, validate

API = "https://api.github.com"
TYPE = "io.github.open-eda-labs.ci.failed"
# shortcut: só os serviços Go (passo 2 do ci-fixer.md); Rust e Python entram com o pacote deles no reproduce
PACKS = {"open-eda-labs/pay-command-ms": "go", "open-eda-labs/pay-spi-sim": "go"}
AGENT_BRANCHES = ("ci-fix/", "vuln-fix/")  # sem laço: o agente não corrige a própria falha
TAIL = 200  # linhas finais de cada log: o erro do `go test` fica no fim, e o modelo não precisa do log inteiro
TIMEOUT_S = 30  # prazo por chamada; sem retentativa: o retry é o do passo no Argo


def get(path):
    req = urllib.request.Request(API + path, headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    # O log responde com redirect para uma URL assinada em outro host: o token não segue o redirect.
    req.add_unredirected_header("Authorization", f"Bearer {os.environ['GITHUB_TOKEN']}")
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
        return resp.read()


def collect(event, get=get):
    """(collect.json, {job_id: fim do log}) de um evento `ci.failed`."""
    if event.get("type") != TYPE:
        die(f"evento não é {TYPE}: {event.get('type')}")
    validate(event, "alert-event")
    d = event["data"]
    repo = d["repository"]
    if repo not in PACKS:
        return {"skip": "repositório fora da lista"}, {}
    if d["head_branch"].startswith(AGENT_BRANCHES):
        return {"skip": "branch do agente"}, {}
    attempt = f"/repos/{repo}/actions/runs/{d['run_id']}/attempts/{d['run_attempt']}"
    run = json.loads(get(attempt))
    if run["head_repository"]["full_name"] != repo:
        return {"skip": "fork"}, {}
    if run["head_sha"] != d["head_sha"]:
        die(f"commit do evento ({d['head_sha']}) difere do da API ({run['head_sha']})")
    if run["conclusion"] != "failure":
        return {"skip": "execução não falhou"}, {}
    # shortcut: uma página de 100 jobs basta para os CIs da org; paginar se um workflow passar disso
    jobs = [j for j in json.loads(get(f"{attempt}/jobs?per_page=100"))["jobs"] if j["conclusion"] == "failure"]
    logs = {j["id"]: "\n".join(get(f"/repos/{repo}/actions/jobs/{j['id']}/logs").decode("utf-8", "replace").splitlines()[-TAIL:]) + "\n"
            for j in jobs}
    out = {"pack": PACKS[repo], "repository": repo, "head_sha": run["head_sha"], "head_branch": d["head_branch"],
           "jobs": [{"id": j["id"], "name": j["name"], "failed_steps": [s["name"] for s in j["steps"] if s["conclusion"] == "failure"]}
                    for j in jobs]}
    return out, logs


def main(work="/work"):
    work = pathlib.Path(work)
    out, logs = collect(json.loads((work / "event.json").read_text(encoding="utf-8")), get)
    (work / "ci").mkdir(exist_ok=True)
    if logs:
        (work / "ci" / "logs").mkdir(exist_ok=True)
    for job, text in logs.items():
        (work / "ci" / "logs" / f"{job}.log").write_text(text, encoding="utf-8")
    (work / "ci" / "collect.json").write_text(json.dumps(out), encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:])
