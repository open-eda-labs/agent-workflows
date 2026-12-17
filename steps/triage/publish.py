"""Passo publish: valida a recommendation, posta no Slack (D-41) e imprime a auditoria (D-12).

Uso: SLACK_WEBHOOK_URL=<segredo> python -m steps.triage.publish
DRY_RUN=1 só imprime a requisição. A última linha do stdout é a auditoria, um JSON por execução: `trace_id`, `event_id`,
sha256 do contexto enviado ao modelo e da recommendation, versões e `publish` (`ok`, `dry_run` ou `publish_failed`).
Falha no POST derruba o passo (o Argo mostra) depois de registrar `publish_failed`. Reexecutar repete a linha com o mesmo trace_id.
O texto sai só de campos já validados pelo contrato (uma linha, sem URL, sem `<` ou `>`) e de referências estruturadas; nenhum link vem do modelo.
"""

import json
import os

from steps.common import die, post, validate
from steps.triage.io import digest, read_json, work_dir


def message(rec):
    lines = [f"Triagem do alerta {rec['event']['id']}: {rec['status']}" + (f" ({rec['failure_reason']})" if "failure_reason" in rec else "")]
    for i, h in enumerate(rec["hypotheses"], 1):
        refs = ", ".join(f"{e['collector']}/{e['query_id']}" for e in h["evidence"])
        lines.append(f"{i}. {h['cause']} (confiança {h['confidence']}; evidência: {refs})")
    if rec["not_enough_evidence"]:
        lines.append("Evidência insuficiente para sustentar uma hipótese.")
    lines += [f"Ação sugerida ({rec['suggested_action']['type']}): {rec['suggested_action']['text']}", f"trace_id: {rec['trace_id']}"]
    return {"text": "\n".join(lines), "mrkdwn": False, "unfurl_links": False, "unfurl_media": False}


def audit(rec, ctx, outcome):
    return {
        "trace_id": rec["trace_id"],
        "event_id": rec["event"]["id"],
        "context_sha256": ctx["context_sha256"],
        "recommendation_sha256": digest(rec),
        "versions": {**rec["versions"], "triage_eval": ctx["triage_eval"]},
        "publish": outcome,
    }


def main(work=None):
    work = work or work_dir()
    try:
        rec = validate(read_json(work, "recommendation.json"), "recommendation")
    except ValueError as e:
        die(f"publish: {e}")
    ctx = read_json(work, "context.json")
    try:
        post(os.environ.get("SLACK_WEBHOOK_URL", ""), message(rec), shown="$SLACK_WEBHOOK_URL")
    except (OSError, ValueError) as e:  # URLError e HTTPError são OSError; URL vazia é ValueError
        print(json.dumps(audit(rec, ctx, "publish_failed"), sort_keys=True))
        die(f"publish: POST no Slack falhou: {type(e).__name__}")
    print(json.dumps(audit(rec, ctx, "dry_run" if os.environ.get("DRY_RUN") == "1" else "ok"), sort_keys=True))


if __name__ == "__main__":
    main()
