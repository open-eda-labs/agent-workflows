"""Passo triage: chama `triage_eval.triage`, o código medido no replay (ADR-0013), e grava /work/recommendation.json.

Uso: BASE_URL=<API do modelo> MODEL=<nome lógico> TRIAGE_EVAL_API_KEY=<segredo> python -m steps.triage.triage
RESPONSE_FORMAT (json_object por padrão; json_schema para Ollama) e NO_THINK=1 são opcionais.
Falha do modelo ou do coletor também é saída normal: a recommendation sai `failed` e o publish avisa o humano.
Grava também /work/context.json com o hash do contexto enviado ao modelo (auditoria; sem o contexto em si).
"""

import importlib.metadata
import os
import typing

from triage_eval import PROMPT_VERSION, Client, Endpoint, Evidence, QueryRegistry, ResponseFormat, load_default_prompt, triage
from triage_eval.context import build_messages

from steps.common import SCHEMA_VERSION, die, validate
from steps.triage.io import digest, read_json, work_dir, write_json

COLLECTOR_TEXT = "Evidência indisponível para esta regra; seguir o runbook manual"


def collector_failed(event, model):
    """Recommendation `failed`/`collector_error`, com os mesmos campos do `_failed` do triage-eval."""
    return validate(
        {
            "kind": "triage",
            "trace_id": event["traceparent"].split("-")[1],
            "event": {"source": event["source"], "id": event["id"]},
            "versions": {"schema": SCHEMA_VERSION, "prompt": PROMPT_VERSION, "model": model},
            "status": "failed",
            "failure_reason": "collector_error",
            "hypotheses": [],
            "not_enough_evidence": False,
            "suggested_action": {"type": "escalate", "text": COLLECTOR_TEXT},
        },
        "recommendation",
    )


def decide(event, collected, client, model, no_think, response_format):
    """(recommendation, hash do contexto enviado ou None se o modelo não foi chamado)."""
    if "failure" in collected:
        return collector_failed(event, model), None
    prompt, registry = load_default_prompt(), QueryRegistry.load_default()
    evidence = [Evidence(**e) for e in collected["evidence"]]
    # As mesmas causas que `triage()` manda: o hash é do contexto que o modelo recebe.
    causes = registry.causes_for(event["data"]["rule_id"], evidence)
    context = digest(build_messages(event, evidence, prompt, no_think, causes))
    result = triage(event, evidence, client, registry, prompt, model=model, no_think=no_think, response_format=response_format)
    return result.recommendation, context


def main(work=None, transport=None):
    work = work or work_dir()
    model, fmt = os.environ["MODEL"], os.environ.get("RESPONSE_FORMAT", "json_object")
    if fmt not in typing.get_args(ResponseFormat):
        die(f"RESPONSE_FORMAT inválido: {fmt}")
    with Client(Endpoint.from_env(os.environ["BASE_URL"], model), transport=transport) as client:
        doc, context = decide(read_json(work, "event.json"), read_json(work, "evidence.json"), client, model, os.environ.get("NO_THINK") == "1", fmt)
    write_json(work, "recommendation.json", doc)
    write_json(work, "context.json", {"context_sha256": context, "triage_eval": importlib.metadata.version("triage-eval")})


if __name__ == "__main__":
    main()
