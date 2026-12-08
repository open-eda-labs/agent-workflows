"""Passo collect: evidência por `(collector, query_id)` das consultas fixas da regra do alerta (D-06).

Lê /work/event.json e grava /work/evidence.json: `{"evidence": [...]}` ou, se a regra não tem consultas no
registro (ou o coletor falha), `{"failure": "collector_error"}` para o passo triage emitir `failed`.
`Collector` tem um método; o de fixtures (YAML por rule_id, em steps/triage/fixtures/) é a única implementação
até o cluster ter as fontes reais (ADR-0013).
"""

import pathlib
from typing import Protocol

import yaml
from triage_eval import Evidence, QueryRegistry

from steps.triage.io import read_json, work_dir, write_json

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
NO_RESULTS = "sem resultados no intervalo"


class Collector(Protocol):
    def collect(self, rule_id: str, collector: str, query_id: str) -> Evidence: ...


class FixtureCollector:
    """Fixture `<rule_id>.yaml`: `{collector: {query_id: texto}}`. Consulta ausente no arquivo = sem resultados; arquivo ausente = erro."""

    def __init__(self, directory=FIXTURES):
        self.directory = pathlib.Path(directory)

    def collect(self, rule_id, collector, query_id):
        values = yaml.safe_load((self.directory / f"{rule_id}.yaml").read_text(encoding="utf-8")) or {}
        return Evidence(collector=collector, query_id=query_id, value=values.get(collector, {}).get(query_id, NO_RESULTS))


def gather(rule_id, registry, collector):
    """A evidência da regra, ou o marcador de falha."""
    try:
        queries = registry.queries_for(rule_id)
        return {"evidence": [collector.collect(rule_id, c, q).model_dump() for c, q in queries]}
    except (KeyError, OSError):
        return {"failure": "collector_error"}


def main(work=None, collector=None, registry=None):
    work = work or work_dir()
    event = read_json(work, "event.json")
    out = gather(event["data"].get("rule_id"), registry or QueryRegistry.load_default(), collector or FixtureCollector())
    write_json(work, "evidence.json", out)


if __name__ == "__main__":
    main()
