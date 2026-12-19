"""Passo collect: evidência das consultas do alerta, escolhidas pelo `triage_eval` (D-06, agentes.md).

Lê /work/event.json e grava /work/evidence.json: `{"evidence": [...]}` ou, se a regra não tem consultas no
registro (ou um backend falha), `{"failure": "collector_error"}` para o passo triage emitir `failed`.
As consultas vêm de `QueryRegistry.plan`: as da regra mais as dos pacotes que casam com o sintoma ou com os
atributos do OpenTelemetry que o Prometheus mostra para o serviço. Consulta com `expr` e backend configurado
(PROMETHEUS_URL, LOKI_URL, JAEGER_URL) vai à API HTTP dele; as outras vão às fixtures YAML por rule_id.
Sem nenhuma URL, é o coletor de fixtures de antes (ADR-0013).
"""

import os
import pathlib

import httpx
import yaml
from triage_eval import Evidence, QueryRegistry

from steps.triage.io import read_json, work_dir, write_json

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
NO_RESULTS = "sem resultados no intervalo"
ENV = {"prometheus": "PROMETHEUS_URL", "loki": "LOKI_URL", "jaeger": "JAEGER_URL"}
PATHS = {"prometheus": "/api/v1/query", "loki": "/loki/api/v1/query"}
TIMEOUT_S = 10.0  # prazo por consulta; sem retentativa: o retry é o do passo no Argo
TOP = 3  # linhas por evidência: o modelo precisa do pior caso, não da série inteira
MAX_VALUE = 200
LOOKBACK = "15m"  # a mesma janela das consultas do registro
# Atributos OTel que escolhem pacote. No Prometheus o service.name vira `job` e o ponto vira `_`.
DISCOVERY = {
    "db.system.name": ("db_system_name", 'count by (db_system_name) (db_client_operation_duration_seconds_count{job="$service"})'),
    "messaging.system": ("messaging_system", 'count by (messaging_system) ({__name__=~"messaging_client_.+", job="$service"})'),
}


class FixtureCollector:
    """Fixture `<rule_id>.yaml`: `{collector: {query_id: texto}}`. Consulta ausente no arquivo = sem resultados; arquivo ausente = erro."""

    def __init__(self, directory=FIXTURES):
        self.directory = pathlib.Path(directory)

    def collect(self, rule_id, collector, query_id):
        values = yaml.safe_load((self.directory / f"{rule_id}.yaml").read_text(encoding="utf-8")) or {}
        return Evidence(collector=collector, query_id=query_id, value=values.get(collector, {}).get(query_id, NO_RESULTS))


def _short(parts):
    return "; ".join(parts[:TOP])[:MAX_VALUE] or NO_RESULTS


def _vector(doc):
    """Vetor instantâneo do Prometheus ou do Loki: maiores valores primeiro, `rótulo=valor: número`."""
    if doc.get("status") != "success":
        raise ValueError("consulta recusada pelo backend")
    rows = sorted(doc["data"]["result"], key=lambda r: float(r["value"][1]), reverse=True)
    parts = []
    for r in rows:
        labels = ",".join(f"{k}={v}" for k, v in sorted(r["metric"].items()))
        number = format(float(r["value"][1]), ".4g")
        parts.append(f"{labels}: {number}" if labels else number)
    return _short(parts)


def _spans(doc):
    """Traces do Jaeger: a maior duração por operação, em ms."""
    spans = sorted((s for trace in doc["data"] for s in trace["spans"]), key=lambda s: s["duration"])
    worst = {s["operationName"]: s["duration"] for s in spans}  # em ordem crescente, fica a maior
    ranked = sorted(worst.items(), key=lambda kv: kv[1], reverse=True)
    return _short([f"{op}: {us // 1000} ms" for op, us in ranked])


class Backends:
    """Prometheus, Loki e Jaeger pelas APIs HTTP; o resto cai nas fixtures."""

    def __init__(self, urls, http, fixtures=None):
        self.urls, self.http = urls, http
        self.fixtures = fixtures or FixtureCollector()

    def _get(self, collector, path, params):
        response = self.http.get(self.urls[collector] + path, params=params)
        response.raise_for_status()
        return response.json()

    def _instant(self, collector, expr):
        return self._get(collector, PATHS[collector], {"query": expr})

    def attributes(self, service):
        if "prometheus" not in self.urls:
            return {}
        found = {}
        for attr, (label, expr) in DISCOVERY.items():
            doc = self._instant("prometheus", expr.replace("$service", service))
            found[attr] = {r["metric"][label] for r in doc["data"]["result"] if label in r["metric"]}
        return found

    def collect(self, rule_id, query, service):
        if not query.expr or query.collector not in self.urls:
            return self.fixtures.collect(rule_id, query.collector, query.query_id)
        if query.collector == "jaeger":
            params = {"service": service, "tags": query.expr, "lookback": LOOKBACK, "limit": "20"}
            value = _spans(self._get("jaeger", "/api/traces", params))
        else:
            value = _vector(self._instant(query.collector, query.expr.replace("$service", service)))
        return Evidence(collector=query.collector, query_id=query.query_id, value=value)


def from_env():
    urls = {name: os.environ[var] for name, var in ENV.items() if os.environ.get(var)}
    return Backends(urls, httpx.Client(timeout=TIMEOUT_S))


def gather(rule_id, registry, collector, service=""):
    """A evidência do alerta, ou o marcador de falha."""
    try:
        queries = registry.plan(rule_id, collector.attributes(service))
        return {"evidence": [collector.collect(rule_id, q, service).model_dump() for q in queries]}
    except (KeyError, TypeError, OSError, ValueError, httpx.HTTPError):  # resposta do backend é entrada externa
        return {"failure": "collector_error"}


def main(work=None, collector=None, registry=None):
    work = work or work_dir()
    data = read_json(work, "event.json")["data"]
    out = gather(data.get("rule_id"), registry or QueryRegistry.load_default(), collector or from_env(), data.get("service", ""))
    write_json(work, "evidence.json", out)


if __name__ == "__main__":
    main()
