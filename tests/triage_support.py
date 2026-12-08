"""Apoio dos testes da triagem: evento válido, modelo falso por httpx.MockTransport e leitor S3 local (sem rede)."""

import json

import httpx
from triage_eval import Client, Endpoint

TP_STORED = "00-" + "a" * 32 + "-" + "b" * 16 + "-01"
TP_PARAM = "00-" + "c" * 32 + "-" + "d" * 16 + "-01"
EVENT_ID = "ac5029492acae79f:20261212T230500:firing"
EVENT_REF = "s3://alert-payloads/events/abc123.json"
DATAREF = "s3://alert-payloads/grafana/2026-12-12/raw-body-sentinel.json"
RULE_NAME = "Latencia p95 alta"


def make_event(rule_id="demo-latency-p95", traceparent=TP_STORED):
    return {
        "specversion": "1.0",
        "id": EVENT_ID,
        "source": "/grafana/lab",
        "type": "io.github.open-eda-labs.alert.firing",
        "time": "2026-12-12T23:05:00Z",
        "datacontenttype": "application/json",
        "subject": "demo-service",
        "traceparent": traceparent,
        "dataref": DATAREF,
        "data": {
            "fingerprint": "ac5029492acae79f",
            "service": "demo-service",
            "environment": "lab",
            "rule_id": rule_id,
            "rule_name": RULE_NAME,
            "severity": "medium",
            "starts_at": "2026-12-12T23:05:00Z",
            "metric": "http_server_requests_p95",
            "observed_value": 3.48,
            "threshold": 0.5,
            "unit": "s",
        },
    }


def good_output(evidence=("prometheus", "http-server-p95-latency")):
    return {
        "hypotheses": [
            {
                "cause": "Consulta lenta no banco",
                "confidence": "medium",
                "evidence": [{"collector": evidence[0], "query_id": evidence[1], "value": "p95 de 3,4 s"}],
            }
        ],
        "not_enough_evidence": False,
        "suggested_action": {"type": "investigate", "text": "Revisar o índice da consulta lenta"},
    }


class FakeModel:
    """Servidor falso da API de chat: guarda as requisições; `content` é o texto devolvido, ou `status` um erro HTTP."""

    def __init__(self, content=None, status=200):
        self.content = json.dumps(good_output()) if content is None else content
        self.status = status
        self.requests = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request):
        self.requests.append(json.loads(request.content))
        if self.status != 200:
            return httpx.Response(self.status, text="erro")
        return httpx.Response(200, json={"choices": [{"message": {"content": self.content}}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}})

    def client(self):
        return Client(Endpoint("http://modelo.invalid/v1", "triage"), transport=self.transport, sleep=lambda s: None)


def reader_for(event, ref_key="events/abc123.json"):
    """Leitor S3 falso: só o objeto `ref_key`, com o evento serializado."""
    objects = {("alert-payloads", ref_key): json.dumps(event).encode()}
    return lambda bucket, key: objects[(bucket, key)]
