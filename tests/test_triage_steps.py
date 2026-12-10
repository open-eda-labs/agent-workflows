import json
import sys
import types

import pytest
from triage_eval import Evidence, QueryRegistry

import triage_support as ts
from steps.common import validate
from steps.triage import collect, io, load, publish, triage

REGISTRY = QueryRegistry.load_default()


# ---- io

def test_io_digest_canonico_e_regravacao(tmp_path):
    assert io.digest({"b": 1, "a": "é"}) == io.digest({"a": "é", "b": 1})
    io.write_json(tmp_path, "u.json", {"a": "é"})
    assert io.read_json(tmp_path, "u.json") == {"a": "é"}
    assert io.digest({"a": 1}) == "015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
    io.write_json(tmp_path, "x.json", {"a": 1})
    io.write_json(tmp_path, "x.json", {"a": 2})
    assert io.read_json(tmp_path, "x.json") == {"a": 2}


def test_work_dir_padrao_e_env(monkeypatch):
    monkeypatch.delenv("WORK_DIR", raising=False)
    assert str(io.work_dir()) == "/work"
    monkeypatch.setenv("WORK_DIR", "/tmp/w")
    assert str(io.work_dir()) == "/tmp/w"


# ---- load

def test_fetch_event_usa_o_traceparent_do_parametro():
    ev = load.fetch_event(ts.EVENT_REF, ts.EVENT_ID, ts.TP_PARAM, ts.reader_for(ts.make_event()))
    assert ev["traceparent"] == ts.TP_PARAM
    assert ev["dataref"] == ts.DATAREF


@pytest.mark.parametrize("ref", ["", "https://alert-payloads/events/a.json", "s3://alert-payloads", "s3://alert-payloads/", "x s3://b/k"])
def test_fetch_event_ref_invalido(ref):
    with pytest.raises(ValueError, match="event-ref"):
        load.fetch_event(ref, ts.EVENT_ID, ts.TP_PARAM, lambda b, k: b"{}")


def test_fetch_event_ref_passa_bucket_e_chave():
    seen = []
    load.fetch_event("s3://bkt/events/k.json", ts.EVENT_ID, ts.TP_PARAM, lambda b, k: seen.append((b, k)) or json.dumps(ts.make_event()).encode())
    assert seen == [("bkt", "events/k.json")]


@pytest.mark.parametrize("raw", [b"nao e json", b"[]", b'"x"', b"null"])
def test_fetch_event_nao_e_objeto_json(raw):
    with pytest.raises(ValueError):
        load.fetch_event(ts.EVENT_REF, ts.EVENT_ID, ts.TP_PARAM, lambda b, k: raw)


def test_fetch_event_no_limite_de_tamanho():
    raw = json.dumps(ts.make_event()).encode()
    raw += b" " * (load.MAX_EVENT_BYTES - len(raw))
    assert load.fetch_event(ts.EVENT_REF, ts.EVENT_ID, ts.TP_PARAM, lambda b, k: raw)["id"] == ts.EVENT_ID
    with pytest.raises(ValueError, match="maior que"):
        load.fetch_event(ts.EVENT_REF, ts.EVENT_ID, ts.TP_PARAM, lambda b, k: raw + b" ")


def test_fetch_event_id_diferente():
    with pytest.raises(ValueError, match="event-id"):
        load.fetch_event(ts.EVENT_REF, "outro-id", ts.TP_PARAM, ts.reader_for(ts.make_event()))


def test_fetch_event_invalido_pelo_contrato():
    ev = ts.make_event()
    del ev["data"]["rule_id"]
    with pytest.raises(ValueError, match="alert-event inválido"):
        load.fetch_event(ts.EVENT_REF, ts.EVENT_ID, ts.TP_PARAM, ts.reader_for(ev))


def test_fetch_event_traceparent_do_parametro_invalido():
    with pytest.raises(ValueError, match="traceparent"):
        load.fetch_event(ts.EVENT_REF, ts.EVENT_ID, "", ts.reader_for(ts.make_event()))


@pytest.fixture
def load_env(monkeypatch):
    monkeypatch.setenv("EVENT_ID", ts.EVENT_ID)
    monkeypatch.setenv("EVENT_REF", ts.EVENT_REF)
    monkeypatch.setenv("LAB_TRACEPARENT", ts.TP_PARAM)


def test_load_main_grava_o_evento(tmp_path, load_env):
    load.main(tmp_path, ts.reader_for(ts.make_event()))
    assert io.read_json(tmp_path, "event.json")["traceparent"] == ts.TP_PARAM


def test_load_main_falha_sem_gravar(tmp_path, load_env, monkeypatch):
    monkeypatch.setenv("EVENT_ID", "outro")
    with pytest.raises(SystemExit, match="load: o evento guardado"):
        load.main(tmp_path, ts.reader_for(ts.make_event()))
    assert list(tmp_path.iterdir()) == []


def test_load_main_falha_de_leitura_s3(tmp_path, load_env):
    def read(bucket, key):
        raise OSError("sem rede")

    with pytest.raises(SystemExit, match="load: sem rede"):
        load.main(tmp_path, read)


def test_load_main_sem_env_falha(tmp_path, monkeypatch):
    for n in ("EVENT_ID", "EVENT_REF", "LAB_TRACEPARENT"):
        monkeypatch.delenv(n, raising=False)
    with pytest.raises(SystemExit, match="event-ref"):
        load.main(tmp_path, lambda b, k: b"{}")


def test_load_main_work_padrao_do_ambiente(tmp_path, load_env, monkeypatch):
    monkeypatch.setenv("WORK_DIR", str(tmp_path))
    load.main(read=ts.reader_for(ts.make_event()))
    assert (tmp_path / "event.json").exists()


def test_minio_reader(monkeypatch):
    calls = {}

    class Resp:
        def read(self, amt):
            calls["amt"] = amt
            return b"corpo"

        def close(self):
            calls["close"] = True

        def release_conn(self):
            calls["release"] = True

    class Minio:
        def __init__(self, endpoint, access_key, secret_key, secure, region):
            calls["init"] = (endpoint, access_key, secret_key, secure, region)

        def get_object(self, bucket, key):
            calls["get"] = (bucket, key)
            return Resp()

    monkeypatch.setitem(sys.modules, "minio", types.SimpleNamespace(Minio=Minio))
    monkeypatch.setenv("S3_ENDPOINT", "minio:9000")
    monkeypatch.setenv("S3_ACCESS_KEY", "ak")
    monkeypatch.setenv("S3_SECRET_KEY", "sk")
    monkeypatch.setenv("S3_SECURE", "0")
    assert load.minio_reader()("b", "k") == b"corpo"
    assert calls == {"init": ("minio:9000", "ak", "sk", False, "us-east-1"), "get": ("b", "k"), "amt": load.MAX_EVENT_BYTES + 1, "close": True, "release": True}
    monkeypatch.delenv("S3_SECURE")
    load.minio_reader()
    assert calls["init"][3] is True


# ---- collect

def test_fixture_collector_valor_e_padrao(tmp_path):
    (tmp_path / "r.yaml").write_text("prometheus:\n  q1: valor um\n")
    c = collect.FixtureCollector(tmp_path)
    assert c.collect("r", "prometheus", "q1") == Evidence(collector="prometheus", query_id="q1", value="valor um")
    assert c.collect("r", "prometheus", "q2").value == collect.NO_RESULTS
    assert c.collect("r", "loki", "q1").value == collect.NO_RESULTS


def test_fixture_vazia_e_sem_resultados(tmp_path):
    (tmp_path / "r.yaml").write_text("")
    assert collect.FixtureCollector(tmp_path).collect("r", "prometheus", "q1").value == collect.NO_RESULTS


def test_gather_regra_desconhecida_e_arquivo_ausente(tmp_path):
    c = collect.FixtureCollector(tmp_path)
    assert collect.gather("sem-regra", REGISTRY, c) == {"failure": "collector_error"}
    assert collect.gather("demo-latency-p95", REGISTRY, c) == {"failure": "collector_error"}
    assert collect.gather(None, REGISTRY, c) == {"failure": "collector_error"}


@pytest.mark.parametrize("rule_id", REGISTRY.rules())
def test_toda_regra_do_registro_tem_fixture_completa(rule_id):
    out = collect.gather(rule_id, REGISTRY, collect.FixtureCollector())
    got = [(e["collector"], e["query_id"]) for e in out["evidence"]]
    assert got == REGISTRY.queries_for(rule_id)
    assert all(e["value"] != collect.NO_RESULTS for e in out["evidence"])


def test_collect_main(tmp_path):
    io.write_json(tmp_path, "event.json", ts.make_event())
    collect.main(tmp_path)
    assert len(io.read_json(tmp_path, "evidence.json")["evidence"]) == 6


def test_collect_main_regra_desconhecida_e_work_padrao(tmp_path, monkeypatch):
    monkeypatch.setenv("WORK_DIR", str(tmp_path))
    io.write_json(tmp_path, "event.json", ts.make_event("regra-nova"))
    collect.main()
    assert io.read_json(tmp_path, "evidence.json") == {"failure": "collector_error"}


def test_collect_main_evento_sem_rule_id(tmp_path):
    ev = ts.make_event()
    del ev["data"]["rule_id"]
    io.write_json(tmp_path, "event.json", ev)
    collect.main(tmp_path)
    assert io.read_json(tmp_path, "evidence.json") == {"failure": "collector_error"}


# ---- triage

EVIDENCE = {"evidence": [{"collector": "prometheus", "query_id": "http-server-p95-latency", "value": "p95 de 3,4 s"}]}


def decide(model, collected=EVIDENCE, event=None, no_think=False, fmt="json_object"):
    return triage.decide(event or ts.make_event(traceparent=ts.TP_PARAM), collected, model.client(), "triage", no_think, fmt)


def test_decide_recommended_e_hash_do_contexto():
    model = ts.FakeModel()
    rec, ctx = decide(model)
    assert rec["status"] == "recommended"
    assert rec["trace_id"] == "c" * 32
    assert rec["versions"]["model"] == "triage"
    assert ctx == io.digest(model.requests[0]["messages"])
    assert model.requests[0]["response_format"] == {"type": "json_object"}


def test_decide_modelo_so_recebe_source_id_data_sem_rule_name():
    model = ts.FakeModel()
    decide(model)
    user = model.requests[0]["messages"][1]["content"]
    block = json.loads(user)
    assert set(block["event"]) == {"source", "id", "data"}
    assert "rule_name" not in block["event"]["data"]
    assert ts.DATAREF not in json.dumps(model.requests[0])
    assert ts.RULE_NAME not in json.dumps(model.requests[0])
    assert block["evidence"] == EVIDENCE["evidence"]


def test_decide_no_think():
    model = ts.FakeModel()
    decide(model, no_think=True)
    assert model.requests[0]["messages"][1]["content"].endswith("/no_think")


def test_decide_json_schema():
    model = ts.FakeModel()
    decide(model, fmt="json_schema")
    assert model.requests[0]["response_format"]["type"] == "json_schema"


def test_decide_regra_sem_consultas_nao_chama_o_modelo():
    model = ts.FakeModel()
    rec, ctx = decide(model, {"failure": "collector_error"})
    assert (rec["status"], rec["failure_reason"], rec["kind"]) == ("failed", "collector_error", "triage")
    assert rec["trace_id"] == "c" * 32
    assert rec["event"] == {"source": "/grafana/lab", "id": ts.EVENT_ID}
    assert rec["hypotheses"] == [] and rec["not_enough_evidence"] is False
    assert rec["suggested_action"] == {"type": "escalate", "text": triage.COLLECTOR_TEXT}
    assert rec["versions"] == {"schema": "0.1.0", "prompt": "triage.v1", "model": "triage"}
    assert validate(rec, "recommendation") is rec
    assert ctx is None and model.requests == []


@pytest.mark.parametrize("status", [500, 400])
def test_decide_modelo_fora_do_ar(status):
    rec, ctx = decide(ts.FakeModel(status=status))
    assert (rec["status"], rec["failure_reason"]) == ("failed", "model_error")
    assert ctx is not None


@pytest.mark.parametrize("content", ["não é json", json.dumps({"hypotheses": []}), "```json\n{}\n```"])
def test_decide_saida_invalida_vira_failed(content):
    rec, _ = decide(ts.FakeModel(content))
    assert (rec["status"], rec["failure_reason"]) == ("failed", "output_invalid")
    assert content not in json.dumps(rec)


def test_decide_evidencia_fora_do_caso_vira_failed():
    out = ts.good_output(("loki", "slow-request-logs"))
    rec, _ = decide(ts.FakeModel(json.dumps(out)))
    assert rec["failure_reason"] == "output_invalid"


@pytest.fixture
def triage_env(monkeypatch, tmp_path):
    monkeypatch.setenv("BASE_URL", "http://modelo.invalid/v1")
    monkeypatch.setenv("MODEL", "triage")
    monkeypatch.setenv("TRIAGE_EVAL_API_KEY", "segredo-do-teste")
    monkeypatch.delenv("RESPONSE_FORMAT", raising=False)
    monkeypatch.delenv("NO_THINK", raising=False)
    io.write_json(tmp_path, "event.json", ts.make_event(traceparent=ts.TP_PARAM))
    io.write_json(tmp_path, "evidence.json", EVIDENCE)


def test_triage_main(tmp_path, triage_env, monkeypatch):
    model = ts.FakeModel()
    monkeypatch.setenv("NO_THINK", "1")
    monkeypatch.setenv("RESPONSE_FORMAT", "json_schema")
    triage.main(tmp_path, model.transport)
    rec = io.read_json(tmp_path, "recommendation.json")
    ctx = io.read_json(tmp_path, "context.json")
    assert rec["status"] == "recommended"
    assert ctx["context_sha256"] == io.digest(model.requests[0]["messages"])
    assert ctx["triage_eval"] == "0.1.0"
    assert model.requests[0]["response_format"]["type"] == "json_schema"
    assert model.requests[0]["messages"][1]["content"].endswith("/no_think")


def test_triage_main_padroes_e_work_do_ambiente(tmp_path, triage_env, monkeypatch):
    model = ts.FakeModel()
    monkeypatch.setenv("WORK_DIR", str(tmp_path))
    triage.main(transport=model.transport)
    assert model.requests[0]["response_format"] == {"type": "json_object"}
    assert not model.requests[0]["messages"][1]["content"].endswith("/no_think")
    assert model.requests[0]["model"] == "triage"


def test_triage_main_no_think_so_com_1(tmp_path, triage_env, monkeypatch):
    model = ts.FakeModel()
    monkeypatch.setenv("NO_THINK", "0")
    triage.main(tmp_path, model.transport)
    assert not model.requests[0]["messages"][1]["content"].endswith("/no_think")


def test_triage_main_formato_invalido(tmp_path, triage_env, monkeypatch):
    monkeypatch.setenv("RESPONSE_FORMAT", "xml")
    with pytest.raises(SystemExit, match="RESPONSE_FORMAT"):
        triage.main(tmp_path, ts.FakeModel().transport)
    assert not (tmp_path / "recommendation.json").exists()


def test_triage_main_sem_modelo_nem_base_url(tmp_path, triage_env, monkeypatch):
    monkeypatch.delenv("BASE_URL")
    with pytest.raises(KeyError):
        triage.main(tmp_path, ts.FakeModel().transport)


# ---- publish

def rec_recommended():
    rec, _ = decide(ts.FakeModel())
    return rec


def test_message_recommended():
    msg = publish.message(rec_recommended())
    assert msg["mrkdwn"] is False and msg["unfurl_links"] is False and msg["unfurl_media"] is False
    assert msg["text"].splitlines() == [
        f"Triagem do alerta {ts.EVENT_ID}: recommended",
        "1. Consulta lenta no banco (confiança medium; evidência: prometheus/http-server-p95-latency)",
        "Ação sugerida (investigate): Revisar o índice da consulta lenta",
        "trace_id: " + "c" * 32,
    ]


def test_message_failed_e_sem_evidencia():
    rec, _ = decide(ts.FakeModel(), {"failure": "collector_error"})
    lines = publish.message(rec)["text"].splitlines()
    assert lines[0] == f"Triagem do alerta {ts.EVENT_ID}: failed (collector_error)"
    assert lines[1].startswith("Ação sugerida (escalate): ")
    rec = {**rec_recommended(), "hypotheses": [], "not_enough_evidence": True}
    assert "Evidência insuficiente para sustentar uma hipótese." in publish.message(rec)["text"].splitlines()


def test_message_sem_url_vinda_do_modelo():
    assert "://" not in publish.message(rec_recommended())["text"]
