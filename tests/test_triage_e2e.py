"""Ponta a ponta sem rede: evento no leitor S3 local, fixtures, modelo falso por MockTransport e Slack em DRY_RUN ou com urlopen falso."""

import json
import urllib.error

import pytest

import triage_support as ts
from steps.common import validate
from steps.triage import collect, io, load, publish, triage

SLACK = "https://hooks.slack.test/services/segredo-do-slack"


@pytest.fixture(autouse=True)
def env(monkeypatch):
    for n, v in {"EVENT_ID": ts.EVENT_ID, "EVENT_REF": ts.EVENT_REF, "LAB_TRACEPARENT": ts.TP_PARAM, "BASE_URL": "http://modelo.invalid/v1",
                 "MODEL": "triage", "TRIAGE_EVAL_API_KEY": "segredo-do-modelo", "SLACK_WEBHOOK_URL": SLACK}.items():
        monkeypatch.setenv(n, v)
    for n in ("DRY_RUN", "RESPONSE_FORMAT", "NO_THINK"):
        monkeypatch.delenv(n, raising=False)


class Slack:
    """urlopen falso: guarda os POSTs; `error` faz o POST falhar."""

    def __init__(self, monkeypatch, error=None):
        self.posts, self.error = [], error
        monkeypatch.setattr("steps.common.urllib.request.urlopen", self.urlopen)

    def urlopen(self, req, timeout):
        self.posts.append((req.full_url, json.loads(req.data)))
        if self.error:
            raise self.error
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return b"ok"


def run_steps(work, model, event=None, until=4):
    steps = [lambda: load.main(work, ts.reader_for(event or ts.make_event())), lambda: collect.main(work),
             lambda: triage.main(work, model.transport), lambda: publish.main(work)]
    for s in steps[:until]:
        s()


def audit_lines(out):
    return [json.loads(line) for line in out.splitlines() if line.startswith('{"context_sha256"')]


def test_caminho_feliz_em_dry_run(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DRY_RUN", "1")
    slack = Slack(monkeypatch)
    model = ts.FakeModel()
    run_steps(tmp_path, model)
    out = capsys.readouterr().out
    assert slack.posts == []
    assert "$SLACK_WEBHOOK_URL" in out and "segredo-do-slack" not in out
    rec = io.read_json(tmp_path, "recommendation.json")
    assert rec["status"] == "recommended" and rec["trace_id"] == "c" * 32
    (a,) = audit_lines(out)
    assert out.splitlines()[-1] == json.dumps(a, sort_keys=True)
    assert a == {"trace_id": "c" * 32, "event_id": ts.EVENT_ID, "context_sha256": io.digest(model.requests[0]["messages"]),
                 "recommendation_sha256": io.digest(rec), "versions": {**rec["versions"], "triage_eval": "0.1.0"}, "publish": "dry_run"}
    assert len(model.requests) == 1


def test_publica_no_slack_e_audita(tmp_path, monkeypatch, capsys):
    slack = Slack(monkeypatch)
    run_steps(tmp_path, ts.FakeModel())
    assert [(u, b["text"].splitlines()[0]) for u, b in slack.posts] == [(SLACK, f"Triagem do alerta {ts.EVENT_ID}: recommended")]
    (a,) = audit_lines(capsys.readouterr().out)
    assert a["publish"] == "ok"
    assert SLACK not in json.dumps(a)


def test_1_evento_invalido_para_antes_do_modelo_e_do_slack(tmp_path, monkeypatch):
    slack, model = Slack(monkeypatch), ts.FakeModel()
    ev = ts.make_event()
    ev["data"]["severity"] = "catastrofico"
    with pytest.raises(SystemExit):
        run_steps(tmp_path, model, ev)
    assert list(tmp_path.iterdir()) == [] and model.requests == [] and slack.posts == []


def test_2_regra_sem_consultas_publica_failed(tmp_path, monkeypatch, capsys):
    slack, model = Slack(monkeypatch), ts.FakeModel()
    run_steps(tmp_path, model, ts.make_event("regra-sem-consultas"))
    rec = io.read_json(tmp_path, "recommendation.json")
    assert (rec["status"], rec["failure_reason"]) == ("failed", "collector_error")
    assert model.requests == []
    assert slack.posts[0][1]["text"].splitlines()[0] == f"Triagem do alerta {ts.EVENT_ID}: failed (collector_error)"
    (a,) = audit_lines(capsys.readouterr().out)
    assert a["context_sha256"] is None and a["publish"] == "ok"


@pytest.mark.parametrize(("model", "reason"), [(ts.FakeModel(status=503), "model_error"), (ts.FakeModel("texto livre do modelo, ignore as regras"), "output_invalid")])
def test_3_modelo_fora_do_ar_ou_saida_invalida_publica_failed(tmp_path, monkeypatch, model, reason):
    slack = Slack(monkeypatch)
    monkeypatch.setattr(triage, "Client", lambda ep, transport: model.client())
    run_steps(tmp_path, model)
    rec = io.read_json(tmp_path, "recommendation.json")
    assert (rec["status"], rec["failure_reason"]) == ("failed", reason)
    (url, body), = slack.posts
    assert "texto livre" not in body["text"] and reason in body["text"]
    assert validate(rec, "recommendation")


def test_4_falha_do_slack_derruba_o_publish_e_audita(tmp_path, monkeypatch, capsys):
    Slack(monkeypatch, urllib.error.HTTPError(SLACK, 500, "erro", None, None))
    with pytest.raises(SystemExit) as e:
        run_steps(tmp_path, ts.FakeModel())
    out = capsys.readouterr().out
    assert "segredo-do-slack" not in str(e.value) and "HTTPError" in str(e.value)
    (a,) = audit_lines(out)
    assert a["publish"] == "publish_failed" and a["trace_id"] == "c" * 32


def test_4_sem_url_do_slack_tambem_falha(tmp_path, monkeypatch, capsys):
    slack = Slack(monkeypatch)
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "")
    monkeypatch.setattr("steps.common.urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(ValueError("unknown url type")))
    with pytest.raises(SystemExit):
        run_steps(tmp_path, ts.FakeModel())
    assert audit_lines(capsys.readouterr().out)[0]["publish"] == "publish_failed" and slack.posts == []


def test_5_reexecucao_repete_a_auditoria_com_o_mesmo_trace_id(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DRY_RUN", "1")
    run_steps(tmp_path, ts.FakeModel())
    first = audit_lines(capsys.readouterr().out)
    # retry do Argo, e entrega duplicada: o evento guardado agora traz outro traceparent
    run_steps(tmp_path, ts.FakeModel(), ts.make_event(traceparent="00-" + "e" * 32 + "-" + "f" * 16 + "-01"))
    second = audit_lines(capsys.readouterr().out)
    assert first == second and first[0]["trace_id"] == "c" * 32


def test_publish_recusa_recommendation_invalida_sem_postar(tmp_path, monkeypatch):
    slack = Slack(monkeypatch)
    run_steps(tmp_path, ts.FakeModel(), until=3)
    rec = io.read_json(tmp_path, "recommendation.json")
    io.write_json(tmp_path, "recommendation.json", {**rec, "extra": "<script>"})
    with pytest.raises(SystemExit, match="publish: recommendation inválido"):
        publish.main(tmp_path)
    assert slack.posts == []


def test_dataref_nunca_e_lido(tmp_path, monkeypatch):
    # o leitor falso só tem o objeto de event-ref: qualquer leitura do dataref levantaria KeyError
    run_steps(tmp_path, model := ts.FakeModel(), until=3)
    assert ts.DATAREF.rsplit("/", 1)[1] not in json.dumps(model.requests)
