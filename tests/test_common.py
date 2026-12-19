import io
import json
import pathlib
from datetime import datetime, timezone

import pytest
import yaml

from steps import common
from steps.common import check_trace, recommendation, validate
from steps.scan.scan import events

OSV = json.loads((pathlib.Path(__file__).parent / "fixtures" / "osv-scanner.json").read_text())
EVENT = next(e for e in events(OSV, "open-eda-labs/demo-service", "/work/repo", datetime(2026, 11, 15, tzinfo=timezone.utc))
             if e["data"]["advisory_id"] == "GHSA-jfh8-c2jp-5v3q")
EV = [{"collector": "osv-scanner", "query_id": "rescan", "value": "GHSA-jfh8-c2jp-5v3q ausente; 7 outros advisories no pacote"}]


def test_pr_opened():
    rec = recommendation(EVENT, "pr_opened", {"to_version": "2.15.0", "ci_status": "pending", "rescan": "clean", "evidence": EV},
                         pr_number=17, patch_sha256="a" * 64)
    assert rec["trace_id"] == EVENT["traceparent"].split("-")[1]
    assert rec["event"] == {"source": EVENT["source"], "id": EVENT["id"]}
    assert rec["fix"]["level"] == "N1" and rec["suggested_action"]["type"] == "review_pr"


def test_no_change():
    rec = recommendation(EVENT, "no_change", {"ci_status": "not_run", "rescan": "not_run", "evidence": EV})
    assert "pr_number" not in rec["fix"] and "patch_sha256" not in rec["fix"]


@pytest.mark.parametrize("reason", ["build_failed", "tests_failed", "timeout"])
def test_failed(reason):
    rec = recommendation(EVENT, "failed", {"to_version": "2.15.0", "ci_status": "failed", "rescan": "not_run", "evidence": EV}, reason)
    assert rec["failure_reason"] == reason and rec["suggested_action"]["type"] == "escalate"


def test_schema_rejects_inconsistent_documents():
    with pytest.raises(ValueError):  # failed exige failure_reason
        recommendation(EVENT, "failed", {"ci_status": "failed", "rescan": "not_run", "evidence": EV})
    with pytest.raises(ValueError):  # pr_opened exige PR e hash
        recommendation(EVENT, "pr_opened", {"to_version": "2.15.0", "ci_status": "pending", "rescan": "clean", "evidence": EV})
    with pytest.raises(ValueError):  # texto com URL é barrado
        recommendation(EVENT, "no_change", {"ci_status": "not_run", "rescan": "not_run",
                                            "evidence": [{"collector": "osv-scanner", "query_id": "x", "value": "veja https://x.io/a"}]})
    validate({**EVENT}, "alert-event")


def test_check_trace_one_trace_per_round(monkeypatch):
    monkeypatch.delenv("LAB_TRACEPARENT", raising=False)
    other = {**EVENT, "traceparent": "00-" + "ab" * 16 + "-" + "cd" * 8 + "-01"}
    check_trace([EVENT, EVENT])
    with pytest.raises(SystemExit):  # dois trace_id na mesma rodada
        check_trace([EVENT, other])
    monkeypatch.setenv("LAB_TRACEPARENT", other["traceparent"])
    check_trace([other])
    with pytest.raises(SystemExit):  # evento de outro trace que o LAB_TRACEPARENT repassado
        check_trace([EVENT])


def test_recommendation_has_enough_evidence_flag_and_no_hypotheses():
    rec = recommendation(EVENT, "no_change", {"ci_status": "not_run", "rescan": "not_run", "evidence": EV})
    assert rec["not_enough_evidence"] is False and rec["hypotheses"] == [] and rec["trace_id"] == EVENT["traceparent"].split("-")[1]
    assert rec["versions"] == {"schema": common.SCHEMA_VERSION}


def test_post_dry_run_prints_readable_utf8_and_sends_nothing(monkeypatch, capsys):
    monkeypatch.setenv("DRY_RUN", "1")
    monkeypatch.setattr(common.urllib.request, "urlopen", lambda *a, **k: pytest.fail("DRY_RUN não envia"))
    assert common.post("https://x.test/segredo", {"text": "ação"}, {"Authorization": "Bearer t"}, shown="$URL") is None
    out = capsys.readouterr().out
    assert json.loads(out) == {"POST": "$URL", "body": {"text": "ação"}} and "ação" in out and "Bearer" not in out
    common.post("https://x.test/a", {})
    assert json.loads(capsys.readouterr().out)["POST"] == "https://x.test/a"


def test_post_sends_json_with_the_given_headers(monkeypatch):
    monkeypatch.delenv("DRY_RUN", raising=False)
    seen = []

    def urlopen(req, timeout):
        seen.append((req.full_url, req.data, dict(req.header_items()), timeout))
        return io.BytesIO('{"ok": "ação"}'.encode())
    monkeypatch.setattr(common.urllib.request, "urlopen", urlopen)
    assert common.post("https://x.test/a", {"k": 1}, {"Authorization": "Bearer t"}) == '{"ok": "ação"}'
    assert common.post("https://x.test/b", {"k": 1}) == '{"ok": "ação"}'
    assert seen[0] == ("https://x.test/a", b'{"k": 1}', {"Content-type": "application/json", "Authorization": "Bearer t"}, 30)
    assert seen[1][2] == {"Content-type": "application/json"}


def test_no_template_sets_argo_traceparent():
    """O Argo v4 injeta TRACEPARENT no container depois do env do template e vence: o nosso se perderia."""
    root = pathlib.Path(__file__).resolve().parent.parent / "workflows"
    names = {e["name"] for p in root.glob("*.yaml") for doc in yaml.safe_load_all(p.read_text()) if doc for e in _envs(doc)}
    assert "LAB_TRACEPARENT" in names and "TRACEPARENT" not in names


def _envs(node):
    if isinstance(node, dict):
        yield from node.get("env") or []
        for v in node.values():
            yield from _envs(v)
    elif isinstance(node, list):
        for v in node:
            yield from _envs(v)
