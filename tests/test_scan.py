import json
import pathlib
import re
import subprocess
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from steps.common import validate
from steps.scan import scan as scan_mod
from steps.scan.scan import event_name, events

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
NOW = datetime(2026, 11, 15, tzinfo=timezone.utc)
OSV = json.loads((FIXTURES / "osv-scanner.json").read_text())  # saída real do osv-scanner 2.7.1 sobre o demo-service
BY_ID = {e["id"]: e for e in events(OSV, "open-eda-labs/demo-service", "/work/repo", NOW)}


def ev(advisory, package):
    return BY_ID[f"{advisory}:open-eda-labs/demo-service:{package}"]


def test_one_event_per_advisory_and_package_all_valid():
    assert len(BY_ID) == 19  # 1 commons-text + 8 log4j-core + 6 jetty-server + 1 json-smart + 3 org.json
    for e in BY_ID.values():
        validate(e, "alert-event")
        assert e["type"] == "io.github.open-eda-labs.vulnerability.detected"
        assert e["source"] == "/osv-scanner/lab"


def test_event_fields():
    e = ev("GHSA-599f-7c49-w659", "org.apache.commons:commons-text")
    assert e["data"] == {
        "advisory_id": "GHSA-599f-7c49-w659",
        "aliases": ["CVE-2022-42889"],
        "repository": "open-eda-labs/demo-service",
        "ecosystem": "Maven",
        "package": "org.apache.commons:commons-text",
        "installed_version": "1.9",
        "severity": "critical",
        "manifest_path": "pom.xml",
    }
    assert e["subject"] == "demo-service"


def test_event_has_no_fixed_version_and_one_trace_per_round():
    # fixed_version é opcional no contrato e a menor versão corrigida enganaria: o alvo é a última release (ADR-0005)
    assert not any("fixed_version" in e["data"] for e in BY_ID.values())
    assert len({e["traceparent"] for e in BY_ID.values()}) == 1
    tp = "00-" + "ab" * 16 + "-" + "cd" * 8 + "-01"
    assert {e["traceparent"] for e in events(OSV, "open-eda-labs/demo-service", "/work/repo", NOW, tp)} == {tp}


def test_manifest_path_with_symlink_root(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    osv = {"results": [{"source": {"path": str(tmp_path / "real" / "target" / "bom.json")}, "packages": [
        {"package": {"name": "org.a:b", "version": "1"}, "vulnerabilities": [{"id": "GHSA-599f-7c49-w659"}]}]}]}
    assert events(osv, "o/r", tmp_path / "link", NOW)[0]["data"]["manifest_path"] == "target/bom.json"


def test_names_are_deterministic_and_unique():
    names = [event_name(e) for e in BY_ID.values()]
    assert len(set(names)) == len(names)
    assert names == [event_name(e) for e in events(OSV, "open-eda-labs/demo-service", "/work/repo", NOW)]


def test_advisory_without_cve_or_ghsa_is_skipped():
    osv = {"results": [{"source": {"path": "/r/pom.xml"}, "packages": [{"package": {"name": "a:b", "version": "1"}, "vulnerabilities": [{"id": "OSV-2020-1"}]}]}]}
    assert events(osv, "o/r", "/r", NOW) == []


@pytest.mark.parametrize("bad", ["Maven", "x"])
def test_invalid_event_is_rejected(bad):
    osv = {"results": [{"source": {"path": "/r/pom.xml"}, "packages": [{"package": {"name": bad, "version": "1"}, "vulnerabilities": [{"id": "GHSA-599f-7c49-w659"}]}]}]}
    with pytest.raises(ValueError):
        events(osv, "o/r", "/r", NOW)


def test_advisory_without_alias_has_no_aliases_key():
    osv = {"results": [{"source": {"path": "/r/pom.xml"}, "packages": [{"package": {"name": "a:b", "version": "1"}, "vulnerabilities": [{"id": "GHSA-599f-7c49-w659"}]}]}]}
    assert "aliases" not in events(osv, "o/r", "/r", NOW)[0]["data"]


def osv_for(repo):
    """A saída do osv-scanner da fixture, com o manifesto dentro de `repo` (onde o `target/bom.json` de verdade estaria)."""
    osv = json.loads(json.dumps(OSV))
    for r in osv["results"]:
        r["source"]["path"] = str(repo / "target" / "bom.json")
    return osv


def fake_run(calls, osv_rc=1, osv_stderr="", mvn_rc=0, clone_rc=0, rev_rc=0):
    """subprocess.run falso: git clone cria o .git, rev-parse devolve um SHA por repositório, mvn e osv-scanner respondem. Só entrega
    stdout/stderr a quem pediu capture_output e text, e levanta CalledProcessError com check=True, como o de verdade."""
    def run(args, **kw):
        calls.append((args, kw))
        rc, out, err = 0, "", ""
        if args[0] == "git" and args[1] == "clone":
            rc = clone_rc
            if not rc:
                (pathlib.Path(args[-1]) / ".git").mkdir(parents=True)
        elif args[0] == "git":
            rc = rev_rc
            out = f"sha-{kw['cwd'].name}\n"
        elif args[0] == "mvn":
            rc, out, err = mvn_rc, "x" * 3000, "Y" * 3000
        elif args[0] == "osv-scanner":
            rc, out, err = osv_rc, json.dumps(osv_for(kw["cwd"])), osv_stderr
        if kw.get("check") and rc:
            raise subprocess.CalledProcessError(rc, args)
        shown = kw.get("capture_output") and kw.get("text")
        return SimpleNamespace(returncode=rc, stdout=out if shown else None, stderr=err if shown else None)
    return run


@pytest.fixture
def run_scan(tmp_path, monkeypatch):
    monkeypatch.setenv("REPOSITORY", "acme/demo-service")
    monkeypatch.delenv("LAB_TRACEPARENT", raising=False)
    calls = []
    def go(**kw):
        monkeypatch.setattr(scan_mod.subprocess, "run", fake_run(calls, **kw))
        scan_mod.main(tmp_path / "work")
        return calls
    return go


def test_main_clones_builds_scans_and_writes_the_round(tmp_path, run_scan):
    calls = run_scan()
    work = tmp_path / "work"
    clones = [a for a, _ in calls if a[:2] == ["git", "clone"]]
    assert [a[-2] for a in clones] == [f"https://github.com/acme/{n}.git" for n in ("demo-parent", "demo-lib", "demo-service")]
    assert all(a[:5] == ["git", "clone", "-q", "--depth", "1"] for a in clones) and [a[-1] for a in clones] == [str(work.resolve() / "repos" / n) for n in ("demo-parent", "demo-lib", "demo-service")]
    mvns = [(a, kw["cwd"].name) for a, kw in calls if a[0] == "mvn"]
    assert mvns == [(["mvn", "-B", "-ntp", "-q", g, "-DskipTests"], n) for n, g in (("demo-parent", "install"), ("demo-lib", "install"), ("demo-service", "package"))]
    osv_call = next((a, kw) for a, kw in calls if a[0] == "osv-scanner")
    assert osv_call[1]["cwd"] == work.resolve() / "repos" / "demo-service"
    assert json.loads((work / "shas.json").read_text()) == {n: f"sha-{n}" for n in ("demo-parent", "demo-lib", "demo-service")}
    assert re.fullmatch(r"00-[0-9a-f]{32}-[0-9a-f]{16}-01", (work / "traceparent").read_text())
    assert json.loads((work / "osv-scanner.json").read_text()) == osv_for(work.resolve() / "repos" / "demo-service")
    written = {p.name: json.loads(p.read_text()) for p in (work / "events").glob("*.json")}
    assert len(written) == len(BY_ID) and all(e["traceparent"] == (work / "traceparent").read_text() for e in written.values())
    assert all(name == f"{event_name(e)}.json" for name, e in written.items()) and all(e["data"]["manifest_path"] == "target/bom.json" for e in written.values())
    assert "\n" not in next((work / "events").glob("*.json")).read_text() and ", " not in next((work / "events").glob("*.json")).read_text()


def test_main_traceparent_comes_from_env_and_stale_events_are_dropped(tmp_path, run_scan, monkeypatch):
    tp = "00-" + "ab" * 16 + "-" + "cd" * 8 + "-01"
    monkeypatch.setenv("LAB_TRACEPARENT", tp)
    (tmp_path / "work" / "events").mkdir(parents=True)
    (tmp_path / "work" / "events" / "velho.json").write_text("{}")
    run_scan()
    assert not (tmp_path / "work" / "events" / "velho.json").exists() and (tmp_path / "work" / "traceparent").read_text() == tp


def test_main_does_not_clone_what_is_already_in_the_volume(tmp_path, run_scan):
    for n in ("demo-parent", "demo-lib", "demo-service"):
        (tmp_path / "work" / "repos" / n / ".git").mkdir(parents=True)
    calls = run_scan()
    assert not [a for a, _ in calls if a[:2] == ["git", "clone"]]


def test_main_stops_when_clone_or_build_fails(tmp_path, run_scan):
    with pytest.raises(subprocess.CalledProcessError):
        run_scan(clone_rc=128)
    (tmp_path / "work" / "repos").mkdir(parents=True, exist_ok=True)
    with pytest.raises(subprocess.CalledProcessError):  # rev-parse falha: sem SHA não há rodada
        run_scan(rev_rc=128)
    with pytest.raises(SystemExit) as e:
        run_scan(mvn_rc=1)
    msg = str(e.value)
    assert msg.startswith("erro: mvn install em demo-parent falhou:\n") and msg.endswith("Y" * 1000) and "x" * 1000 not in msg and len(msg) == len("erro: mvn install em demo-parent falhou:\n") + 2000


def test_scan_accepts_findings_and_clean_but_not_failure_or_incomplete(tmp_path, monkeypatch):
    calls = []
    for rc in (0, 1):
        monkeypatch.setattr(scan_mod.subprocess, "run", fake_run(calls, osv_rc=rc))
        assert scan_mod.scan(tmp_path) == osv_for(tmp_path)
    args, kw = calls[-1]
    assert args == ["osv-scanner", "scan", "source", "--data-source", "native", "-L", "target/bom.json", "--format", "json"] and kw["cwd"] == tmp_path
    monkeypatch.setattr(scan_mod.subprocess, "run", fake_run(calls, osv_rc=2, osv_stderr="boom"))
    with pytest.raises(SystemExit, match="boom"):  # rc fora de 0 e 1, mesmo sem o aviso de resolução
        scan_mod.scan(tmp_path)
    monkeypatch.setattr(scan_mod.subprocess, "run", fake_run(calls, osv_rc=1, osv_stderr="WARN failed resolution of a:b"))
    with pytest.raises(SystemExit):  # rc 1 (achou vulnerabilidade) mas a árvore ficou incompleta
        scan_mod.scan(tmp_path)
    monkeypatch.setattr(scan_mod.subprocess, "run", fake_run(calls, osv_rc=2, osv_stderr="z" * 3000))
    with pytest.raises(SystemExit) as e:
        scan_mod.scan(tmp_path)
    assert str(e.value) == "erro: osv-scanner falhou ou resolveu a árvore de forma incompleta:\n" + "z" * 2000
