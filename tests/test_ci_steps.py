"""Passos collect e reproduce do CI fixer (ADR-0023, passo 2 do ci-fixer.md): sem modelo, separa falha real de instabilidade."""

import copy
import json
import pathlib
import subprocess
import urllib.request

import pytest

from steps.ci import collect, reproduce

FIX = pathlib.Path(__file__).parent / "fixtures" / "ci"
EVENT = json.loads((FIX / "event.json").read_text())
RUN = json.loads((FIX / "run.json").read_text())
JOBS = (FIX / "jobs.json").read_bytes()
LOG = (FIX / "job-31000000002.log").read_bytes()
BASE = "/repos/open-eda-labs/pay-command-ms/actions"


def api(run=RUN):
    """API gravada: o caminho pedido -> corpo. Caminho fora da gravação falha o teste."""
    answers = {
        f"{BASE}/runs/12345678901/attempts/1": json.dumps(run).encode(),
        f"{BASE}/runs/12345678901/attempts/1/jobs?per_page=100": JOBS,
        f"{BASE}/jobs/31000000002/logs": LOG,
    }
    calls = []

    def get(path):
        calls.append(path)
        return answers[path]
    get.calls = calls
    return get


def event(**data):
    e = copy.deepcopy(EVENT)
    e["data"].update(data)
    return e


def test_collect_keeps_only_failed_jobs_and_failed_steps():
    out, logs = collect.collect(EVENT, api())
    assert out == {
        "pack": "go",
        "repository": "open-eda-labs/pay-command-ms",
        "head_sha": "6e57a21c0ffee0ddba11c0ffee0ddba11c0ffee0",
        "head_branch": "main",
        "jobs": [{"id": 31000000002, "name": "go / go", "failed_steps": ["Run go test -race ./..."]}],
    }
    assert set(logs) == {31000000002}


def test_collect_keeps_only_the_tail_of_the_log():
    _, logs = collect.collect(EVENT, api())
    lines = logs[31000000002].splitlines()
    assert len(lines) == collect.TAIL
    assert "--- FAIL: TestRefundRounding" in logs[31000000002]
    assert lines[-1].endswith("Process completed with exit code 1.")


@pytest.mark.parametrize("data,reason", [
    ({"repository": "open-eda-labs/agent-workflows"}, "repositório fora da lista"),
    ({"head_branch": "ci-fix/1a2b3c"}, "branch do agente"),
    ({"head_branch": "vuln-fix/1a2b3c"}, "branch do agente"),
])
def test_collect_skips_before_calling_the_api(data, reason):
    get = api()
    out, logs = collect.collect(event(**data), get)
    assert out == {"skip": reason} and logs == {}
    assert get.calls == []


@pytest.mark.parametrize("run,reason", [
    ({"head_repository": {"full_name": "someone/pay-command-ms", "fork": True}}, "fork"),
    ({"conclusion": "success"}, "execução não falhou"),
    ({"conclusion": "cancelled"}, "execução não falhou"),
])
def test_collect_skips_on_what_the_api_says(run, reason):
    out, logs = collect.collect(EVENT, api({**RUN, **run}))
    assert out == {"skip": reason} and logs == {}


def test_collect_refuses_event_whose_commit_differs_from_the_api():
    with pytest.raises(SystemExit):
        collect.collect(EVENT, api({**RUN, "head_sha": "0" * 40}))


def test_collect_refuses_event_outside_the_contract():
    with pytest.raises(ValueError, match="alert-event inválido"):
        collect.collect(event(head_sha="6e57a21"), api())


def test_collect_refuses_other_event_types():
    e = copy.deepcopy(EVENT)
    e["type"] = "io.github.open-eda-labs.alert.firing"
    with pytest.raises(SystemExit):
        collect.collect(e, api())


def test_get_sends_the_token_only_to_the_api_host(monkeypatch):
    seen = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"{}"

    def urlopen(req, timeout):
        seen.append((req, timeout))
        return Resp()
    monkeypatch.setenv("GITHUB_TOKEN", "t-fake")
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    assert collect.get("/repos/x/y") == b"{}"
    req, timeout = seen[0]
    assert req.full_url == "https://api.github.com/repos/x/y"
    # O log responde com redirect para URL assinada em outro host: header "unredirected" não segue o redirect.
    assert req.unredirected_hdrs == {"Authorization": "Bearer t-fake"}
    assert "Authorization" not in req.headers
    assert timeout == collect.TIMEOUT_S


def test_collect_main_writes_outputs(tmp_path, monkeypatch):
    (tmp_path / "event.json").write_text(json.dumps(EVENT))
    monkeypatch.setattr(collect, "get", api())
    collect.main(tmp_path)
    out = json.loads((tmp_path / "ci" / "collect.json").read_text())
    assert out["pack"] == "go"
    assert "TestRefundRounding" in (tmp_path / "ci" / "logs" / "31000000002.log").read_text()


def test_collect_main_twice_gives_the_same_result(tmp_path, monkeypatch):
    """Retry do Argo: o passo roda de novo sobre o mesmo /work."""
    (tmp_path / "event.json").write_text(json.dumps(EVENT))
    monkeypatch.setattr(collect, "get", api())
    collect.main(tmp_path)
    first = (tmp_path / "ci" / "collect.json").read_text()
    collect.main(tmp_path)
    assert (tmp_path / "ci" / "collect.json").read_text() == first


def test_collect_main_writes_skip(tmp_path, monkeypatch):
    (tmp_path / "event.json").write_text(json.dumps(event(head_branch="ci-fix/1a2b3c")))
    collect.main(tmp_path)
    assert json.loads((tmp_path / "ci" / "collect.json").read_text()) == {"skip": "branch do agente"}
    assert not (tmp_path / "ci" / "logs").exists()


# --- reproduce ---------------------------------------------------------------

GO_FAIL = """\
--- FAIL: TestRefundRounding (0.00s)
    payments_test.go:88: estorno: esperado 1000 centavos, veio 999
FAIL
FAIL\tgithub.com/open-eda-labs/pay-command-ms\t4.210s
"""


@pytest.mark.parametrize("text,expected", [
    (GO_FAIL, {"test:TestRefundRounding"}),
    (LOG.decode(), {"test:TestRefundRounding"}),
    ("--- FAIL: TestSaga/compensa (0.01s)\n", {"test:TestSaga/compensa"}),
    ("FAIL\tgithub.com/open-eda-labs/pay-command-ms/internal/db [build failed]\n", {"build:github.com/open-eda-labs/pay-command-ms/internal/db"}),
    ("FAIL\tgithub.com/x/y [setup failed]\n", {"build:github.com/x/y"}),
    ("==================\nWARNING: DATA RACE\nRead at 0x00c000\n", {"race"}),
    ("ok  \tgithub.com/x/y\t0.01s\n", set()),
])
def test_go_failures(text, expected):
    assert reproduce.failures("go", text) == expected


@pytest.mark.parametrize("ci,code,local,outcome", [
    ({"test:TestA"}, 1, {"test:TestA", "test:TestB"}, "same"),
    ({"test:TestA"}, 0, set(), "passed"),
    ({"test:TestA"}, 1, {"test:TestB"}, "different"),
    ({"test:TestA"}, 1, set(), "different"),
    (set(), 1, set(), "different"),
])
def test_outcome(ci, code, local, outcome):
    assert reproduce.outcome(ci, code, local) == outcome


def git(*args, cwd):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, check=True, capture_output=True)


def go_repo(tmp_path, want):
    """Repositório Go mínimo com um teste: `want` é o valor esperado pelo teste (1000 passa, 999 falha)."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "go.mod").write_text("module example.test/pay\n\ngo 1.22\n")
    (src / "pay.go").write_text("package pay\n\nfunc Refund(c int64) int64 { return c }\n")
    (src / "pay_test.go").write_text(
        "package pay\n\nimport \"testing\"\n\n"
        f"func TestRefundRounding(t *testing.T) {{\n\tif got := Refund(1000); got != {want} {{\n\t\tt.Fatalf(\"esperado {want}, veio %d\", got)\n\t}}\n}}\n")
    git("init", "-q", cwd=src)
    git("add", ".", cwd=src)
    git("commit", "-qm", "c", cwd=src)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src, capture_output=True, text=True, check=True).stdout.strip()
    # Um commit depois do evento: o reproduce precisa rodar no commit do evento, não na ponta da branch.
    (src / "README").write_text("depois\n")
    git("add", ".", cwd=src)
    git("commit", "-qm", "depois", cwd=src)
    return f"file://{src}", sha


def work_with(tmp_path, sha, log=LOG):
    w = tmp_path / "work"
    (w / "ci" / "logs").mkdir(parents=True)
    collected = {"pack": "go", "repository": "open-eda-labs/pay-command-ms", "head_sha": sha, "head_branch": "main",
                 "jobs": [{"id": 31000000002, "name": "go / go", "failed_steps": ["Run go test -race ./..."]}]}
    (w / "ci" / "collect.json").write_text(json.dumps(collected))
    (w / "ci" / "logs" / "31000000002.log").write_bytes(log)
    return w


@pytest.mark.parametrize("want,outcome,code", [(999, "same", 1), (1000, "passed", 0)])
def test_reproduce_runs_the_pack_command_on_the_event_commit(tmp_path, want, outcome, code):
    url, sha = go_repo(tmp_path, want)
    w = work_with(tmp_path, sha)
    reproduce.main(w, url=url)
    out = json.loads((w / "ci" / "reproduce.json").read_text())
    assert out["outcome"] == outcome
    assert out["command"] == ["go", "test", "-race", "./..."]
    assert out["exit_code"] == code
    assert out["ci_failures"] == ["test:TestRefundRounding"]
    assert out["local_failures"] == (["test:TestRefundRounding"] if want == 999 else [])
    assert (w / "repo" / "README").exists() is False
    assert (w / "ci" / "reproduce.log").read_text()


def test_reproduce_skips_when_collect_skipped(tmp_path):
    w = tmp_path / "work"
    (w / "ci").mkdir(parents=True)
    (w / "ci" / "collect.json").write_text(json.dumps({"skip": "fork"}))
    reproduce.main(w, url="file:///nada")
    assert json.loads((w / "ci" / "reproduce.json").read_text()) == {"skip": "fork"}


@pytest.mark.parametrize("partial,log", [(b"--- FAIL: TestRefundRounding", "--- FAIL: TestRefundRounding"), (None, "")])
def test_reproduce_timeout_is_different_not_passed(tmp_path, monkeypatch, partial, log):
    url, sha = go_repo(tmp_path, 999)
    w = work_with(tmp_path, sha)

    def slow(*a, **k):
        raise subprocess.TimeoutExpired(reproduce.COMMANDS["go"], reproduce.TIMEOUT_S, output=partial)
    monkeypatch.setattr(reproduce, "run_pack", slow)
    reproduce.main(w, url=url)
    out = json.loads((w / "ci" / "reproduce.json").read_text())
    assert out["outcome"] == "different" and out["exit_code"] is None
    assert (w / "ci" / "reproduce.log").read_text() == log


def test_checkout_fails_loudly_and_quietly_on_unknown_commit(tmp_path, capfd):
    url, _ = go_repo(tmp_path, 1000)
    with pytest.raises(subprocess.CalledProcessError):
        reproduce.checkout(url, "0" * 40, tmp_path / "repo")
    assert capfd.readouterr() == ("", "")
