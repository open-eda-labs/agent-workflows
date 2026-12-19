import json
import pathlib
import re
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from steps.common import recommendation
from steps.fix import fix
from steps.scan.scan import events

OSV = json.loads((pathlib.Path(__file__).parent / "fixtures" / "osv-scanner.json").read_text())
EVENTS = events(OSV, "open-eda-labs/demo-service", "/work/repo", datetime(2026, 11, 15, tzinfo=timezone.utc))
PARENT_POM = """<project>
  <artifactId>demo-parent</artifactId>
  <version>1.0.0</version>
  <properties><log4j2.version>2.14.1</log4j2.version></properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson</groupId>
        <artifactId>jackson-bom</artifactId>
        <version>${jackson.version}</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
      <dependency>
        <groupId>org.apache.logging.log4j</groupId>
        <artifactId>log4j-core</artifactId>
        <version>${log4j2.version}</version>
      </dependency>
      <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-text</artifactId>
        <version>1.9</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
"""


pytestmark = pytest.mark.usefixtures("strict_rmtree")  # vale para todos os testes do fix


def ev(package, version, advisory="GHSA-599f-7c49-w659"):
    e = json.loads(json.dumps(EVENTS[0]))
    e["data"].update(package=package, installed_version=version, advisory_id=advisory)
    e["id"] = f"{advisory}:open-eda-labs/demo-service:{package}"
    return e


@pytest.mark.parametrize("v", ["2.0.0-alpha1", "1.0.0-beta-2", "5.0.0-RC1", "5.0.0.RC1", "3.0.0-M4", "3.0.0.M4", "12.1.0.beta0", "4.0.0-alpha.1.2", "1.0-SNAPSHOT",
                               "2.0.0-rc-1", "1.0.0-preview3", "2.5.0.CR2", "7.0.0-ea", "1.0-dev-3", "2.0-nightly"])
def test_pre_release_is_ignored(v):
    assert re.fullmatch(fix.PRE_RELEASE, v)


@pytest.mark.parametrize("v", ["9.4.40.v20210413", "33.8.0-jre", "20260814", "2.26.1", "1.0.0.Final", "5.3.39", "4.5.13", "1.10.0", "6.0.0", "2.0.0-android", "1.4.0.RELEASE"])
def test_release_is_kept(v):
    assert not re.fullmatch(fix.PRE_RELEASE, v)


def test_units_pick_carrier_and_family():
    us = {u["key"]: u for u in fix.units([ev("org.apache.logging.log4j:log4j-core", "2.14.1"), ev("org.apache.logging.log4j:log4j-api", "2.14.1"),
                                          ev("com.fasterxml.jackson.core:jackson-databind", "2.13.2"), ev("com.fasterxml.jackson.core:jackson-core", "2.13.2"),
                                          ev("org.apache.commons:commons-text", "1.9"), ev("net.minidev:json-smart", "2.5.0")], PARENT_POM)}
    assert us["com.fasterxml.jackson@2.13.2"]["carriers"] == {("com.fasterxml.jackson", "jackson-bom")}  # membro de BOM sobe o BOM
    assert len(us["com.fasterxml.jackson@2.13.2"]["packages"]) == 2
    assert us["org.apache.logging.log4j@2.14.1"]["carriers"] == {("org.apache.logging.log4j", "log4j-core"), ("org.apache.logging.log4j", "log4j-api")}
    assert us["org.apache.commons@1.9"]["carriers"] == {("org.apache.commons", "commons-text")}
    assert us["net.minidev@2.5.0"]["carriers"] == {("net.minidev", "json-smart")}  # transitivo: passa a ser fixado no parent
    assert len(us) == 4


def test_edit_parent_builds_plugin_commands(tmp_path, monkeypatch):
    (tmp_path / "pom.xml").write_text(PARENT_POM)
    calls = []
    monkeypatch.setattr(fix, "plugin", lambda cwd, goal, *a: calls.append((goal, *a)))
    us = fix.units([ev("org.apache.logging.log4j:log4j-core", "2.14.1"), ev("com.fasterxml.jackson.core:jackson-core", "2.13.2"), ev("net.minidev:json-smart", "2.5.0")], PARENT_POM)
    fix.edit_parent(tmp_path, us)
    ignore = f"-Dmaven.version.ignore={fix.PRE_RELEASE}"
    assert calls == [
        ("use-latest-releases", "-Dincludes=com.fasterxml.jackson:jackson-bom,net.minidev:json-smart,org.apache.logging.log4j:log4j-core", ignore),
        ("update-properties", "-DincludeProperties=jackson.version,log4j2.version", ignore),
    ]
    text = (tmp_path / "pom.xml").read_text()  # o transitivo entrou com versão 0 para o plugin trocar
    assert "<artifactId>json-smart</artifactId>\n        <version>0</version>" in text and text.count("json-smart") == 1


def test_plugin_command_and_single_retry_layer(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(fix, "mvn", lambda cwd, *a: seen.append(a) or (0, "", False))
    fix.plugin(tmp_path, "set", "-DnewVersion=1.0.1")
    assert seen == [(f"{fix.PLUGIN}:set", "-DgenerateBackupPoms=false", "-DnewVersion=1.0.1")] and "2.19.1" in fix.PLUGIN
    for answer in ((1, "ArrayIndexOutOfBoundsException", False), (0, "Could not transfer metadata x from/to central", True)):
        seen.clear()
        monkeypatch.setattr(fix, "mvn", lambda cwd, *a, answer=answer: seen.append(a) or answer)
        with pytest.raises(SystemExit):  # resultado incompleto ou falha é infraestrutura, nunca "limpo"; o plugin não repete por cima do mvn
            fix.plugin(tmp_path, "set")
        assert len(seen) == 1


def test_mvn_retries_central_429_then_succeeds(monkeypatch, tmp_path):
    answers = iter([(1, "status code: 429"), (0, "ok")])
    monkeypatch.setattr(fix.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=(x := next(answers))[0], stdout=x[1], stderr=""))
    monkeypatch.setattr(fix, "WAIT", 0)
    assert fix.mvn(tmp_path, "-q", "verify") == (0, "ok", False)
    monkeypatch.setattr(fix.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="Could not find artifact a:b:1", stderr=""))
    assert fix.mvn(tmp_path, "-q", "verify")[2] is True  # persistente depois das tentativas: sinalizado como infra


def test_summary_drops_noise_and_local_paths():
    log = "[ERROR] COMPILATION ERROR :\n[ERROR] /tmp/x/y/demo-lib/src/A.java:[3,1] cannot find symbol\n[ERROR] -> [Help 1]\n"
    assert fix.summary(log) == "demo-lib/src/A.java:[3,1] cannot find symbol"


def sh(d, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=d, check=True, capture_output=True, text=True).stdout.strip()


def git_repo(path, changed):
    path.mkdir(parents=True)
    run = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=path, check=True, capture_output=True)
    run("init", "-b", "main")
    pom = lambda v: f"<artifactId>{path.name}</artifactId>\n<version>{v}</version>\n"
    (path / "pom.xml").write_text(pom("1.0.0"))
    run("add", ".")
    run("commit", "-m", "base")
    if changed:
        (path / "pom.xml").write_text(pom("1.0.1"))


@pytest.fixture
def world(tmp_path):
    ins = tmp_path / "in"
    (ins / "events").mkdir(parents=True)
    for e in EVENTS:
        (ins / "events" / f"{fix.event_name(e)}.json").write_text(json.dumps(e))
    for r in fix.REPOS:
        git_repo(ins / "repos" / r, False)
    (ins / "repos" / fix.PARENT / "pom.xml").write_text(PARENT_POM)
    shas = {}
    for r in fix.REPOS:
        d = ins / "repos" / r
        sh(d, "add", "."), sh(d, "commit", "-q", "--allow-empty", "-m", "scan")
        shas[r] = sh(d, "rev-parse", "HEAD")
        (d / "depois.txt").write_text("main avançou depois do scan")  # o fix tem de voltar ao SHA de shas.json
        sh(d, "add", "."), sh(d, "commit", "-qm", "depois")
    (ins / "shas.json").write_text(json.dumps(shas))
    return ins


def fake_trial(tmp_path, red, together=(), residual=(), needs=None):
    """Executor falso: build vermelho para as chaves em `red`, para `together` só quando juntas, para `needs` {k: outra} sem a outra;
    advisory sobrando nos pacotes de `residual`."""
    def mk(us):
        d = pathlib.Path(tempfile.mkdtemp(dir=tmp_path))  # as provas sozinhas rodam em paralelo: nome único sem contador
        for r in fix.REPOS:
            git_repo(d / r, bool(us))
        return d

    def trial(base, us, keep=False):
        keys = {u["key"] for u in us}
        bad = next((k for k in sorted(u["key"] for u in us if "patch" not in u) if k in red), None)  # patch do gancho conserta a unidade
        if bad:
            return {"ok": False, "repo": "demo-lib", "kind": "tests", "log": f"[ERROR] Tests run: 3, Failures: 1 em {bad} (falha na ação)", "dir": mk(us) if keep else None}
        lacking = next((k for k in sorted(keys) if (needs or {}).get(k) not in keys | {None}), None)
        if lacking:
            return {"ok": False, "repo": "demo-lib", "kind": "tests", "log": f"[ERROR] NoClassDefFound em {lacking}", "dir": None}
        if set(together) <= keys and together:
            return {"ok": False, "repo": "demo-service", "kind": "build", "log": "[ERROR] cannot find symbol", "dir": None}
        d = mk(us)
        pk = [p for u in us for p in u["packages"]]
        osv = {"results": [{"packages": [{"package": {"name": p}, "vulnerabilities": [{"id": e["data"]["advisory_id"]} for e in EVENTS if e["data"]["package"] == p] if p in residual else []} for p in pk]}]}
        return {"ok": True, "osv": osv, "versions": {p: "9.9.9" for p in pk}, "dir": d if keep else None}
    return trial


def run_main(world, tmp_path, monkeypatch, plan=({}, {}), out=None, scratch=None, **kw):
    monkeypatch.setattr(fix, "trial", fake_trial(scratch or tmp_path, **kw))
    monkeypatch.setattr(fix, "release", lambda repo: None)
    monkeypatch.setattr(fix, "release_plan", lambda base, tags: plan)  # sem release nova por padrão
    out = out or tmp_path / "out"
    fix.main(world, out)
    return out, json.loads((out / "result.json").read_text())


def status(result):
    return {p["package"].split(":")[1]: (p["status"], p.get("repo"), p.get("kind")) for p in result["packages"]}


def test_loop_reverts_failing_unit_and_ends_green(world, tmp_path, monkeypatch, capsys):
    out, result = run_main(world, tmp_path, monkeypatch, red={"org.json@20220320"}, residual={"org.eclipse.jetty:jetty-server"})
    s = status(result)
    assert s["json"] == ("voltou", "demo-lib", "tests")
    assert s["jetty-server"][0] == "sem_correcao" and s["commons-text"][0] == "corrigido" and s["log4j-core"][0] == "corrigido"
    assert result["advisories_restantes"] == sum(e["data"]["package"] == "org.eclipse.jetty:jetty-server" for e in EVENTS)
    assert capsys.readouterr().out.strip() == "ready"
    for r in (fix.PARENT, fix.LIB):  # um patch.diff por repositório alterado; o serviço não tem release a que apontar
        assert (out / r / "patch.diff").read_text().startswith("diff --git")
    assert not (out / fix.SERVICE).exists()
    assert result["versions"] == {"demo-parent": "1.0.1", "demo-lib": "1.0.1"}
    shas = json.loads((world / "shas.json").read_text())
    assert json.loads((out / "shas.json").read_text()) == shas  # o publish trabalha nos mesmos SHAs
    assert all(sh(world / "repos" / r, "rev-parse", "HEAD") == shas[r] and not (world / "repos" / r / "depois.txt").exists() for r in fix.REPOS)


def test_recommendations_one_per_advisory(world, tmp_path, monkeypatch):
    out, result = run_main(world, tmp_path, monkeypatch, red={"org.json@20220320"}, residual={"org.eclipse.jetty:jetty-server"})
    recs = {json.loads(p.read_text())["fix"]["package"].split(":")[1]: json.loads(p.read_text()) for p in (out / "recommendations").glob("*.json")}
    assert recs["json"]["status"] == "failed" and recs["json"]["failure_reason"] == "tests_failed"
    assert recs["jetty-server"]["status"] == "no_change" and recs["jetty-server"]["fix"]["rescan"] == "still_vulnerable"
    fixed = {json.loads((world / "events" / p.name).read_text())["data"]["package"] for p in (out / "fixes").glob("*.json")}
    assert "org.apache.commons:commons-text" in fixed and "org.json:json" not in fixed
    assert not any(r["status"] == "pr_opened" for r in recs.values())  # o pr_opened é do publish
    n_events = len(list((world / "events").glob("*.json")))
    assert len(list((out / "recommendations").glob("*.json"))) + len(list((out / "fixes").glob("*.json"))) == n_events


def test_loop_bisects_combination_failure(world, tmp_path, monkeypatch):
    # commons-text e json-smart passam sozinhas e quebram juntas: a bisseção tira uma e a combinação fecha
    out, result = run_main(world, tmp_path, monkeypatch, red=set(), together={"org.apache.commons@1.9", "net.minidev@2.5.0"})
    s = status(result)
    assert [v[0] for k, v in s.items() if k in ("commons-text", "json-smart")].count("voltou") == 1
    back = next(v for v in s.values() if v[0] == "voltou")
    assert back[1:] == ("demo-service", "build")
    assert all(v[0] == "corrigido" for v in s.values() if v[0] != "voltou")


def test_unit_that_needs_another_is_adopted_in_context(world, tmp_path, monkeypatch):
    # commons-compress pede um commons-io novo: sozinho quebra, sobre o conjunto verde passa
    out, result = run_main(world, tmp_path, monkeypatch, red=set(), needs={"org.json@20220320": "org.apache.commons@1.9"})
    row = next(p for p in result["packages"] if p["package"] == "org.json:json")
    assert row["status"] == "corrigido" and row["sozinho"] == "tests em demo-lib"


def test_nothing_closes_ends_on_base_without_patch(world, tmp_path, monkeypatch, capsys):
    keys = {u["key"] for u in fix.units(EVENTS, PARENT_POM)}
    out, result = run_main(world, tmp_path, monkeypatch, red=keys)
    assert {v[0] for v in status(result).values()} == {"voltou"} and result["versions"] == {}
    assert capsys.readouterr().out.strip() == "done" and not list(out.glob("*/patch.diff"))


def test_n2_hook_patch_is_kept_and_retried(world, tmp_path, monkeypatch):
    hook = tmp_path / "hook.sh"
    hook.write_text('#!/bin/sh\ntest -f "$1/error.log" && test -d "$1/repo" && printf "x" > "$2/patch.diff"\n')
    hook.chmod(0o755)
    monkeypatch.setenv("N2_HOOK", str(hook))
    u = {"key": "k", "carriers": set(), "packages": {}}
    bad = tmp_path / "bad"
    git_repo(bad / "demo-lib", True)
    calls = []
    monkeypatch.setattr(fix, "trial", lambda base, us, keep=False: calls.append(us[0].get("patch")) or {"ok": True, "dir": None})
    r = fix.n2({}, [], u, {"ok": False, "repo": "demo-lib", "kind": "tests", "log": "falhou", "dir": bad})
    assert r["ok"] and u["patch"] == {"demo-lib": "x"} and calls == [{"demo-lib": "x"}]
    monkeypatch.delenv("N2_HOOK")  # sem gancho a prova vermelha segue
    assert fix.n2({}, [], {"key": "k"}, {"ok": False, "dir": None})["ok"] is False


def hook(tmp_path, body):
    h = tmp_path / "hook.sh"
    h.write_text(f"#!/bin/sh\n{body}\n")
    h.chmod(0o755)
    return str(h)


def levels(out):
    return {json.loads((out / "fixes" / p.name).read_text()).get("to_version", p.name): json.loads((out / "fixes" / p.name).read_text())["level"] for p in (out / "fixes").glob("*.json")}


@pytest.mark.parametrize("body", ['printf x > "$2/patch.diff"; exit 1', "exit 3", "sleep 5"])
def test_n2_hook_failure_or_timeout_is_not_resolved_and_round_goes_on(world, tmp_path, monkeypatch, body):
    monkeypatch.setenv("N2_HOOK", hook(tmp_path, body))
    monkeypatch.setattr(fix, "HOOK_TIMEOUT", 0.3)
    out, result = run_main(world, tmp_path, monkeypatch, red={"org.json@20220320"})
    s = status(result)
    assert s["json"] == ("voltou", "demo-lib", "tests") and s["commons-text"][0] == "corrigido"  # a unidade volta, a rodada segue


def test_level_is_n2_only_when_the_hook_patch_made_it_green(world, tmp_path, monkeypatch):
    monkeypatch.setenv("N2_HOOK", hook(tmp_path, 'printf x > "$2/patch.diff"'))
    out, result = run_main(world, tmp_path, monkeypatch, red={"org.json@20220320"})
    by_pkg = {p["package"]: p for p in result["packages"]}
    assert by_pkg["org.json:json"]["status"] == "corrigido"
    lv = {}
    for f in (out / "fixes").glob("*.json"):
        pkg = json.loads((world / "events" / f.name).read_text())["data"]["package"]
        lv[pkg] = json.loads(f.read_text())["level"]
    assert lv["org.json:json"] == "N2" and lv["org.apache.commons:commons-text"] == "N1"


def test_n2_level_needs_prompt_and_model_in_the_recommendation(monkeypatch):
    fixb = {"level": "N2", "to_version": "1.10.0", "ci_status": "pending", "rescan": "clean", "evidence": [{"collector": "osv-scanner", "query_id": "q", "value": "v"}]}
    monkeypatch.delenv("N2_PROMPT", raising=False)
    with pytest.raises(ValueError):  # contrato: level N2 exige versions.prompt e versions.model
        recommendation(EVENTS[0], "pr_opened", fixb, pr_number=1, patch_sha256="a" * 64)
    monkeypatch.setenv("N2_PROMPT", "vuln-fix.v1")
    monkeypatch.setenv("N2_MODEL", "qwen3:4b")
    assert recommendation(EVENTS[0], "pr_opened", fixb, pr_number=1, patch_sha256="a" * 64)["versions"]["model"] == "qwen3:4b"


def test_too_many_rounds_falls_back_to_greedy_not_to_nothing(world, tmp_path, monkeypatch):
    monkeypatch.setattr(fix, "MAX_VOLTAS", 0)
    out, result = run_main(world, tmp_path, monkeypatch, red=set(), together={"org.apache.commons@1.9", "net.minidev@2.5.0"})
    s = status(result)
    assert [v[0] for k, v in s.items() if k in ("commons-text", "json-smart")].count("voltou") == 1  # uma por vez: só a que quebra o conjunto sai
    assert sum(v[0] == "corrigido" for v in s.values()) == len(s) - 1 and result["versions"]


def test_residual_collects_ids_and_aliases():
    left = fix.residual({"results": [{"packages": [{"package": {"name": "a:b"}, "vulnerabilities": [{"id": "GHSA-1", "aliases": ["CVE-1"]}]}, {"package": {"name": "c:d"}}]}]})
    assert left == {"a:b": {"GHSA-1", "CVE-1"}, "c:d": set()}


def test_patch_version():
    assert fix.patch_version("1.0.0") == "1.0.1" and fix.patch_version("1.0.9") == "1.0.10"


LS = "aaa\trefs/tags/v1.0.0\nbbb\trefs/tags/v1.0.1\nbbb\trefs/tags/v1.0.1^{}\nccc\trefs/tags/v1.0.10\nddd\trefs/tags/v2.0.0-rc1\neee\trefs/tags/v3.0\nfff\trefs/tags/release-9.9.9\nggg\trefs/tags/v1.0.2-beta.1\nhhh\trefs/heads/v8.8.8\n"


def test_latest_tag_is_highest_stable_ignoring_prerelease_and_odd_tags():
    assert fix.latest_tag(LS) == "1.0.10"  # 1.0.10 > 1.0.2 na ordem numérica; v2.0.0-rc1, v3.0, release-9.9.9 e branch ficam de fora
    assert fix.latest_tag("") is None and fix.latest_tag("a\trefs/tags/v1.0.0-rc1\n") is None


def poms(tmp_path, svc=("1.0.0", "1.0.0"), lib_parent="1.0.1"):
    """Três repositórios com só o pom.xml: `svc` = (<parent>, demo-lib.version) do serviço."""
    block = lambda v: f"<parent>\n<groupId>labs.demo</groupId>\n<artifactId>demo-parent</artifactId>\n<version>{v}</version>\n</parent>\n"
    for r, text in {"demo-parent": "<artifactId>demo-parent</artifactId>\n<version>1.0.1</version>\n",
                    "demo-lib": block(lib_parent) + "<artifactId>demo-lib</artifactId>\n<version>1.0.1</version>\n",
                    "demo-service": block(svc[0]) + f"<artifactId>demo-service</artifactId>\n<version>0.1.0</version>\n<properties><demo-lib.version>{svc[1]}</demo-lib.version></properties>\n"}.items():
        (tmp_path / r).mkdir()
        (tmp_path / r / "pom.xml").write_text(text)
    return {r: tmp_path / r for r in fix.REPOS}


def test_release_plan_service_follows_new_tags(tmp_path):
    edits, v = fix.release_plan(poms(tmp_path), ("1.0.1", "1.0.1"))
    assert edits == {"demo-service": [("update-parent", "-DparentVersion=[1.0.1]"), ("set-property", "-Dproperty=demo-lib.version", "-DnewVersion=1.0.1")]}
    assert v == {"demo-parent": "1.0.1", "demo-lib": "1.0.1"}


def test_release_plan_only_what_is_newer(tmp_path):
    edits, v = fix.release_plan(poms(tmp_path, svc=("1.0.1", "1.0.0")), ("1.0.1", "1.0.1"))
    assert edits == {"demo-service": [("set-property", "-Dproperty=demo-lib.version", "-DnewVersion=1.0.1")]} and v["demo-parent"] == "1.0.1"


@pytest.mark.parametrize("tags", [("1.0.0", "1.0.0"), (None, None), ("0.9.0", "1.0.0")])
def test_release_plan_nothing_new(tmp_path, tags):  # igual, sem tag ou tag mais velha que o referenciado
    assert fix.release_plan(poms(tmp_path), tags) == ({}, {})


def test_release_plan_lib_behind_parent_goes_first(tmp_path):
    edits, v = fix.release_plan(poms(tmp_path, lib_parent="1.0.0"), ("1.0.1", "1.0.1"))
    assert list(edits) == ["demo-lib", "demo-service"] and edits["demo-service"] == []
    assert edits["demo-lib"] == [("update-parent", "-DparentVersion=[1.0.1]"), ("set", "-DnewVersion=1.0.2")] and v == {"demo-parent": "1.0.1", "demo-lib": "1.0.2"}


def test_release_plan_lib_already_on_parent_tag_does_not_block_service(tmp_path):
    edits, _ = fix.release_plan(poms(tmp_path), ("1.0.1", "1.0.1"))
    assert list(edits) == ["demo-service"]


def test_release_reads_remote_tags_from_local_remote(tmp_path, monkeypatch):
    r = tmp_path / "demo-parent"
    r.mkdir()
    sh(r, "init", "-b", "main"), sh(r, "commit", "-q", "--allow-empty", "-m", "x")
    for t in ("v1.0.0", "v1.0.1", "v1.1.0-rc1"):
        sh(r, "tag", t)
    monkeypatch.setattr(fix, "REMOTE", str(tmp_path))
    assert fix.release("demo-parent") == "1.0.1"
    with pytest.raises(SystemExit):
        fix.release("inexistente")


SERVICE_ROUND = ({"demo-service": [("update-parent", "-DparentVersion=[1.0.1]")]}, {"demo-parent": "1.0.1", "demo-lib": "1.0.1"})


def test_service_round_green_writes_only_service_patch(world, tmp_path, monkeypatch, capsys):
    out, result = run_main(world, tmp_path, monkeypatch, plan=SERVICE_ROUND, red=set(), residual={"org.eclipse.jetty:jetty-server"})
    assert capsys.readouterr().out.strip() == "ready" and result["versions"] == SERVICE_ROUND[1]
    assert (out / fix.SERVICE / "patch.diff").read_text().startswith("diff --git")
    s = status(result)
    assert s["commons-text"][0] == "corrigido" and s["jetty-server"][0] == "sem_correcao" and len(result["packages"]) == len({e["data"]["package"] for e in EVENTS})


def test_service_round_that_breaks_has_no_service_patch_without_hook(world, tmp_path, monkeypatch, capsys):
    out, result = run_main(world, tmp_path, monkeypatch, plan=SERVICE_ROUND, red={"release"})
    assert capsys.readouterr().out.strip() == "done" and not list(out.glob("*/patch.diff")) and result["versions"] == {}
    assert {v[0] for v in status(result).values()} == {"voltou"}
    recs = [json.loads(p.read_text()) for p in (out / "recommendations").glob("*.json")]
    assert len(recs) == len(EVENTS) and {r["status"] for r in recs} == {"failed"}


def test_service_round_n2_hook_patch_makes_it_green(world, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("N2_HOOK", hook(tmp_path, 'printf x > "$2/patch.diff"'))
    out, result = run_main(world, tmp_path, monkeypatch, plan=SERVICE_ROUND, red={"release"})
    assert capsys.readouterr().out.strip() == "ready" and (out / fix.SERVICE / "patch.diff").exists()
    assert set(levels(out).values()) == {"N2"}


def test_lib_round_has_lib_patch_and_no_recommendations(world, tmp_path, monkeypatch, capsys):
    plan = ({"demo-lib": [("update-parent", "-DparentVersion=[1.0.1]")], "demo-service": []}, {"demo-parent": "1.0.1", "demo-lib": "1.0.2"})
    out, result = run_main(world, tmp_path, monkeypatch, plan=plan, red=set())
    assert capsys.readouterr().out.strip() == "ready" and result["packages"] == [] and not list((out / "fixes").glob("*.json")) and not list((out / "recommendations").glob("*.json"))
    assert (out / fix.LIB / "patch.diff").read_text().startswith("diff --git")


def test_trial_pins_the_exact_parent_it_just_installed(world, monkeypatch):
    # sem colchetes, update-parent escolhe o maior parent que achar (~/.m2 ou GitHub Packages) e a prova fica verde por engano
    base = {r: world / "repos" / r for r in fix.REPOS}
    pv = fix.patch_version(fix.own_version(base[fix.PARENT], fix.PARENT))
    calls = []
    monkeypatch.setattr(fix, "edit_parent", lambda p, us: None)
    monkeypatch.setattr(fix, "plugin", lambda cwd, goal, *a: calls.append((cwd.name, goal, *a)))
    monkeypatch.setattr(fix, "mvn", lambda cwd, *a: (1, "[ERROR] boom", False) if cwd.name == fix.SERVICE else (0, "", False))
    r = fix._trial(base, [], False)
    assert not r["ok"] and r["repo"] == fix.SERVICE
    assert [c for c in calls if c[1] == "update-parent"] == [
        (fix.LIB, "update-parent", f"-DparentVersion=[{pv}]"),
        (fix.SERVICE, "update-parent", f"-DparentVersion=[{pv}]"),
    ]


# --- mvn, plugin, release: o que o código pede ao subprocesso e o que ele mostra quando falha ---

def test_mvn_runs_in_cwd_capturing_text_and_does_not_retry_a_green_log(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(fix.subprocess, "run", lambda args, **kw: seen.append((args, kw)) or SimpleNamespace(returncode=0, stdout="Could not find artifact ", stderr="a:b"))
    assert fix.mvn(tmp_path, "-q", "verify") == (0, "Could not find artifact a:b", False)  # rc 0: texto de erro de rede no log não é infra nem repete
    local = ["-Daether.enhancedLocalRepository.split=true", "-Daether.syncContext.named.factory=file-lock", "-Daether.syncContext.named.nameMapper=file-gav",
             f"-Daether.enhancedLocalRepository.localPrefix=installed/{tmp_path.parent.name}"]  # cwd é <prova>/<repositório>
    assert seen == [(["mvn", "-B", "-ntp", *local, "-q", "verify"], {"cwd": tmp_path, "capture_output": True, "text": True, "timeout": 1800})]


def test_alone_proofs_run_side_by_side_and_keep_their_keys(monkeypatch):
    gate = threading.Barrier(fix.PROVAS, timeout=5)  # só abre com PROVAS provas ao mesmo tempo; em série estoura o tempo
    monkeypatch.setattr(fix, "trial", lambda base, us, keep=False: gate.wait() is None or {"ok": us[0]["key"] != "k1", "key": us[0]["key"], "keep": keep})
    us = [{"key": f"k{i}"} for i in range(fix.PROVAS)]
    alone = fix.solo({}, us)
    assert list(alone) == [u["key"] for u in us]
    assert all(r["key"] == k and r["keep"] is False and r["ok"] == (k != "k1") for k, r in alone.items())


def test_n2_hook_builds_with_the_failed_proof_local_repo(tmp_path, monkeypatch):
    monkeypatch.setenv("N2_HOOK", hook(tmp_path, 'printf %s "$MAVEN_ARGS" > "$2/patch.diff"'))
    monkeypatch.setenv("MAVEN_ARGS", "-s /etc/maven/settings.xml")
    monkeypatch.setattr(fix, "trial", lambda base, us, keep=False: {"ok": True, "dir": None})
    bad = tmp_path / "prova1"
    git_repo(bad / "demo-lib", True)
    u = {"key": "k"}
    fix.n2({}, [], u, {"ok": False, "repo": "demo-lib", "kind": "tests", "log": "falhou", "dir": bad})
    assert u["patch"]["demo-lib"] == " ".join(["-s /etc/maven/settings.xml", *fix.local_repo(bad)])  # o parent que a prova instalou fica visível
    assert fix.local_repo(bad)[-1] == "-Daether.enhancedLocalRepository.localPrefix=installed/prova1"


def test_mvn_waits_longer_after_each_infra_failure(monkeypatch, tmp_path):
    sleeps = []
    monkeypatch.setattr(fix.time, "sleep", sleeps.append)
    monkeypatch.setattr(fix, "WAIT", 10)
    monkeypatch.setattr(fix.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="status code: 429", stderr=""))
    assert fix.mvn(tmp_path, "verify") == (1, "status code: 429", True)
    assert sleeps == [10, 20, 30]


def test_mvn_does_not_retry_a_real_build_failure_or_a_timeout(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(fix.subprocess, "run", lambda *a, **k: calls.append(1) or SimpleNamespace(returncode=1, stdout="[ERROR] cannot find symbol", stderr=""))
    assert fix.mvn(tmp_path, "verify") == (1, "[ERROR] cannot find symbol", False) and len(calls) == 1

    def timeout(*a, **k):
        raise subprocess.TimeoutExpired("mvn", 1800)
    monkeypatch.setattr(fix.subprocess, "run", timeout)
    assert fix.mvn(tmp_path, "verify") == (124, "timeout", False)


def test_plugin_failure_shows_the_end_of_the_log(monkeypatch, tmp_path):
    monkeypatch.setattr(fix, "mvn", lambda cwd, *a: (1, "x" * 3000 + "FIM", False))
    with pytest.raises(SystemExit) as e:
        fix.plugin(tmp_path, "set")
    assert str(e.value) == "erro: versions:set falhou ou ficou incompleto:\n" + ("x" * 3000 + "FIM")[-2000:]


def test_release_failure_shows_the_end_of_stderr(monkeypatch):
    monkeypatch.setattr(fix.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=128, stdout="", stderr="e" * 900 + "FIM"))
    with pytest.raises(SystemExit) as e:
        fix.release("demo-lib")
    assert str(e.value) == "erro: git ls-remote --tags de demo-lib falhou:\n" + ("e" * 900 + "FIM")[-500:]


def test_apply_applies_a_patch_and_fails_loud_on_a_bad_one(tmp_path):
    git_repo(tmp_path / "r", True)
    patch = sh(tmp_path / "r", "diff", "--no-color") + "\n"
    sh(tmp_path / "r", "checkout", "pom.xml")
    fix.apply(tmp_path / "r", patch)
    assert "1.0.1" in (tmp_path / "r" / "pom.xml").read_text()
    with pytest.raises(subprocess.CalledProcessError):
        fix.apply(tmp_path / "r", patch)  # já aplicado: não aplica de novo


def test_release_plan_returns_the_exact_versions_the_pr_cites(tmp_path):
    _, v = fix.release_plan(poms(tmp_path, svc=("1.0.1", "1.0.0")), ("1.0.1", "1.0.1"))
    assert v == {"demo-parent": "1.0.1", "demo-lib": "1.0.1"}
    (tmp_path / "b").mkdir()
    edits, v = fix.release_plan(poms(tmp_path / "b", svc=("1.0.0", "1.0.0")), ("1.0.0", "1.0.1"))
    assert edits == {"demo-service": [("set-property", "-Dproperty=demo-lib.version", "-DnewVersion=1.0.1")]} and v == {"demo-parent": "1.0.0", "demo-lib": "1.0.1"}
    (tmp_path / "c").mkdir()
    edits, v = fix.release_plan(poms(tmp_path / "c"), ("1.0.1", "1.0.0"))  # só o parent é novo: a lib fica na versão que o serviço já usa
    assert v == {"demo-parent": "1.0.1", "demo-lib": "1.0.0"}


def test_edit_parent_keeps_existing_carriers_out_of_the_new_entries(tmp_path, monkeypatch):
    (tmp_path / "pom.xml").write_text(PARENT_POM)
    monkeypatch.setattr(fix, "plugin", lambda *a: None)
    fix.edit_parent(tmp_path, fix.units([ev("org.apache.logging.log4j:log4j-core", "2.14.1"), ev("com.fasterxml.jackson.core:jackson-core", "2.13.2")], PARENT_POM))
    assert (tmp_path / "pom.xml").read_text() == PARENT_POM  # só carriers que o parent já declara: nenhuma entrada nova


# --- fail, trial e _trial ---

def test_fail_drops_the_dir_unless_kept_and_keeps_the_end_of_the_log(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    r = fix.fail("demo-lib", "tests", "a" * 4000 + "FIM", d)  # sem keep: o diretório sai
    assert not d.exists() and r == {"ok": False, "repo": "demo-lib", "kind": "tests", "log": ("a" * 4000 + "FIM")[-3000:], "dir": None}
    d.mkdir()
    assert fix.fail("demo-lib", "tests", "x", d, keep=True)["dir"] == d and d.exists()
    assert fix.fail("demo-lib", "build", "x", tmp_path / "ausente")["dir"] is None  # diretório que já não existe: limpeza não falha


def test_trial_does_not_keep_by_default_and_reports_on_stderr(monkeypatch, capsys):
    seen = []
    answers = iter([{"ok": True}, {"ok": False, "kind": "tests", "repo": "demo-lib"}])
    monkeypatch.setattr(fix, "_trial", lambda base, us, keep: seen.append(keep) or next(answers))
    assert fix.trial({}, [{"key": "a"}, {"key": "b"}])["ok"]
    assert not fix.trial({}, [{"key": "c"}])["ok"]
    assert seen == [False, False]
    cap = capsys.readouterr()
    assert cap.out == "" and cap.err == "prova [a, b]: verde\nprova [c]: tests em demo-lib\n"


@pytest.mark.parametrize("log, infra, kind", [
    ("timeout", False, "timeout"), ("timeout", True, "timeout"), ("Could not find artifact", True, "resolve"),
    ("[ERROR] There are test failures.", False, "tests"), ("[ERROR] cannot find symbol", False, "build"),
])
def test_failure_kind(log, infra, kind):
    assert fix.failure_kind(log, infra) == kind


def stub_build(monkeypatch, scan_osv=None):
    """plugin, mvn e scan falsos que anotam o que foi pedido, em ordem, e o pom de cada repositório no momento do mvn."""
    calls = []
    monkeypatch.setattr(fix, "plugin", lambda cwd, goal, *a: calls.append(("plugin", cwd.name, goal, *a)))
    monkeypatch.setattr(fix, "edit_parent", lambda p, us: calls.append(("edit_parent", p.name)))

    def mvn(cwd, *a):
        calls.append(("mvn", cwd.name, *a, "9.9.9" in (cwd / "pom.xml").read_text()))  # o pom já traz o patch do gancho?
        return 0, "", False

    def scan(svc):
        (svc / "target").mkdir()
        (svc / "target" / "bom.json").write_text(json.dumps({"components": [{"group": "g", "name": "a", "version": "1"}, {"name": "b", "version": "2"}]}))
        calls.append(("scan", svc.name))
        return scan_osv or {"results": []}
    monkeypatch.setattr(fix, "mvn", mvn)
    monkeypatch.setattr(fix, "scan", scan)
    return calls


def bases(world):
    return {r: world / "repos" / r for r in fix.REPOS}


def test_trial_release_round_runs_only_the_plan_edits(world, monkeypatch):
    calls = stub_build(monkeypatch)
    plan = {fix.LIB: [("update-parent", "-Dx")], fix.SERVICE: [("set", "-Dy")]}
    r = fix._trial(bases(world), [{"key": "release", "release": plan}], True)
    assert calls == [("plugin", "demo-lib", "update-parent", "-Dx"), ("mvn", "demo-lib", "-q", "install", False),
                     ("plugin", "demo-service", "set", "-Dy"), ("mvn", "demo-service", "-q", "verify", False), ("scan", "demo-service")]
    assert r["ok"] and r["osv"] == {"results": []} and r["versions"] == {"g:a": "1", ":b": "2"} and r["dir"].is_dir()
    assert not (r["dir"] / "demo-parent" / "target").exists() and (r["dir"] / "demo-lib" / "pom.xml").exists()


def test_trial_without_keep_drops_the_dir(world, monkeypatch):
    stub_build(monkeypatch)
    seen = []
    real = fix.tempfile.mkdtemp
    monkeypatch.setattr(fix.tempfile, "mkdtemp", lambda: seen.append(real()) or seen[-1])
    r = fix._trial(bases(world), [], False)
    assert r["ok"] and r["dir"] is None and not pathlib.Path(seen[0]).exists()


def test_trial_full_round_edits_parent_then_lib_then_service_with_patches(world, monkeypatch):
    calls = stub_build(monkeypatch)
    lib_patch = "diff --git a/pom.xml b/pom.xml\n--- a/pom.xml\n+++ b/pom.xml\n@@ -1,2 +1,2 @@\n <artifactId>demo-lib</artifactId>\n-<version>1.0.0</version>\n+<version>9.9.9</version>\n"
    r = fix._trial(bases(world), [{"key": "k", "patch": {"demo-lib": lib_patch}}], True)
    assert calls == [
        ("edit_parent", "demo-parent"), ("plugin", "demo-parent", "set", "-DnewVersion=1.0.1"),
        ("mvn", "demo-parent", "-q", "install", False),
        ("plugin", "demo-lib", "update-parent", "-DparentVersion=[1.0.1]"), ("plugin", "demo-lib", "set", "-DnewVersion=1.0.1"),
        ("mvn", "demo-lib", "-q", "install", True),  # o patch do gancho entrou antes do build, só no repositório dele
        ("plugin", "demo-service", "update-parent", "-DparentVersion=[1.0.1]"), ("plugin", "demo-service", "set-property", "-Dproperty=demo-lib.version", "-DnewVersion=1.0.1"),
        ("mvn", "demo-service", "-q", "verify", False), ("scan", "demo-service"),
    ]
    assert r["ok"]


@pytest.mark.parametrize("log, infra, kind", [("timeout", False, "timeout"), ("x", True, "resolve"), ("Tests run: 2, Failures: 1", False, "tests"), ("x", False, "build")])
def test_trial_red_build_stops_at_the_repo_that_broke(world, monkeypatch, log, infra, kind):
    calls = stub_build(monkeypatch)
    monkeypatch.setattr(fix, "mvn", lambda cwd, *a: (1, log, infra) if cwd.name == "demo-lib" else (0, "", False))
    r = fix._trial(bases(world), [], True)
    assert (r["ok"], r["repo"], r["kind"], r["log"]) == (False, "demo-lib", kind, log) and r["dir"].is_dir()
    assert ("scan", "demo-service") not in calls
    r = fix._trial(bases(world), [], False)
    assert r["dir"] is None


# --- culprit, combine, n2, summary ---

@pytest.mark.parametrize("n, bad", [(1, 0), (2, 0), (2, 1), (5, 0), (5, 2), (5, 4), (8, 5)])
def test_culprit_is_the_first_unit_whose_prefix_is_red(monkeypatch, n, bad):
    us = [{"key": f"u{i}"} for i in range(n)]
    asked = []
    monkeypatch.setattr(fix, "trial", lambda base, sub, keep=False: asked.append(len(sub)) or ({"ok": True} if len(sub) <= bad else {"ok": False, "log": f"vermelho {len(sub)}"}))
    unit, red = fix.culprit({}, us, {"ok": False, "log": "inicial"})
    assert unit is us[bad] and all(0 < k < n for k in asked)
    assert red["log"] == (f"vermelho {bad + 1}" if bad + 1 < n else "inicial")  # a prova vermelha da menor fatia testada


def test_combine_removes_the_culprit_up_to_max_voltas_then_gives_up_to_the_base(monkeypatch):
    first = {"ok": True, "osv": "base", "dir": None}
    monkeypatch.setattr(fix, "MAX_VOLTAS", 1)
    made = []

    def trial(base, us, keep=False):
        d = pathlib.Path(tempfile.mkdtemp())
        made.append(d)
        return {"ok": len(us) <= 1, "dir": d}
    monkeypatch.setattr(fix, "trial", trial)
    monkeypatch.setattr(fix, "culprit", lambda base, us, bad: (us[0], bad))
    us = [{"key": k} for k in "abc"]
    chosen, final = fix.combine({}, list(us), first)
    assert chosen == [] and final == {**first, "dir": None}  # 3 → 2 → ainda vermelho com a volta esgotada: parte da base
    assert len(made) == 2 and not any(d.exists() for d in made)  # a prova vermelha de cada volta é limpa
    monkeypatch.setattr(fix, "MAX_VOLTAS", 2)
    chosen, final = fix.combine({}, list(us), first)
    assert chosen == us[2:] and final["ok"] and final["dir"].exists()  # 3 → 2 → 1: fecha na segunda volta
    chosen, final = fix.combine({}, [], first)
    assert chosen == [] and final == {**first, "dir": None}


def test_n2_without_dir_or_hook_keeps_the_red_proof(monkeypatch):
    monkeypatch.setenv("N2_HOOK", "true")
    r = {"ok": False, "dir": None, "repo": "demo-lib"}
    assert fix.n2({}, [], {"key": "k"}, r) is r


def test_n2_skips_a_green_proof(tmp_path, monkeypatch):
    """No passo 3 o gancho recebe toda prova, verde inclusive; a verde não tem `repo` e não vai ao N2 (achado no ensaio em k3d)."""
    monkeypatch.setenv("N2_HOOK", "false")
    r = {"ok": True, "dir": tmp_path, "osv": {}, "versions": {}}
    assert fix.n2({}, [], {"key": "k"}, r) is r and tmp_path.exists()


def test_summary_without_error_lines_shows_the_end_of_the_log():
    assert fix.summary("x" * 500 + "FIM") == ("x" * 500 + "FIM")[-200:]
    assert fix.summary("[ERROR] a\n[ERROR] b\n[ERROR] c\n") == "a | b"


# --- main: a rodada inteira ---

def test_main_writes_org_result_and_rerun_over_an_existing_out_works(world, tmp_path, monkeypatch, capsys):
    out, result = run_main(world, tmp_path, monkeypatch, red={"org.json@20220320"}, residual={"org.eclipse.jetty:jetty-server"})
    assert result["org"] == "open-eda-labs" and re.fullmatch(r"[0-9]{8}", result["round"])
    raw = (out / "result.json").read_text()
    assert raw.startswith('{\n "round"') and "falha na ação" in raw  # indent=1 e UTF-8 de verdade, sem \u
    rec = next((out / "recommendations").glob("*.json")).read_text()
    assert "não" in rec
    (scratch := tmp_path / "again").mkdir()
    out2, again = run_main(world, tmp_path, monkeypatch, out=out, scratch=scratch, red={"org.json@20220320"}, residual={"org.eclipse.jetty:jetty-server"})
    assert out2 == out and again["packages"] == result["packages"]
    assert (out / "events").is_dir() and (out / fix.PARENT / "patch.diff").exists()


def test_main_org_is_the_one_of_the_first_event(world, tmp_path, monkeypatch):
    second = sorted((world / "events").glob("*.json"))[1]
    e = json.loads(second.read_text())
    e["data"]["repository"] = "outra-org/demo-service"
    second.write_text(json.dumps(e))
    _, result = run_main(world, tmp_path, monkeypatch, red=set())
    assert result["org"] == "open-eda-labs"


def test_main_creates_missing_parents_of_out(world, tmp_path, monkeypatch):
    out, _ = run_main(world, tmp_path, monkeypatch, out=tmp_path / "a" / "b" / "fix", red=set())
    assert (out / "result.json").exists()


def test_main_dies_when_the_base_is_not_green(world, tmp_path, monkeypatch):
    monkeypatch.setattr(fix, "release", lambda repo: None)
    monkeypatch.setattr(fix, "release_plan", lambda base, tags: ({}, {}))
    monkeypatch.setattr(fix, "trial", lambda base, us, keep=False: {"ok": False, "repo": "demo-parent", "kind": "build", "log": "LOG-DA-BASE"})
    with pytest.raises(SystemExit) as e:
        fix.main(world, tmp_path / "out")
    assert str(e.value) == "erro: a base não fecha verde em demo-parent (build):\nLOG-DA-BASE"


def test_main_fails_when_a_scan_sha_is_unknown(world, tmp_path, monkeypatch):
    (world / "shas.json").write_text(json.dumps({r: "0" * 40 for r in fix.REPOS}))
    monkeypatch.setattr(fix, "release", lambda repo: pytest.fail("antes do checkout nada de rede"))
    with pytest.raises(subprocess.CalledProcessError):
        fix.main(world, tmp_path / "out")


def test_main_patch_comes_from_git_diff_of_the_green_proof_dir(world, tmp_path, monkeypatch):
    out, _ = run_main(world, tmp_path, monkeypatch, red=set())
    assert "1.0.1" in (out / fix.PARENT / "patch.diff").read_text()
    broken = tmp_path / "x"
    for r in fix.REPOS:
        (broken / r).mkdir(parents=True)
    with pytest.raises(subprocess.CalledProcessError):  # diretório que não é repositório git: falha alta, não patch vazio
        fix.write_patches(tmp_path / "w", {"dir": broken}, {}, {})
