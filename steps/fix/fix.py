"""Passo fix N1 (ADR-0005; sem modelo, sem credencial de escrita): última release dos pacotes acusados, parent → lib → service.

Uso: python -m steps.fix.fix [/work] [/work/fix]
Rodada de release (sem estado): lê as tags `vX.Y.Z` de demo-parent e demo-lib no remoto (REMOTE_BASE, padrão https://github.com/open-eda-labs) e compara com
o que o pom do serviço referencia (`<parent>` e `demo-lib.version`). Há release nova: a rodada só sobe o serviço para elas (a lib antes, se o seu
`<parent>` está atrás do parent), com o mesmo laço e o mesmo gancho N2, e só então grava patch do serviço; sem gancho, ou se o gancho não resolve, o
serviço não tem patch. O Maven resolve parent e lib (settings.xml do GitHub Packages no cluster); este código não sabe de onde vêm.
Entrada: /work/events/*.json, /work/shas.json e /work/repos/{demo-parent,demo-lib,demo-service} (clones do scan, levados ao SHA de shas.json).
O alvo de cada pacote é a última release no Maven Central (versions-maven-plugin; pré-release fora). O fix nasce no parent
(versões) e na lib; o serviço só sobe parent e lib. "Corrigido" = build verde + testes verdes + re-scan sem os advisories.
Cada unidade de subida é provada sozinha (parent → lib → service; PROVAS em paralelo, cada uma com seu installed/ no repositório local); as que passam são combinadas, e uma combinação vermelha é
bisseccionada. Antes de desistir de uma unidade chama o gancho N2 (N2_HOOK; vazio por padrão): `$N2_HOOK <in> <out>`, com
<in>/repo (o repositório que quebrou) e <in>/error.log, e devolve <out>/patch.diff. Sem gancho, ou com gancho que falha, sai com
código diferente de zero ou estoura o tempo, a unidade volta à versão anterior e a rodada segue.
Verde que veio de patch do gancho grava `level: N2` na recommendation, e o contrato então exige N2_PROMPT e N2_MODEL no ambiente do publish.
Saída: /work/fix/<repo>/patch.diff (só repositório alterado), result.json, shas.json (cópia), fixes/<evento>.json (bloco `fix` dos
advisories fechados; o publish monta a recommendation com o PR) e recommendations/<evento>.json (no_change e failed). stdout: `ready`
se há patch, senão `done`. Falha de infraestrutura (rede, Maven Central) sai com erro, sem recommendation, depois das tentativas do `mvn`.
"""

import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from steps.common import EVIDENCE, check_trace, die, recommendation, ref
from steps.scan.scan import event_name, scan

# shortcut: topologia fixa do app de demonstração (REPOS, demo-lib.version); tirar da convenção do pom quando houver um segundo app
PARENT, LIB, SERVICE = REPOS = ("demo-parent", "demo-lib", "demo-service")
REMOTE = os.environ.get("REMOTE_BASE", "https://github.com/open-eda-labs")  # repositórios públicos: ls-remote sem token
PLUGIN = "org.codehaus.mojo:versions-maven-plugin:2.19.1"
# Pré-release (alpha, beta, rc, milestone...) não é versão publicada (ADR-0005). maven.version.ignore é regex de correspondência total.
PRE_RELEASE = r"(?i).*[-._](alpha|beta|rc|cr|m|b|ea|milestone|preview|pre|pr|dev|snapshot|nightly)([-._]?[0-9]+)*"
MAX_VOLTAS = 3  # culpados removidos da combinação antes de passar para o fallback guloso
HOOK_TIMEOUT = 3600
RETRIES, WAIT = 3, 30  # a única camada de retentativa: Maven Central devolve 429 e 404 espúrios, o mvn espera e repete
BUILD_NET = re.compile(r"Could not (transfer|find) artifact|Connection (reset|refused)|status code: (429|5[0-9][0-9])")
PLUGIN_NET = re.compile(r"Could not transfer metadata [^\n]*\bcentral\b")  # o 401 do GitHub Packages anônimo é ruído
TESTS = re.compile(r"There are test failures|Tests run:[^\n]*(Failures|Errors): [1-9]")
PROVAS = 4  # provas sozinhas ao mesmo tempo: cada uma é um JVM do Maven
# Repositório local dividido (Maven 3.9): o que vem de fora fica em cached/, compartilhado com lock de arquivo entre JVMs; o que cada prova instala, em installed/<prova>.
LOCAL = ("-Daether.enhancedLocalRepository.split=true", "-Daether.syncContext.named.factory=file-lock", "-Daether.syncContext.named.nameMapper=file-gav")
REASON = {"build": "build_failed", "resolve": "build_failed", "tests": "tests_failed", "timeout": "timeout"}


def local_repo(d):
    """Args do Maven da prova em `d`: o parent e a lib que ela instala só ela enxerga, mesmo com provas em paralelo (workflows/maven-cache.yaml)."""
    return [*LOCAL, f"-Daether.enhancedLocalRepository.localPrefix=installed/{d.name}"]


def mvn(cwd, *args):
    """(returncode, log, infra). `infra`: ainda sem resolver o Maven Central depois das tentativas."""
    for i in range(RETRIES):
        try:
            r = subprocess.run(["mvn", "-B", "-ntp", *local_repo(pathlib.Path(cwd).parent), *args], cwd=cwd, capture_output=True, text=True, timeout=1800)
        except subprocess.TimeoutExpired:
            return 124, "timeout", False
        log = r.stdout + r.stderr
        infra = bool(PLUGIN_NET.search(log) or (r.returncode and BUILD_NET.search(log)))
        if not infra:
            break
        time.sleep(WAIT * (i + 1))
    return r.returncode, log, infra


def plugin(cwd, goal, *args):
    """Goal do versions-maven-plugin. Não envolve código: falha, ou resultado incompleto depois das tentativas do `mvn`, é de infraestrutura."""
    rc, log, infra = mvn(cwd, f"{PLUGIN}:{goal}", "-DgenerateBackupPoms=false", *args)
    if rc or infra:
        die(f"versions:{goal} falhou ou ficou incompleto:\n" + log[-2000:])


def patch_version(v):
    return re.sub(r"[0-9]+$", lambda m: str(int(m.group()) + 1), v)


def num(v):
    return tuple(int(x) for x in re.findall(r"[0-9]+", v))


def latest_tag(ls_remote):
    """Maior `vX.Y.Z` de uma saída de `git ls-remote --tags`; pré-release e tags fora do padrão não contam. None se não há."""
    found = [m[1] for line in ls_remote.splitlines() if (m := re.fullmatch(r"[0-9a-f]+\s+refs/tags/v([0-9]+\.[0-9]+\.[0-9]+)", line.strip()))]
    return max(found, key=num, default=None)


def release(repo):
    r = subprocess.run(["git", "ls-remote", "--tags", f"{REMOTE}/{repo}"], capture_output=True, text=True)
    if r.returncode:
        die(f"git ls-remote --tags de {repo} falhou:\n" + r.stderr[-500:])
    return latest_tag(r.stdout)


def release_plan(base, tags):
    """({repo: edições do versions-maven-plugin}, versões que o PR cita) da rodada de release, ou ({}, {}) sem release nova. `tags`: (parent, lib).
    A versão do parent vai entre colchetes (exata): sem eles o plugin escolhe a maior que o ~/.m2 já tem, e o `mvn install` da base deixa lá patch+1.
    Parent com release mais nova que o `<parent>` da lib: só a lib sobe (antes de qualquer outra subida). Senão, o serviço sobe parent e lib."""
    pom = lambda repo: (base[repo] / "pom.xml").read_text()
    parent_of = lambda repo: re.search(r"<parent>.*?<artifactId>demo-parent</artifactId>\s*<version>([^<]+)</version>", pom(repo), re.S)[1]
    newer = lambda tag, cur: max([cur, tag or cur], key=num)  # empate fica com `cur`
    parent, lib = tags
    if newer(parent, parent_of(LIB)) != parent_of(LIB):
        v = {PARENT: parent, LIB: patch_version(own_version(base[LIB], LIB))}
        return {LIB: [("update-parent", f"-DparentVersion=[{parent}]"), ("set", f"-DnewVersion={v[LIB]}")], SERVICE: []}, v
    lib_now = re.search(r"<demo-lib\.version>([^<]+)<", pom(SERVICE))[1]
    v = {PARENT: newer(parent, parent_of(SERVICE)), LIB: newer(lib, lib_now)}
    edits = []
    if v[PARENT] != parent_of(SERVICE):
        edits.append(("update-parent", f"-DparentVersion=[{v[PARENT]}]"))
    if v[LIB] != lib_now:
        edits.append(("set-property", "-Dproperty=demo-lib.version", f"-DnewVersion={v[LIB]}"))
    return ({SERVICE: edits}, v) if edits else ({}, {})


def own_version(repo, artifact):
    # shortcut: lê o <version> logo após o <artifactId> próprio; os POMs do lab seguem esse formato, trocar por help:evaluate se mudar.
    return re.search(rf"<artifactId>{re.escape(artifact)}</artifactId>\s*<version>([^<]+)</version>", (repo / "pom.xml").read_text()).group(1)


def units(events, parent_pom):
    """Agrupa os pacotes acusados em unidades de subida. Cada unidade tem os `carriers` (g:a que o parent declara ou passa a
    declarar) e os pacotes acusados. Pacote gerenciado pelo parent sobe por si; membro de BOM importado sobe o BOM (shortcut: casa
    pelo prefixo do groupId); o resto é transitivo e passa a ser fixado no parent. Família = mesmo carrier-group e mesma versão."""
    boms = re.findall(r"<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>[^<]+</version>\s*<type>pom</type>\s*<scope>import", parent_pom)
    found = {}
    for e in events:
        d = e["data"]
        g, a = d["package"].split(":")
        bom = next((b for b in boms if g.startswith(b[0])), None)
        carrier = bom if bom and f"<artifactId>{a}</artifactId>" not in parent_pom else (g, a)
        u = found.setdefault((carrier[0], d["installed_version"]), {"carriers": set(), "packages": {}})
        u["carriers"].add(carrier)
        u["packages"][d["package"]] = d["installed_version"]
    return [{"key": f"{g}@{v}", **u} for (g, v), u in sorted(found.items())]


def edit_parent(repo, us):
    """Sobe os carriers das unidades `us` para a última release e o próprio parent em um patch (a property vai junto)."""
    pom = repo / "pom.xml"
    text = pom.read_text()
    carriers = sorted({c for u in us for c in u["carriers"]})
    new = [c for c in carriers if not re.search(rf"<artifactId>{re.escape(c[1])}</artifactId>\s*<version>", text)]
    if new:  # transitivo: entra no dependencyManagement com versão 0, que o plugin troca pela última release
        entries = "".join(f"      <dependency>\n        <groupId>{g}</groupId>\n        <artifactId>{a}</artifactId>\n        <version>0</version>\n      </dependency>\n" for g, a in new)
        text = text.replace("    </dependencies>\n  </dependencyManagement>", entries + "    </dependencies>\n  </dependencyManagement>")
        pom.write_text(text)
    if not carriers:
        return
    ignore = f"-Dmaven.version.ignore={PRE_RELEASE}"
    plugin(repo, "use-latest-releases", "-Dincludes=" + ",".join(f"{g}:{a}" for g, a in carriers), ignore)
    props = {p for g, a in carriers for p in re.findall(rf"<artifactId>{re.escape(a)}</artifactId>\s*<version>\$\{{([^}}]+)\}}", text)}
    if props:
        plugin(repo, "update-properties", "-DincludeProperties=" + ",".join(sorted(props)), ignore)


def apply(repo, patch):
    subprocess.run(["git", "apply", "-"], cwd=repo, input=patch, text=True, check=True)


def fail(repo, kind, log, d=None, keep=False):
    if not keep:
        shutil.rmtree(d, ignore_errors=True)
    return {"ok": False, "repo": repo, "kind": kind, "log": log[-3000:], "dir": d if keep else None}


def trial(base, us, keep=False):
    r = _trial(base, us, keep)
    print(f"prova [{', '.join(u['key'] for u in us)}]: " + ("verde" if r["ok"] else f"{r['kind']} em {r['repo']}"), file=sys.stderr)
    return r


def failure_kind(log, infra):
    """Por que o build quebrou: tempo esgotado, dependência não resolvida (`infra`), testes ou compilação."""
    if log == "timeout":
        return "timeout"
    return "resolve" if infra else "tests" if TESTS.search(log) else "build"


def build_steps(d, us):
    """[(repo, edições do plugin, goal do build)] da prova em `d`. O goal do serviço é verify, o da lib e do parent é install."""
    if rel := next((u["release"] for u in us if "release" in u), None):  # rodada de release: parent e lib já estão publicados, só as edições do plano
        return [(d / r, e, "verify" if r == SERVICE else "install") for r, e in rel.items()]
    p, lib = d / PARENT, d / LIB
    pv, lv = patch_version(own_version(p, PARENT)), patch_version(own_version(lib, LIB))
    edit_parent(p, us)
    plugin(p, "set", f"-DnewVersion={pv}")
    return [(p, [], "install"),
            (lib, [("update-parent", f"-DparentVersion=[{pv}]"), ("set", f"-DnewVersion={lv}")], "install"),
            (d / SERVICE, [("update-parent", f"-DparentVersion=[{pv}]"), ("set-property", "-Dproperty=demo-lib.version", f"-DnewVersion={lv}")], "verify")]


def build_all(steps, us, d, keep):
    """Edita, aplica os patches das unidades e constrói cada repositório em ordem. A prova vermelha do primeiro que quebra, ou None."""
    for repo, edits, goal in steps:
        for g, *a in edits:
            plugin(repo, g, *a)
        for u in us:
            if repo.name in u.get("patch", {}):
                apply(repo, u["patch"][repo.name])
        rc, log, infra = mvn(repo, "-q", goal)
        if rc:
            return fail(repo.name, failure_kind(log, infra), log, d, keep)


def rescan(svc, d, keep):
    """Prova verde: re-scan do SBOM do serviço e as versões resolvidas. Sem `keep` o diretório sai (o diff final é lido dele; a prova isolada não precisa)."""
    osv = scan(svc)
    bom = json.loads((svc / "target" / "bom.json").read_text())["components"]
    versions = {f"{c.get('group', '')}:{c['name']}": c["version"] for c in bom}
    if not keep:
        shutil.rmtree(d, ignore_errors=True)
    return {"ok": True, "osv": osv, "versions": versions, "dir": d if keep else None}


def _trial(base, us, keep):
    """Aplica `us` sobre cópias de `base` e constrói parent → lib → service. Dict: ok, repo e kind do que quebrou, log, osv, versions."""
    d = pathlib.Path(tempfile.mkdtemp())
    for r in REPOS:
        shutil.copytree(base[r], d / r, ignore=shutil.ignore_patterns("target"))
    return build_all(build_steps(d, us), us, d, keep) or rescan(d / SERVICE, d, keep)


def residual(osv):
    """{pacote: ids dos advisories (id e aliases) que o re-scan ainda acusa}"""
    out = {}
    for res in osv["results"]:
        for p in res["packages"]:
            out.setdefault(p["package"]["name"], set()).update(i for v in p.get("vulnerabilities", []) for i in [v["id"], *v.get("aliases", [])])
    return out


def n2(base, ctx, u, r):
    """Gancho N2: um comando externo recebe o repositório que quebrou e o log; devolve patch.diff. Sem gancho (ou sem patch) mantém `r`.
    O patch vale para a unidade `u` e a prova se repete sobre o contexto `ctx` (as unidades já adotadas)."""
    hook = os.environ.get("N2_HOOK")
    if not hook or r["ok"] or not r["dir"]:
        return r
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)
        shutil.copytree(r["dir"] / r["repo"], t / "in" / "repo")
        (t / "in" / "error.log").write_text(r["log"])
        (t / "out").mkdir()
        try:
            env = {**os.environ, "MAVEN_ARGS": " ".join([os.environ.get("MAVEN_ARGS", ""), *local_repo(r["dir"])]).strip()}
            subprocess.run([*shlex.split(hook), str(t / "in"), str(t / "out")], check=True, timeout=HOOK_TIMEOUT, env=env)
            patch = (t / "out" / "patch.diff").exists()
        except (subprocess.SubprocessError, OSError):  # falha, saída diferente de zero ou timeout: N2 não resolveu esta unidade
            patch = False
        shutil.rmtree(r["dir"], ignore_errors=True)
        if not patch:
            return {**r, "dir": None}
        u["patch"] = {r["repo"]: (t / "out" / "patch.diff").read_text()}
    return trial(base, [*ctx, u], keep=True)  # a prova verde vira o `final`: o diff sai do diretório dela


def culprit(base, us, bad):
    """Bisseção: `bad` é a prova vermelha de `us`; acha a menor fatia inicial vermelha e devolve (unidade, prova vermelha)."""
    lo, hi = 0, len(us)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        r = trial(base, us[:mid])
        if r["ok"]:
            lo = mid
        else:
            hi, bad = mid, r
    return us[hi - 1], bad


def summary(log):
    """Primeiras linhas de erro do Maven (só para o result.json; o log inteiro não sai do passo)."""
    errs = [re.sub(r"/\S*?/(demo-(?:parent|lib|service))/", r"\1/", l.replace("[ERROR]", "").strip()) for l in log.splitlines() if "[ERROR]" in l]
    errs = [l for l in errs if l and not re.search(r"Help|COMPILATION ERROR|BUILD FAILURE|^For more|^Re-run|^-> ", l)]
    return " | ".join(errs[:2])[:300] or log.strip()[-200:]


def count(osv):
    return sum(len(p.get("vulnerabilities", [])) for res in osv["results"] for p in res["packages"])


def load_events(in_dir):
    events = [json.loads(p.read_text()) for p in sorted((in_dir / "events").glob("*.json"))]
    check_trace(events)
    return events


def pin_to_scan(in_dir, base):
    """Leva os clones ao commit que o scan viu, não ao que main virou depois."""
    shas = json.loads((in_dir / "shas.json").read_text())
    for r in REPOS:
        subprocess.run(["git", "checkout", "-q", "--force", "--detach", shas[r]], cwd=base[r], check=True)


def plan_units(events, base, edits):
    """Unidades da rodada: a release nova (uma só; na rodada da lib nenhum advisory é dela, o serviço só é reconstruído) ou as dos advisories."""
    if edits:
        packages = {} if LIB in edits else {e["data"]["package"]: e["data"]["installed_version"] for e in events}
        return [{"key": "release", "carriers": set(), "release": edits, "packages": packages}]
    return units(events, (base[PARENT] / "pom.xml").read_text())


def solo(base, all_units):
    """Passo 1: cada unidade sozinha, PROVAS de cada vez. {chave: prova}, "verde" ou a prova vermelha."""
    with ThreadPoolExecutor(PROVAS) as pool:
        return dict(zip((u["key"] for u in all_units), pool.map(lambda u: trial(base, [u]), all_units)))


def combine(base, chosen, first):
    """Passo 2: as verdes juntas; combinação vermelha: a bisseção tira a culpada (no máximo MAX_VOLTAS vezes; passou disso, parte da base).
    Devolve (unidades, prova verde delas); sem unidades, a prova é a da base."""
    voltas = 0
    while chosen:
        final = trial(base, chosen, keep=True)
        if final["ok"]:
            return chosen, final
        shutil.rmtree(final["dir"] or "", ignore_errors=True)
        if voltas == MAX_VOLTAS:
            break  # o passo 3 refaz o conjunto de forma gulosa: uma unidade por vez, enquanto fica verde
        bad, _ = culprit(base, chosen, final)
        chosen = [u for u in chosen if u is not bad]
        voltas += 1
    return [], {**first, "dir": None}


def adopt_rest(base, all_units, chosen, final):
    """Passo 3: as que ficaram de fora tentam de novo sobre o conjunto verde, uma por vez (uma depende da outra: commons-compress pede um commons-io novo);
    entra a que mantém tudo verde, e é essa prova (ou o N2) que explica a que não entrou. Devolve (unidades, prova verde, {chave: prova vermelha})."""
    proof = {}
    for u in all_units:
        if u in chosen:
            continue
        r = n2(base, chosen, u, trial(base, [*chosen, u], keep=True))
        if r["ok"]:
            shutil.rmtree(final["dir"] or "", ignore_errors=True)
            chosen, final = [*chosen, u], r
        else:
            proof[u["key"]] = r
            shutil.rmtree(r["dir"] or "", ignore_errors=True)
    return chosen, final, proof


def package_row(u, pkg, frm, alone, red, final, left):
    """Linha do result.json de um pacote da unidade `u`: `alone` é a prova isolada da unidade, `red` a vermelha que a deixou de fora (ou None)."""
    row = {"package": pkg, "from": frm, "unit": u["key"], "sozinho": "verde" if alone["ok"] else f"{alone['kind']} em {alone['repo']}"}
    if red:
        return {**row, "status": "voltou", "repo": red["repo"], "kind": red["kind"], "detail": summary(red["log"])}
    return {**row, "to": final["versions"].get(pkg), "status": "sem_correcao" if left.get(pkg) else "corrigido", "restam": sorted(left.get(pkg, []))}


def write_patches(out, final, edits, rel_versions):
    """Um patch.diff por repositório alterado, lido do diretório da prova verde final (que sai daqui). Devolve as versões novas."""
    for r in REPOS:
        if r == SERVICE and not edits:  # sem release publicada o serviço não tem a que apontar
            continue
        diff = subprocess.run(["git", "diff", "--no-color"], cwd=final["dir"] / r, capture_output=True, text=True, check=True).stdout
        (out / r).mkdir(exist_ok=True)
        (out / r / "patch.diff").write_text(diff)
    versions = rel_versions or {PARENT: own_version(final["dir"] / PARENT, PARENT), LIB: own_version(final["dir"] / LIB, LIB)}
    shutil.rmtree(final["dir"], ignore_errors=True)
    return versions


def event_doc(e, row, patched):
    """(pasta de saída, documento) do evento: `fixes/` (advisory fechado; o publish monta a recommendation) ou `recommendations/` (failed e no_change)."""
    d = e["data"]
    level = {"level": "N2" if row["unit"] in patched else "N1"}  # o verde da unidade veio de patch do gancho N2?
    to = {"to_version": row["to"]} if row.get("to") else {}
    if row["status"] == "voltou":
        ev = [ref("maven", "build-test", f"{row['kind']} falhou em {row['repo']}")]
        return "recommendations", recommendation(e, "failed", {"ci_status": "failed", "rescan": "not_run", "evidence": ev}, REASON[row["kind"]])
    if not {d["advisory_id"], *d.get("aliases", [])} & set(row["restam"]):
        ev = [ref("maven", "build-test", "build e testes verdes em demo-lib e demo-service"), ref(EVIDENCE, "rescan", f"{d['advisory_id']} ausente do re-scan")]
        return "fixes", {**to, **level, "ci_status": "pending", "rescan": "clean", "evidence": ev}
    ev = [ref(EVIDENCE, "rescan", "advisory ainda presente no re-scan final")]
    return "recommendations", recommendation(e, "no_change", {**to, **level, "ci_status": "passed", "rescan": "still_vulnerable", "evidence": ev})


def main(in_dir="/work", out="/work/fix"):
    in_dir, out = pathlib.Path(in_dir), pathlib.Path(out)
    events = load_events(in_dir)
    base = {r: in_dir / "repos" / r for r in REPOS}
    pin_to_scan(in_dir, base)
    edits, rel_versions = release_plan(base, (release(PARENT), release(LIB)))
    out.mkdir(parents=True, exist_ok=True)
    shutil.copy(in_dir / "shas.json", out)
    first = trial(base, [])  # sem unidades: prova que a base está verde, o piso do "sempre verde"
    if not first["ok"]:
        die(f"a base não fecha verde em {first['repo']} ({first['kind']}):\n" + first["log"])
    all_units = plan_units(events, base, edits)
    alone = solo(base, all_units)
    chosen, final = combine(base, [u for u in all_units if alone[u["key"]]["ok"]], first)
    chosen, final, proof = adopt_rest(base, all_units, chosen, final)

    left = residual(final["osv"])
    packages = [package_row(u, pkg, frm, alone[u["key"]], proof.get(u["key"]), final, left) for u in all_units for pkg, frm in u["packages"].items()]
    by = {p["package"]: p for p in packages}
    versions = write_patches(out, final, edits, rel_versions) if chosen else {}

    for sub in ("fixes", "recommendations"):
        (out / sub).mkdir(exist_ok=True)
    patched = {u["key"] for u in all_units if "patch" in u}
    for e in events:
        if row := by.get(e["data"]["package"]):
            sub, doc = event_doc(e, row, patched)
            (out / sub / f"{event_name(e)}.json").write_text(json.dumps(doc, ensure_ascii=False))
    shutil.copytree(in_dir / "events", out / "events", dirs_exist_ok=True)
    result = {"round": datetime.now(timezone.utc).strftime("%Y%m%d"), "org": events[0]["data"]["repository"].split("/")[0], "versions": versions,
              "advisories_restantes": count(final["osv"]), "packages": packages}
    (out / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=1))
    print("ready" if chosen else "done")


if __name__ == "__main__":
    main(*sys.argv[1:])
