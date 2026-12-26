# agent-workflows

WorkflowEventBinding e WorkflowTemplate de triagem, CronWorkflow vuln-scan e WorkflowTemplate vuln-fix do vuln fixer, e imagens dos passos sem modelo (scan, fix, publicação).

## Estado

Vuln fixer redesenhado pelo [ADR-0005](https://github.com/open-eda-labs/open-eda-labs.github.io/blob/main/docs/adr/0005-correcao-total-e-regra-de-ouro.md) (correção na última release e regra de ouro); a triagem (P3) tem o `WorkflowTemplate` `alert-triage` ([ADR-0013](https://github.com/open-eda-labs/open-eda-labs.github.io/blob/main/docs/adr/0013-alert-triage-template-e-evidencia.md)), ainda não exercitado em cluster. Etapas do plano: P3, P5. Decisões relacionadas: D-05, D-11, D-28, D-30, D-31, D-41, ADR-0005, ADR-0013.

Resultado da medição real do novo desenho sobre os três repositórios do app: [docs/fix-measurement.md](docs/fix-measurement.md).

## Contexto

Este repositório faz parte do laboratório open-eda-labs: workflows agênticos disparados por eventos, com Argo Workflows e padrões abertos. Cada peça trocável é um repositório que só depende do contrato versionado em `triage-contract` (D-01, D-27).

A fonte da verdade é o [Plano Mestre](https://github.com/open-eda-labs/open-eda-labs.github.io/blob/main/docs/PLANO_MESTRE.md).

As regras do laboratório valem para todos os repositórios e estão no [perfil da organização](https://github.com/open-eda-labs).

## O que há

| Caminho | Conteúdo |
| --- | --- |
| `steps/scan/` | Clona parent, lib e serviço no volume de trabalho (`/work/repos`) e grava os SHAs (`shas.json`) e o `traceparent` da rodada; instala parent e lib no `~/.m2`, constrói o serviço e roda o OSV-Scanner sobre o `target/bom.json` (árvore resolvida pelo Maven); um evento `vulnerability.detected` por advisory e pacote em `/work/events/` |
| `steps/fix/` | Última release dos pacotes acusados no `demo-parent` (`versions-maven-plugin` 2.19.1), parent, lib e service nessa ordem, com build, testes e re-scan; laço de feedback, gancho N2; volta ao SHA do scan; `patch.diff` por repositório, `result.json`, `fixes/` e `recommendations/` em `/work/fix`. Rodada de release (ver abaixo): lê as tags `vX.Y.Z` de parent e lib e, com release nova, só o serviço sobe |
| `steps/publish/` | Único passo com credencial: valida os patches (`check_patches`), depois abre um PR draft por repositório com patch (parent, lib e service; o patch do serviço só existe na rodada de release) no SHA do scan, com token curto de GitHub App, em um branch determinístico; completa as recommendations com `pr_opened`. Em `DRY_RUN=1` não usa a rede |
| `steps/notify/` | Aviso por rodada no Slack por incoming webhook, "Revisar PR" como links em texto (D-41) |
| `steps/ci/` | CI fixer (ADR-0023), sem modelo: `collect` relê pela API a execução de um `ci.failed` (token só de leitura) e guarda o fim do log dos jobs que falharam; para com `skip` em repositório fora da lista, branch `ci-fix/*` ou `vuln-fix/*`, fork ou execução que não falhou. `reproduce` clona o commit do evento, sem credencial, e roda o comando do pacote (Go: `go test -race ./...`, o do `go.yml` da org): `same` segue para o fix, `passed` é instabilidade, `different` vai para uma pessoa |
| `steps/triage/` | Os quatro passos da triagem (`load`, `collect`, `triage`, `publish`), em `/work`; ver "Triagem (alert-triage)" abaixo |
| `steps/common.py` | Validação pelos schemas, montagem da recommendation, POST com `DRY_RUN` |
| `workflows/` | `WorkflowTemplate` `alert-triage`, `CronWorkflow` `vuln-scan` (chama o fix por `templateRef`), `WorkflowTemplate` `vuln-fix`, `rbac.yaml` (conta do executor do Argo) `maven-settings.yaml` (ConfigMap com o `settings.xml` do GitHub Packages, sem valor secreto) e `maven-cache.yaml` (PVC do repositório local do Maven entre rodadas) |
| `Dockerfile.triage` | Imagem dos passos da triagem: `python:3.13-slim` por digest, `requirements-triage.txt` (`minio`, `triage-eval` por commit completo), usuário 10001 |
| `Dockerfile` | Imagem única dos quatro passos, `FROM` a imagem do harness do [agent-step-images](https://github.com/open-eda-labs/agent-step-images) (JDK 21, Maven 3.9.11, Cline CLI e o `n2-adapter`), mais OSV-Scanner 2.7.1 e Python com as libs de runtime pinadas |
| `tests/` | pytest; `tests/contract/` tem cópia dos schemas, `tests/fixtures/` a saída real do osv-scanner |
| `docs/fix-measurement.md` | Medição real do desenho atual |

Linguagem: Python 3 (só `jsonschema` e `PyYAML`, as mesmas libs do triage-contract), porque o mapeamento OSV para evento e a validação contra schema pedem lógica que shell com `jq` não testa bem; os comandos externos (`osv-scanner`, `mvn`, `git`) são chamados por `subprocess`.

## Contrato

`tests/contract/*.yaml` são cópias dos schemas do [triage-contract](https://github.com/open-eda-labs/triage-contract) no commit `74e5512` (v0.1.0, ainda não lançada); a origem é lá, nunca se edita aqui. O mesmo diretório vai na imagem para os passos validarem a própria saída. `tests/test_contract_copy.py` compara o hash da cópia com um valor fixo; ao atualizar a cópia (subida da tag do contrato), troque o commit e o hash no teste.

## Como rodar

Requer Python 3.12 ou mais novo. Crie o venv fora do repositório e rode os testes (sem rede):

```sh
python3 -m venv ~/.venvs/agent-workflows
~/.venvs/agent-workflows/bin/pip install -r requirements-dev.txt
~/.venvs/agent-workflows/bin/python -m pytest -q -p no:cacheprovider
```

`requirements.txt` é só o que a imagem usa em runtime; o `pytest` está em `requirements-dev.txt`. O pytest cobre: a transformação OSV para evento (saída real do osv-scanner 2.7.1; `manifest_path` com raiz symlink; um `traceparent` por rodada), a montagem da recommendation, a exclusão de pré-release, a seleção e o agrupamento das unidades, a maior tag estável (sem pré-release nem tag fora do padrão) e a comparação com o pom do serviço e da lib, a rodada de release com executor falso (patch verde só do serviço, quebra sem gancho sem patch do serviço, gancho N2), os comandos do plugin e a retentativa única do `mvn`, o laço do `fix` com executor falso (build que falha, falha só na combinação com bisseção, fallback guloso quando as voltas acabam, nada fecha, volta ao SHA do scan, gancho N2 com patch, com falha, com saída diferente de zero e com timeout, `level: N2`), o validador de patch, o corpo do PR e o `publish` (clone no SHA, `git apply`, commit e push contra remotos locais, PR simulado, branch determinístico, PR já aberto, `DRY_RUN` sem rede) e o `notify`.

Lint: o do CI é o workflow reutilizável da org. Localmente, `yamllint --strict` com a configuração da org e `argo lint --offline workflows/vuln-scan.yaml workflows/vuln-fix.yaml workflows/alert-triage.yaml`.

### Refazer a medição completa (sem cluster)

Precisa de `git`, JDK 21, Maven, `osv-scanner` 2.7.1 e rede para Maven Central e OSV (scan e fix); o `publish` e o `notify` rodam sem rede. `PARENT`, `LIB` e `SERVICE` são três repositórios git locais com o estado a medir **commitado** (o fix volta ao SHA do scan; o que não está commitado se perde na cópia, os originais não são tocados). Rode da raiz deste repositório:

```sh
PY=~/.venvs/agent-workflows/bin/python
W=$(mktemp -d) && mkdir "$W/repos"
cp -a "$PARENT" "$W/repos/demo-parent" && cp -a "$LIB" "$W/repos/demo-lib" && cp -a "$SERVICE" "$W/repos/pay-query-ms"
export REPOSITORY=open-eda-labs/pay-query-ms
$PY -m steps.scan.scan "$W"                                                  # sem clone: os repositórios já estão em $W/repos
export LAB_TRACEPARENT=$(cat "$W/traceparent")
$PY -m steps.fix.fix "$W" "$W/fix"                                           # dezenas de minutos; imprime `ready` ou `done`
DRY_RUN=1 $PY -m steps.publish.publish "$W/fix" "$W/publish" "$W/repos"
DRY_RUN=1 SLACK_WEBHOOK_URL=x $PY -m steps.notify.notify "$W/publish"
echo "$W"                                                                    # result.json, prs.json e os patch.diff estão aqui
```

### Segunda rodada (release de parent e lib)

Depois do merge dos PRs do parent e da lib e da tag `v*` (humanos; o tag publica no GitHub Packages da org), a rodada seguinte não repete o fix: o passo `fix` lê as tags com `git ls-remote --tags https://github.com/open-eda-labs/<repo>` (repositórios públicos, sem token; `REMOTE_BASE` troca o prefixo, para teste com remoto local), escolhe a maior `vX.Y.Z` estável e compara com o que o serviço referencia (`<parent>` e property `demo-lib.version`). Há release mais nova: só o serviço sobe, `versions:update-parent` e `versions:set-property` com a versão da tag, build, testes e re-scan, pelo mesmo laço e gancho N2; o PR do serviço abre se o resultado é verde. Sem gancho, ou com gancho que não fecha, é "precisa de migração de código": o serviço fica sem patch e sem PR. Se o parent tem release mais nova que o `<parent>` da lib, a rodada sobe só a lib (aponta para o parent novo e passa a patch+1, o PR dela) antes de qualquer subida do serviço. Sem release nova, a rodada é a de sempre e não grava patch do serviço (não haveria versão publicada a que apontar). Não há estado: tudo sai das tags e dos poms no SHA da rodada.

O GitHub Packages para Maven exige autenticação mesmo para pacote público (observado: HTTP 401 sem token; não confirmado na documentação). Por isso os passos `scan` e `fix` montam `workflows/maven-settings.yaml` (ConfigMap `maven-settings`, em `/etc/maven/settings.xml`, passado ao Maven por `MAVEN_ARGS=-s ...`) e leem o token do Secret `github-packages-read`, chave `token` (variável `GITHUB_PACKAGES_TOKEN`, que o Maven interpola). O usuário é fixo, `open-eda-labs`; os repositórios são os dois do pom do serviço (`github` para o parent, `github-demo-lib` para a lib). O Secret não está no repositório: crie-o à mão com um token de leitura de pacotes. A `NetworkPolicy` do `lab-infra` (`k8s/networkpolicy.yaml`) já deixa sair HTTPS para qualquer host, então `maven.pkg.github.com` e `github.com` passam sem mudança.

Cache do Maven entre rodadas: `scan` e `fix` usam `/cache/m2` no PVC `maven-cache` (`workflows/maven-cache.yaml`, 5 Gi, aplicar no namespace `argo` junto do `maven-settings.yaml`), com o repositório local dividido pelo resolver do Maven 3.9 (`-Daether.enhancedLocalRepository.split=true` no `MAVEN_ARGS`): o que vem do Central e do GitHub Packages fica em `cached/` e sobrevive; o que as provas instalam fica em `installed/` e é apagado no início de cada passo, para um parent ou lib de prova nunca valer numa rodada seguinte. Um mutex do Argo (`maven-cache`) deixa só um desses passos rodar por vez. Dentro do `fix`, as provas de cada unidade sozinha rodam 4 de cada vez (`PROVAS`), cada uma instalando parent e lib no seu próprio `installed/<prova>` (`localPrefix` do resolver) e baixando para o `cached/` com lock de arquivo entre JVMs (`file-lock`); o gancho N2 recebe o mesmo prefixo no `MAVEN_ARGS`. Medido na sessão com um trio sintético (4 unidades que sobem o parent para a mesma 1.0.1 com conteúdos diferentes): 86 s em série, 57 s em paralelo com cache quente, e cada `installed/<prova>` ficou só com a sua subida. São 4 JVMs do Maven ao mesmo tempo no pod do `fix` (sem `resources` no template). Medido na sessão: `mvn package -DskipTests` do demo-service em 129 s com o repositório frio e 4 s quente. Não medido: o ganho na rodada inteira do `fix` em cluster.

## Triagem (alert-triage)

`workflows/alert-triage.yaml` recebe do `intake-adapter` os parâmetros `event-id`, `event-ref` (`s3://<bucket>/events/<sha256 do id>.json`, o CloudEvent normalizado), `dataref` e `traceparent`. O `dataref` (corpo bruto do emissor) é aceito e nunca lido (D-22, D-42). Quatro passos em sequência, uma imagem (`Dockerfile.triage`), trocando arquivos pelo volume `/work`:

| Passo | Faz | Grava |
| --- | --- | --- |
| `load` | Baixa o evento do MinIO (`S3_ENDPOINT`, `S3_ACCESS_KEY`, `S3_SECRET_KEY` por Secret), confere o `id` com `event-id`, troca o `traceparent` pelo do parâmetro (uma entrega duplicada sobrescreve o evento guardado com outro traceparent) e valida contra `tests/contract/alert-event.yaml`. Inválido: o passo falha e nada mais roda | `event.json` |
| `collect` | `QueryRegistry.plan` do `triage-eval` dá as consultas: as da `rule_id` e as dos pacotes (`money`, `postgresql`, `nats`) que casam com o sintoma da regra ou com os atributos OTel que o Prometheus mostra para o serviço (`db.system.name`, `messaging.system`, pelo rótulo `job`), até 12. Consulta com `expr` vai à API HTTP do backend ligado por `PROMETHEUS_URL`, `LOKI_URL` ou `JAEGER_URL` (prazo de 10 s, sem retentativa; o retry é o do passo); as outras, e todas sem URL, vão ao `FixtureCollector` (`steps/triage/fixtures/<rule_id>.yaml`, dados sintéticos, `{coletor: {query_id: texto}}`). Regra desconhecida, fixture ausente ou backend com erro vira o marcador `collector_error`. Conferido com Prometheus 3.8.1, Loki 3.6.3 e Jaeger 2.13.0 recebendo OTLP | `evidence.json` |
| `triage` | `triage_eval.triage(...)`, o código medido no replay. Manda ao modelo as causas do runbook da regra e dos pacotes da evidência (`versions.prompt: triage.v2`); alerta de dinheiro sai sempre `escalate`. Falha do modelo, saída inválida ou marcador do `collect` dão recommendation `failed` (`model_error`, `timeout`, `output_invalid`, `collector_error`), saída normal. Config por env: `BASE_URL`, `MODEL` (nome lógico), `RESPONSE_FORMAT` (`json_object` por padrão, `json_schema` para Ollama), `NO_THINK=1`, `TRIAGE_EVAL_API_KEY` (Secret) | `recommendation.json`, `context.json` (hash do contexto enviado) |
| `publish` | Valida a recommendation contra `tests/contract/recommendation.yaml`, posta o texto no Slack (`SLACK_WEBHOOK_URL`, sem link; D-41) e imprime a auditoria. `DRY_RUN=1` só imprime a requisição | stdout |

A última linha do stdout do `publish` é a auditoria (D-12), um JSON por execução: `trace_id`, `event_id`, `context_sha256` (hash das mensagens enviadas ao modelo; `null` se o modelo não foi chamado), `recommendation_sha256`, `versions` (schema, prompt, modelo, `triage_eval`) e `publish` (`ok`, `dry_run` ou `publish_failed`). Falha no POST derruba o passo (o Argo mostra). Reexecutar o Workflow repete os passos e a linha, com o mesmo `trace_id` (o do parâmetro `traceparent`).

O `triage-eval` entra por commit completo em `requirements-triage.txt`; subir o commit é decisão posterior a um G-P1. Como o `triage-eval` exige Python 3.13 e pina `jsonschema` e `PyYAML` em versões diferentes das de `requirements.txt`, a triagem tem requisitos e job de CI próprios:

```sh
python3.13 -m venv ~/.venvs/alert-triage
~/.venvs/alert-triage/bin/pip install -r requirements-triage-dev.txt
~/.venvs/alert-triage/bin/python -m pytest -q -p no:cacheprovider tests/test_triage_*.py
```

Os testes (sem rede) cobrem o caminho feliz em `DRY_RUN` (evento em leitor S3 local, fixtures, modelo falso por `httpx.MockTransport`) e os cinco casos do plano: evento inválido (`load` falha antes do modelo e do Slack), regra sem consultas (`failed`/`collector_error` publicada), modelo fora do ar ou saída inválida (`failed` publicada, nunca texto do modelo), falha no POST do Slack (`publish_failed` e passo com erro) e reexecução (mesma auditoria, mesmo `trace_id`).

## Como funciona

```
CronWorkflow vuln-scan
  scan (clona os três repositórios em /work/repos, grava shas.json e traceparent)  --parâmetro traceparent-->
  fix  (templateRef vuln-fix/main, uma execução por rodada)

Volume de trabalho do Workflow (volumeClaimTemplates `work`, em /work): o laboratório não tem artifact repository.
WorkflowTemplate vuln-fix, main
  fix (sem credencial)  --/work/fix-->  publish (GITHUB_TOKEN)  --/work/publish-->  notify (SLACK_WEBHOOK_URL)
  publish e notify só rodam se o fix imprimiu `ready` (há patch verificado)
```

O `fix` agrupa os pacotes acusados em unidades de subida (um pacote gerenciado pelo parent; um BOM importado e seus membros; uma família de mesmo groupId e versão; um transitivo, que passa a ser fixado no parent). Cada unidade é provada sozinha, sobre cópias dos três repositórios: parent (sobe as versões e a própria versão, patch, `mvn install`), lib (aponta para o parent novo, sobe a própria versão, build e testes, `mvn install`), service (aponta para parent e lib, build, testes e re-scan). As que passam são combinadas e a combinação é provada de novo; se ficar vermelha, uma bisseção acha a unidade culpada, que sai (no máximo 3 voltas; passou disso, o conjunto é refeito de forma gulosa, uma unidade por vez enquanto fica verde). Antes de uma unidade sair, o gancho N2 (`N2_HOOK`, vazio por padrão: comando que recebe `<in>` com `repo/` e `error.log` e `<out>` e devolve `<out>/patch.diff`; falha, saída diferente de zero ou timeout contam como "N2 não resolveu" para a unidade, e a rodada segue) tem uma chance. A recommendation grava `level: N2` para o verde que veio de patch do gancho e `N1` nos demais. Antes de qualquer push, o `publish` recusa a rodada se o patch do serviço declara versão de terceiro (só o `<version>` do parent e a property `demo-lib.version` podem mudar), se algum patch toca `.github/`, `Dockerfile` ou `*.sh`, ou se o diff passa de 1000 linhas (`MAX_DIFF_LINES`). O resultado final é sempre verde nos três repositórios; o que saiu fica como "voltou: precisa de migração de código" (ou "sem correção publicada", quando a última release ainda é acusada).

Cada passo lê e escreve no volume `/work`; o `traceparent` da rodada vai do scan para os demais pela variável `LAB_TRACEPARENT`. Segredos entram por `secretKeyRef` (`vuln-fixer-github-app` chave `token`; `slack-webhook` chave `url`; `litellm-fix-n2` chave `key`, a chave virtual do gateway para o N2). A recommendation é por advisory: `failed` e `no_change` saem do `fix`; para os advisories fechados o `fix` grava só o bloco `fix` e o `publish` completa o documento com `pr_opened`, `pr_number` do PR do parent (onde o fix nasce) e o hash do patch do parent.

N2: no `fix`, `N2_HOOK=/opt/n2/n2-adapter`, o adaptador do agent-step-images, que roda no mesmo pod. Ele copia o repositório que quebrou, roda o Cline CLI headless contra o gateway (`OPENAI_BASE_URL`, suposto `http://litellm.ai-gateway.svc:4000/v1`, e `MODEL=fix-n2`, ADR-0006), com tempo e passos limitados, sem nenhum segredo do pod no ambiente do agente e com o Maven offline. Só grava `patch.diff` com `mvn verify` verde e recusa diff que toca `.github/`, `Dockerfile`, `*.sh`, versão em `pom.xml` ou desliga teste. O `fix` aplica o patch e refaz a prova inteira. O `publish` leva `N2_PROMPT=n2-migration.v1` e `N2_MODEL=fix-n2`, que o contrato exige em `level: N2`. Contrato, variáveis e códigos de saída: README do agent-step-images.

## Não testado

- Triagem: ensaiada num k3d (Argo v4.1.6, `make up` do lab-infra, imagem construída localmente e não publicada): alerta assinado no adapter, evento no MinIO, Workflow `alert-triage` com `load` lendo o MinIO real pelo usuário só-leitura, `collect`, `triage` e `publish` num receptor HTTP no lugar do Slack, com o mesmo trace_id do adapter ao texto. O modelo não foi alcançado no cluster (a rajada usa uma regra sem consultas, que dá `collector_error`). Antes disso, o Slack só no `DRY_RUN` e com `urlopen` falso, e o modelo só por servidor falso. O template usa o que o `make up` do lab-infra cria: `minio.lab.svc:9000` sem TLS, o Secret `alert-triage-minio` (`access-key`, `secret-key`) e o Service `ollama.argo.svc:11434` apontado para o Ollama no Windows. Ficam à mão, no namespace `argo`: `kubectl -n argo apply -f workflows/rbac.yaml -f workflows/alert-triage.yaml`, o Secret `slack-webhook` (`url`) e, se o modelo pedir chave, `alert-triage-model` (`key`). O `pip install git+...` do `triage-eval` exige o repositório público (ou token no CI).
- Cluster: ensaiado num k3d (Argo v4.1.6, `make up` do lab-infra, imagem construída localmente, rede pelo proxy da sessão): `vuln-scan` disparado do `CronWorkflow`, `templateRef` para o `vuln-fix`, PVC `maven-cache` e mutex, `scan` real (clones do github.com, Maven, OSV-Scanner), `fix` real em 10 min (16 pacotes corrigidos, 10 voltaram, os mesmos da medição fora do cluster), `publish` em `DRY_RUN` (PR `draft: true` montado, nada enviado ao GitHub) e `notify` num receptor HTTP no lugar do Slack, com o trace_id do scan. O N2 rodou o harness 7 vezes e não mudou nada: o gateway LiteLLM (ADR-0006) não existe no lab. Achado e corrigido: o gancho N2 recebia a prova verde do passo 3 e o `fix` caía com `KeyError`.
- Imagem: o `Dockerfile` não foi construído aqui (sem Docker daemon) nem publicado; a tag `0.2.0` não existe e o job `image` do CI só construiu, sem push. A base `ghcr.io/open-eda-labs/agent-step-images:0.1.0` está publicada e fixada por digest; o CI a puxa sem login, então o job `image` falha enquanto o pacote no GHCR for privado. Os digests das duas bases foram lidos do registry do Docker Hub (índice multi-arquitetura), mas a build com eles não foi feita.
- GitHub Packages: parent e lib são resolvidos dos clones (`mvn install` local), não do registro; a leitura autenticada do GitHub Packages, que o CI dos repositórios usa, nunca foi exercitada aqui. O `settings.xml` só foi lido pelo Maven (`help:effective-settings`); nenhum download com token aconteceu, e o 401 sem token é observação, não confirmação. O Secret `github-packages-read` não existe.
- Tags reais: `git ls-remote` nunca rodou contra o github.com; a segunda rodada foi medida com remotos locais (`REMOTE_BASE`) e as releases simuladas por tags locais e `mvn install` (ver `docs/fix-measurement.md`).
- GitHub App: `publish` nunca falou com a API do GitHub. No pytest o fetch do SHA, o `git apply`, o commit e o push foram testados contra remotos locais, e o PR com um `post` simulado; a consulta de PR aberto (`existing`) é simulada e nunca rodou contra o GitHub, e o fetch por SHA nunca rodou contra o github.com.
- Slack: `notify` testado no `DRY_RUN` e no ensaio em k3d contra um receptor HTTP; nunca contra o Slack de verdade.
- N2: um ensaio fora do cluster (ver `docs/fix-measurement.md`, "Ensaio do N2"): unidade snakeyaml, `fix.n2` real, adaptador e Cline 3.0.74 de verdade, uma vez com modelo falso e uma com o Gemma 4 31B do NVIDIA NIM direto (sem LiteLLM). O re-scan foi trocado por um stub (sem osv-scanner na sessão), e a rodada inteira (`main`) com o gancho não rodou. O LiteLLM, a rota `fix-n2`, o Secret `litellm-fix-n2` e o Service suposto não existem. A unidade única nunca foi exercitada numa combinação de unidades com Maven.
- `scan` e `fix` reais só rodaram no ensaio em k3d acima; o GitHub Packages foi lido pelo proxy da sessão, com credencial injetada, não pelo Secret `github-packages-read`.
- Retentativa: o plugin não repete mais por cima do `mvn`; a falha `ArrayIndexOutOfBoundsException` do plugin (provável 429, sem aviso de rede no log) agora derruba o passo, sem retentativa.
- Rede restrita por domínio (só Maven Central, OSV e GitHub): a `NetworkPolicy` do `lab-infra` filtra só por porta; por domínio exige proxy de saída ou outro CNI.

## Pendências

- Emitir o token curto da GitHub App (JWT da App para token de instalação) antes do `publish`; hoje o Secret precisa já conter um token válido.
- `dataref` do evento aponta para `s3://scan-results/osv-scanner/<data>/<repo>.json` (como no exemplo do contrato), mas esse bucket não existe e não há armazenamento: os eventos e o `osv-scanner.json` ficam só no volume do Workflow.
- Diff de SBOM no corpo do PR: ainda não gerado.
- Detecção por tag, não por publicação: a tag `v*` existir não prova que o workflow de release terminou e publicou no GitHub Packages; se a rodada rodar entre os dois, o Maven não acha o artefato e o fix sai com erro de resolução, sem PR (a próxima rodada tenta de novo).
- Rodada da lib atrás do parent: reconstrói o serviço só para o scan; não gera recommendation (nenhum advisory é fechado por ela) e o aviso do Slack diz 0 pacotes corrigidos.
- Com PR aberto no branch `vuln-fix/<12 hex do patch do parent>` o `publish` sai com sucesso sem atualizar o PR; branch já existente sem PR aberto faz o `git push` falhar (falha fechada).
- A recommendation do contrato é por advisory e `pr_number` não diz de qual repositório é; o link que o contrato manda o workflow montar (repositório do evento) apontaria para o serviço. O `notify` monta os links dos PRs a partir de `prs.json`. `manifest_path` do evento vale `target/bom.json` e o schema descreve o `pom.xml`. O schema não foi alterado.
- CI fixer: só `collect` e `reproduce` (passo 2 do `ci-fixer.md`). Faltam o `ci-fix.yaml` com `fix`, `publish` e `notify` em `DRY_RUN` (passo 3) e a imagem com Go no `agent-step-images`; a imagem atual dos passos não tem Go. `reproduce` com PostgreSQL e NATS depende dos sidecars, ainda não escritos.
- O lint do CI usa `open-eda-labs/.github/...lint.yml@main`, referência mutável (as actions já vão por SHA de commit).
