# alert-triage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** WorkflowTemplate `alert-triage` (P3) com quatro passos, testável sem cluster.

**Architecture:** O `intake-adapter` grava o evento normalizado no MinIO e passa `event-ref`. Os passos do template, em `agent-workflows/steps/triage/`, leem o evento, coletam evidência por um coletor de fixtures, chamam a função pública `triage()` do `triage-eval` (pinado por commit) e publicam no Slack com auditoria.

**Spec:** `open-eda-labs.github.io/docs/adr/0013-alert-triage-template-e-evidencia.md` (decisões) e `docs/PLANO_MESTRE.md`, seção "P3 Intake e Workflow de 4 passos".

## Global Constraints

- Repositórios clonados lado a lado em `/home/user`. Branch `claude/trusting-goodall-gypasm` em todos. Commits com os trailers da sessão; sem push pelo implementador.
- Mensagens, comentários e docs em português.
- ADR-0012 vale para código novo ou alterado: toda função com CRAP abaixo de 10, sem duplicação a 0,8, nenhum mutante sobrevivente em código coberto. Ferramentas em `/tmp/claude-0/-home-user/84022d38-f275-59e3-a382-0f1b388c1777/scratchpad/ub/` (`crapper`, `dryer`, `mutator`); rodar no que mudou.
- Nenhum segredo em arquivo. Chave do modelo só por `TRIAGE_EVAL_API_KEY`; Slack por `SLACK_WEBHOOK_URL`; `DRY_RUN=1` não usa a rede.
- Nenhum passo lê o `dataref` (corpo bruto, D-22/D-42). O modelo recebe só o que o replay recebe.
- Versões pinadas (D-40): imagem base por tag e digest; `triage-eval` por commit completo.
- O contrato não se edita fora do `triage-contract`; o `agent-workflows` usa a cópia em `tests/contract/`.

## Review Focus

1. Evento em `event-ref` que não valida contra `alert-event`: o passo `load` falha sem chamar o modelo e sem publicar.
2. `rule_id` sem consultas no registro: recommendation `failed` com `collector_error`, publicada (o humano fica sabendo).
3. Modelo fora do ar ou saída inválida: recommendation `failed` (`model_error`/`output_invalid`) publicada; nunca texto do modelo sem validação.
4. Falha no POST do Slack: o passo `publish` falha (o Argo mostra), a auditoria registra `publish_failed`.
5. Reexecução do mesmo Workflow (retry do Argo): passos idempotentes; a auditoria repete a linha com o mesmo `trace_id`.

---

### Task 1: intake-adapter grava o evento normalizado e passa `event-ref`

**Files:** `internal/payload/payload.go`, `internal/server/server.go`, testes de ambos, `README.md`, `docs/g-p3-roteiro.md`.

- [ ] Teste: uma entrega válida grava, além do corpo bruto, um objeto `events/<sha256 hex do event id>.json` cujo conteúdo é o `Doc` normalizado, byte a byte; o Submit recebe `event-ref` = `s3://<bucket>/events/<hash>.json`, e mantém `event-id`, `dataref` e `traceparent`.
- [ ] Teste: falha ao gravar o evento normalizado responde como a falha ao gravar o corpo bruto hoje (mesmo status, mesma decisão de auditoria) e não submete.
- [ ] Implementar com `payload.Store.Put` existente; função `EventKey(id string) string` em `payload`.
- [ ] README e `docs/g-p3-roteiro.md`: novo parâmetro `event-ref` aceito pelo template.
- [ ] `go vet`, `gofmt -l`, `go test -race ./...`; crapper e mutator nos arquivos tocados.

### Task 2: triage-eval expõe `triage()`

**Files:** `src/triage_eval/run.py` (ou módulo novo `triage.py`), `tests/`, `README.md`.

- [ ] Função pública `triage(alert_event: dict, evidence: list[Evidence], client: Client, registry: QueryRegistry, prompt_text: str, *, model: str, no_think: bool, response_format: ResponseFormat) -> RunResult` com `case_id` = `alert_event["id"]`. `run_case` passa a chamá-la; comportamento e saídas do `run` idênticos (a suíte atual passa sem mudança).
- [ ] `build_messages` e `_assemble` passam a depender só de `alert_event` e `evidence`, não de `Case` inteiro (o `alert_type` e o `raw` não entram no prompt hoje; confirmar).
- [ ] Teste: `triage()` com evento e evidência mínimos e modelo falso devolve recommendation válida; com evidência fora do registro, `output_invalid`.
- [ ] Exportar `triage`, `Evidence`, `QueryRegistry`, `Client`, `Endpoint`, `load_prompt`, `PROMPT_VERSION` em `triage_eval/__init__.py`.
- [ ] README: seção "Uso como biblioteca" (o `alert-triage` instala por commit).
- [ ] ruff, format, mypy --strict, pytest; crapper e mutator nos arquivos tocados.

### Task 3: agent-workflows `steps/triage` e `workflows/alert-triage.yaml`

**Files:** `steps/triage/{load,collect,triage,publish}.py` (ou um módulo com subcomandos), `steps/triage/fixtures/<rule_id>.yaml`, `requirements-triage.txt`, `Dockerfile.triage`, `workflows/alert-triage.yaml`, `tests/test_triage_*.py`, `README.md`.

- [ ] `load`: baixa o evento de `event-ref` (cliente S3 com endpoint, chave e segredo por env; nos testes, diretório local), valida contra `tests/contract/alert-event.yaml`, grava `/work/event.json`. Inválido: sai com erro, sem passos seguintes.
- [ ] `collect`: `QueryRegistry` do `triage-eval` (arquivo `queries.yaml` vindo do pacote ou copiado na imagem pelo commit pinado); coletor de fixtures devolve `Evidence` por `(collector, query_id)`; regra desconhecida grava marcador para `triage` emitir `failed`/`collector_error`. Interface `Collector` com um método; o de fixtures é a única implementação.
- [ ] `triage`: chama `triage_eval.triage(...)`; grava `/work/recommendation.json`; `failed` também é saída normal.
- [ ] `publish`: valida a recommendation contra o contrato; posta texto no Slack (D-41, sem link vindo do modelo); `DRY_RUN=1` só imprime; uma linha JSON de auditoria em stdout com `trace_id`, `event_id`, hash sha256 do contexto enviado e da recommendation, versões e resultado do publish (D-12).
- [ ] `workflows/alert-triage.yaml`: parâmetros `event-id`, `event-ref`, `dataref` (aceito e nunca usado), `traceparent`; volume `/work`; `securityContext` como o `vuln-fix`; Secrets por `secretKeyRef` (MinIO, chave do modelo, webhook do Slack); `argo lint --offline` se disponível, `yamllint --strict`.
- [ ] `Dockerfile.triage`: `python:3.13-slim` por tag e digest, `requirements-triage.txt` com `triage-eval @ git+https://github.com/open-eda-labs/triage-eval@<sha completo do HEAD do branch>`, usuário 10001.
- [ ] Testes ponta a ponta sem rede: os cinco itens do Review Focus, mais o caminho feliz (evento → fixtures → modelo falso por `httpx.MockTransport` ou servidor local → Slack em `DRY_RUN`).
- [ ] README: seção da triagem.
- [ ] pytest; crapper, dryer e mutator em `steps/triage/`.
