<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark-dark.svg">
    <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark.svg" alt="BrigadeStack by Escoffier Labs" width="380">
  </picture>
</p>

<h1 align="center">Verifique o trabalho de agentes de código, coordene sessões ativas e compartilhe o contexto do repositório.</h1>

<p align="center">
  <a href="../../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <strong>Português</strong>
</p>

> Esta é uma tradução em português do [README em inglês](../../README.md), que é a fonte canônica.

BrigadeStack é um conjunto de ferramentas CLI e MCP local-first para executar múltiplos agentes de código (Claude Code, Codex, Cursor, OpenCode, T3 Code, Orca) sem publicar diffs sem verificação nem deixar sessões sobrescreverem umas às outras. Ele vincula execuções de testes à impressão digital exata da árvore Git, aplica gates de verificação declarados antes de parar ou fazer push, mapeia impacto de símbolos localmente em Rust, acompanha sessões ativas e reservas de tarefas, e mantém alinhados cartões Markdown de memória revisados e configurações MCP/skills entre ferramentas.

## Instalação

| Se você usa | Requer |
| --- | --- |
| pipx | Python 3.11+ |
| npm | Node.js 22+ |

```bash
pipx install brigadestack
# ou
npm install -g brigadestack
```

Após instalar, execute `brigadestack` (ou `brigade`). Para instalar os motores nativos (incluindo o grafo de código em Rust) e configurar suas ferramentas locais:

```bash
brigadestack setup
brigadestack operator quickstart --target . --harnesses claude,codex --no-care
```

## Recibos de verificação e gates locais

Um agente dizer "os testes passaram" não prova qual comando rodou nem se a árvore mudou depois. `brigadestack work verify run` executa verificações com `shell=False` e grava um recibo auditável em `.brigade/work/verify-runs/` vinculado à impressão digital exata da árvore Git.

```bash
brigadestack work verify run --target . --command "python -m pytest -q tests/test_payments.py"
```

<p align="center">
  <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/readme-check-record.svg" alt="Registro de verificação mostrando comando, código de saída 0, logs stdout/stderr, impressão digital da árvore e commit base" width="760">
</p>

Inspecione qualquer recibo com `brigadestack work verify runs` e `brigadestack work verify show <run-id>`:

```json
{
  "schema_version": 2,
  "run_id": "20261218-104215-work-verify-a1b2c3",
  "status": "completed",
  "duration_seconds": 4.21,
  "commands": [
    {
      "command": "python -m pytest -q tests/test_payments.py",
      "argv": ["python", "-m", "pytest", "-q", "tests/test_payments.py"],
      "status": "completed",
      "exit_code": 0
    }
  ],
  "code_graph_delta": { "changed_symbol_count": 2 },
  "git": { "branch": "fix-retries", "dirty_files": 0 }
}
```

### Declarar verificações obrigatórias e planos seletivos

Versione `verify/required-check.json` na branch padrão para que hooks de parada, fechamento e `push-check` validem recibos contra a base de merge confiável:

```json
{
  "schema": "brigade.verify_required_check.v1",
  "argv_prefix": ["./scripts/verify-focused"],
  "needs_arguments": true,
  "needs_passed_tests": true,
  "needs_plan_coverage": true
}
```

```bash
# 1. Planejar os testes obrigatórios para o worktree atual
brigadestack work verify required --worktree --json

# 2. Executar o comando planejado e gravar o recibo
brigadestack work verify run --target . \
  --argv-json '["./scripts/verify-focused","--","tests/test_payments.py","tests/test_retries.py"]'

# 3. Verificar antes do push se o commit HEAD tem um recibo aprovado correspondente
brigadestack work verify push-check --ref HEAD

# 4. Gerar resumo de fechamento (verificações locais + status de CI em HEAD)
brigadestack work closeout latest
```

Um recibo não conta se a árvore mudou durante a execução, se um wrapper (`env`, `timeout`, `PYTEST_ADDOPTS`) alterou o comando ou se houve uma falha mais recente na mesma árvore. Workspaces escolhem o modo `strict`, `observe` ou `off`; o CI obrigatório em `HEAD` continua sendo a garantia independente (`brigadestack work verify ci`). Veja [modos de verificação e recibos](../verify-gate.md), [planejamento de testes obrigatórios](../verify-required.md) e [fechamento de trabalho](../work-closeout.md).

## Grafo de código local

Consulte chamadores, chamados e raio de impacto localmente antes de alterar símbolos compartilhados, sem serviço hospedado. Quando o grafo em Rust está indexado, `work verify run` também anexa um resumo `code_graph_delta` ao recibo.

```bash
brigadestack code sync --target .
brigadestack code impact retry_charge --target .
brigadestack code callers retry_charge --target .
brigadestack code context "payments retry policy" --target .
```

`brigadestack setup` instala `brigade-code-graph-mcp` para que agentes façam consultas estruturais diretamente via MCP. Veja [inteligência de código](../code-intelligence.md).

## Visibilidade de sessões, reserva de tarefas e despacho de workers

Evite que agentes em paralelo editem os mesmos arquivos ou assumam a mesma tarefa duas vezes.

```bash
brigadestack work brief --target .
brigadestack work claim payments-retry-fix
brigadestack fleet sessions --json
brigadestack fleet claims
```

| Integração | O que o BrigadeStack oferece |
| --- | --- |
| Claude Code, Codex, Cursor, OpenCode | Instruções do workspace, hooks de verificação, sincronização MCP, skills e caixas de handoff. |
| [T3 Code](../t3-governed-delegation.md) | Presença de sessão e subtarefas locais com rastreamento de reservas, status, resultados e confirmações. |
| [Orca](../orca-governed-delegation.md) | Workers locais do Orca com rastreamento de reservas, recibos e resultados. |
| [ChatGPT Dot](../grokbot-dot.md) e [Claude Duet](../duet-connector.md) | Conectores auto-hospedados para memória, skills, mensagens do Hub e visões somente leitura da frota. |

## Memória revisada, handoffs, sincronização MCP e skills

Decisões do projeto ficam em cartões Markdown em `memory/cards/`. Agentes criam rascunhos de handoff (`brigadestack handoff draft`) em vez de alterar a memória diretamente; um responsável revisa e arquiva o que deve permanecer, e qualquer agente pode buscar com `brigadestack memory search`.

```bash
brigadestack handoff draft --type decision --inbox claude \
  --title "Payments retry policy" \
  --summary "Retry transient failures up to three times. Skip retries on 4xx responses." \
  --action create-card --target-card payments-retry-policy.md

brigadestack memory search "payments retry"
brigadestack memory reflect run --dry-run --target .
```

Compartilhe a configuração de servidores MCP em `.brigade/mcp.json` e visualize alterações com `brigadestack mcp sync`. Veja [sincronização MCP](../mcp-sync.md), [cuidado de memória](../memory-care.md) e [registro de skills](../skill-registry.md).

## Arquitetura e direção para o motor Rust unificado

Hoje o CLI Python `brigade` coordena os fluxos enquanto motores e crates nativos em Rust vivem no workspace Cargo raiz em `engines/`: `verify`, `code-graph`, `hub`, `brigade-guard`, `work`, `memory` e `fleet-client` (ao lado do `evidence-ledger` em Go).

A direção de longo prazo é um **único binário Rust unificado `brigade`** (`engines/brigade/`). Os subsistemas estão sendo portados de forma incremental como crates de biblioteca em `engines/<subsystem>` que leem e escrevem os mesmos formatos em disco do CLI Python, mantendo total compatibilidade com workspaces e recibos existentes. Até que todos os verbos sejam portados, o CLI Python continua sendo o ponto de entrada ativo. Veja [engines/brigade/README.md](../../engines/brigade/README.md) e [ROADMAP.md](../../ROADMAP.md).

## Entre máquinas, limites e contribuição

- **Entre máquinas:** Um Fleet Hub auto-hospedado na sua rede compartilha cartões de memória, presença de sessões, reservas de checkout, mensagens e política de roteamento ([sincronização de frota](../fleet-sync.md), [guia do Hub no Windows](../runbooks/fleet-hub-windows.md)).
- **Limites:** Um handoff permanece como rascunho até ser revisado e arquivado. A reflexão apenas propõe atualizações e conflitos sempre vão para revisão humana. A imagem de contêiner do Hub é uma prévia apenas para Linux, e o listener do Dot funciona apenas em Linux.
- **Contribuir:** Comece pelo [guia de contribuição](../../CONTRIBUTING.md#your-first-pr).
