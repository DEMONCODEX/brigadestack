<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark-dark.svg">
    <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark.svg" alt="BrigadeStack by Escoffier Labs" width="380">
  </picture>
</p>

<h1 align="center">Coding-Agenten-Arbeit verifizieren, aktive Sitzungen koordinieren und Repo-Kontext teilen.</h1>

<p align="center">
  <a href="../../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.fr.md">Français</a> ·
  <strong>Deutsch</strong> ·
  <a href="./README.pt-BR.md">Português</a>
</p>

> Dies ist eine deutsche Übersetzung der [englischen README](../../README.md), die als maßgebliche Quelle dient.

BrigadeStack ist ein Local-First-CLI- und MCP-Toolkit für Teams und Einzelentwickler, die mehrere Coding-Agenten parallel betreiben (Claude Code, Codex, Cursor, OpenCode, T3 Code, Orca), ohne ungeprüfte Diffs auszuliefern oder Konflikte zwischen Sitzungen zu riskieren. Es verknüpft Testläufe mit dem exakten Git-Tree-Fingerabdruck, erzwingt deklarierte Prüfgates vor Stop oder Push, analysiert Symbol-Auswirkungen lokal in Rust, verfolgt aktive Sitzungen und Task-Claims und hält geprüfte Markdown-Speicherkarten sowie MCP- und Skill-Konfigurationen über Tools hinweg konsistent.

## Installation

| Paketmanager | Voraussetzung |
| --- | --- |
| pipx | Python 3.11+ |
| npm | Node.js 22+ |

```bash
pipx install brigadestack
# oder
npm install -g brigadestack
```

Nach der Installation steht `brigadestack` (oder `brigade`) bereit. Um die nativen Engines (inklusive Rust-Code-Graph) zu installieren und lokale Harnesses einzurichten:

```bash
brigadestack setup
brigadestack operator quickstart --target . --harnesses claude,codex --no-care
```

## Verifizierungsbelege und lokale Gates

Die Aussage eines Agenten „Tests sind grün“ beweist weder, welcher Befehl lief, noch ob sich der Arbeitsbaum danach geändert hat. `brigadestack work verify run` führt Prüfungen mit `shell=False` aus und schreibt einen prüfbaren Beleg (Receipt) unter `.brigade/work/verify-runs/`, gebunden an den exakten Git-Tree-Fingerabdruck.

```bash
brigadestack work verify run --target . --command "python -m pytest -q tests/test_payments.py"
```

<p align="center">
  <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/readme-check-record.svg" alt="Prüfbeleg mit Befehl, Exit-Code 0, stdout/stderr-Logs, Tree-Fingerabdruck und Basis-Commit" width="760">
</p>

Belege lassen sich mit `brigadestack work verify runs` und `brigadestack work verify show <run-id>` einsehen:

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

### Pflichtprüfungen und selektive Testpläne deklarieren

Lege `verify/required-check.json` auf dem Standard-Branch ab, damit Stop-Hooks, Closeout und `push-check` Belege gegen die vertrauenswürdige Merge-Basis prüfen:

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
# 1. Betroffene Pflicht-Tests für das aktuelle Worktree planen
brigadestack work verify required --worktree --json

# 2. Geplanten Befehl ausführen und Beleg speichern
brigadestack work verify run --target . \
  --argv-json '["./scripts/verify-focused","--","tests/test_payments.py","tests/test_retries.py"]'

# 3. Vor dem Push prüfen, ob ein passender grüner Beleg für HEAD vorliegt
brigadestack work verify push-check --ref HEAD

# 4. Abschlussbericht erzeugen (lokale Checks + HEAD-CI-Status)
brigadestack work closeout latest
```

Ein Beleg zählt nicht, wenn sich der Baum während der Prüfung änderte, ein Wrapper (`env`, `timeout`, `PYTEST_ADDOPTS`) den Befehl veränderte oder ein neuerer Fehlschlag auf demselben Baum vorliegt. Arbeitsbereiche wählen `strict`, `observe` oder `off`; die erforderliche CI auf `HEAD` bleibt das unabhängige Sicherheitsnetz (`brigadestack work verify ci`). Siehe [Verifizierungsmodi und Belege](../verify-gate.md), [Pflicht-Testplanung](../verify-required.md) und [Work Closeout](../work-closeout.md).

## Lokaler Code-Graph

Frage Aufrufer, Aufgerufene und Auswirkungen lokal ab, bevor du geteilte Symbole änderst, ganz ohne gehosteten Dienst. Ist der Rust-Code-Graph indexiert, fügt `work verify run` zudem ein `code_graph_delta` zum Beleg hinzu.

```bash
brigadestack code sync --target .
brigadestack code impact retry_charge --target .
brigadestack code callers retry_charge --target .
brigadestack code context "payments retry policy" --target .
```

`brigadestack setup` installiert `brigade-code-graph-mcp`, damit Agenten Strukturabfragen direkt über MCP ausführen können. Siehe [Code-Intelligence](../code-intelligence.md).

## Sitzungssichtbarkeit, Task-Claims und Worker-Dispatch

Verhindere, dass parallele Agenten dieselben Dateien bearbeiten oder dieselbe Aufgabe doppelt übernehmen.

```bash
brigadestack work brief --target .
brigadestack work claim payments-retry-fix
brigadestack fleet sessions --json
brigadestack fleet claims
```

| Integration | Leistung von BrigadeStack |
| --- | --- |
| Claude Code, Codex, Cursor, OpenCode | Workspace-Anweisungen, Verify-Hooks, MCP-Sync, Skills und Handoff-Postfächer. |
| [T3 Code](../t3-governed-delegation.md) | Sitzungspräsenz und lokale Unteraufgaben mit Claim-, Status-, Ergebnis- und Bestätigungsverfolgung. |
| [Orca](../orca-governed-delegation.md) | Lokale Orca-Worker mit Claim-, Beleg- und Ergebnisverfolgung. |
| [ChatGPT Dot](../grokbot-dot.md) & [Claude Duet](../duet-connector.md) | Selbstgehostete Konnektoren für Speicher, Skills, Hub-Nachrichten und schreibgeschützte Flottenansichten. |

## Geprüfter Speicher, Handoffs, MCP-Sync und Skills

Projektentscheidungen liegen als einfache Markdown-Karten in `memory/cards/`. Agenten verändern den Speicher nicht direkt, sondern erstellen Handoff-Entwürfe (`brigadestack handoff draft`); ein Verantwortlicher prüft und legt dauerhafte Karten ab, die danach über `brigadestack memory search` auffindbar sind.

```bash
brigadestack handoff draft --type decision --inbox claude \
  --title "Payments retry policy" \
  --summary "Retry transient failures up to three times. Skip retries on 4xx responses." \
  --action create-card --target-card payments-retry-policy.md

brigadestack memory search "payments retry"
brigadestack memory reflect run --dry-run --target .
```

Teile MCP-Server-Konfigurationen über `.brigade/mcp.json` und prüfe Änderungen mit `brigadestack mcp sync`. Siehe [MCP-Sync](../mcp-sync.md), [Memory Care](../memory-care.md) und [Skill-Registry](../skill-registry.md).

## Architektur und Richtung zur einheitlichen Rust-Engine

Derzeit koordiniert die Python-CLI `brigade` die Abläufe, während native Rust-Engines und Subsystem-Crates im Wurzel-Cargo-Workspace unter `engines/` laufen: `verify`, `code-graph`, `hub`, `brigade-guard`, `work`, `memory` und `fleet-client` (neben `evidence-ledger` in Go).

Die langfristige Richtung ist eine **einzige vereinheitlichte `brigade`-Rust-Binärdatei** (`engines/brigade/`). Subsysteme werden schrittweise als Bibliotheks-Crates unter `engines/<subsystem>` portiert und verwenden exakt dieselben Dateiformate wie die Python-CLI, sodass bestehende Workspaces und Belege kompatibel bleiben. Bis alle Unterbefehle portiert sind, bleibt die Python-CLI der aktive Einstiegspunkt. Siehe [engines/brigade/README.md](../../engines/brigade/README.md) und [ROADMAP.md](../../ROADMAP.md).

## Maschinenübergreifend, Grenzen und Mitwirkung

- **Maschinenübergreifend:** Ein selbstgehosteter Fleet Hub im eigenen Netzwerk teilt Speicherkarten, Sitzungspräsenz, Checkout-Claims, Nachrichten und Routing-Regeln ([Fleet Sync](../fleet-sync.md), [Windows-Hub-Runbook](../runbooks/fleet-hub-windows.md)).
- **Grenzen:** Ein Handoff bleibt ein Entwurf, bis er geprüft abgelegt wird. Reflection schlägt Änderungen vor; Konflikte erfordern immer menschliche Prüfung. Das Container-Hub-Image ist eine Linux-Vorschau, und der Dot-Listener läuft nur unter Linux.
- **Mitwirken:** Siehe [Contributor Guide](../../CONTRIBUTING.md#your-first-pr).
