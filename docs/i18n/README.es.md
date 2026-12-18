<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark-dark.svg">
    <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark.svg" alt="BrigadeStack by Escoffier Labs" width="380">
  </picture>
</p>

<h1 align="center">Verifica el trabajo de tus agentes de código, coordina sesiones activas y comparte el contexto del repositorio.</h1>

<p align="center">
  <a href="../../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <strong>Español</strong> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.pt-BR.md">Português</a>
</p>

> Esta es una traducción al español del [README en inglés](../../README.md), que es la fuente canónica.

BrigadeStack es un conjunto de herramientas CLI y MCP local-first para ejecutar múltiples agentes de código (Claude Code, Codex, Cursor, OpenCode, T3 Code, Orca) sin enviar cambios sin verificar ni pisarse entre sesiones. Vincula cada ejecución de pruebas a la huella exacta del árbol Git, aplica puertas de verificación declaradas antes de detener una sesión o hacer push, calcula el impacto de símbolos localmente en Rust, rastrea sesiones activas y reservas de tareas, y mantiene sincronizadas las tarjetas Markdown de memoria y la configuración MCP/skills entre herramientas.

## Instalación

| Si usas | Requiere |
| --- | --- |
| pipx | Python 3.11+ |
| npm | Node.js 22+ |

```bash
pipx install brigadestack
# o
npm install -g brigadestack
```

Después de instalar, ejecuta `brigadestack` (o `brigade`). Para instalar los motores nativos (incluido el grafo de código en Rust) y conectar tus herramientas locales:

```bash
brigadestack setup
brigadestack operator quickstart --target . --harnesses claude,codex --no-care
```

## Recibos de verificación y puertas locales

Que un agente diga "las pruebas pasan" no demuestra qué comando se ejecutó ni si el árbol cambió después. `brigadestack work verify run` ejecuta comprobaciones con `shell=False` y guarda un recibo auditable en `.brigade/work/verify-runs/` vinculado a la huella exacta del árbol Git.

```bash
brigadestack work verify run --target . --command "python -m pytest -q tests/test_payments.py"
```

<p align="center">
  <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/readme-check-record.svg" alt="Registro de verificación con comando, código de salida 0, logs stdout/stderr, huella del árbol y commit base" width="760">
</p>

Inspecciona cualquier recibo con `brigadestack work verify runs` y `brigadestack work verify show <run-id>`:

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

### Declarar comprobaciones obligatorias y planes selectivos

Versiona `verify/required-check.json` en tu rama principal para que los hooks de parada, el cierre de sesión y `push-check` validen los recibos contra la base de fusión confiable en lugar del árbol de trabajo local:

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
# 1. Planificar las pruebas afectadas por el árbol de trabajo actual
brigadestack work verify required --worktree --json

# 2. Ejecutar el comando planificado y guardar el recibo
brigadestack work verify run --target . \
  --argv-json '["./scripts/verify-focused","--","tests/test_payments.py","tests/test_retries.py"]'

# 3. Comprobar antes de hacer push que el commit actual tiene un recibo válido
brigadestack work verify push-check --ref HEAD

# 4. Generar resumen de cierre (comprobaciones locales + estado de CI en HEAD)
brigadestack work closeout latest
```

Un recibo no cuenta si el árbol cambió durante la ejecución, si un envoltorio (`env`, `timeout`, `PYTEST_ADDOPTS`) alteró el comando o si existe un fallo más reciente sobre el mismo árbol. Cada espacio de trabajo elige modo `strict`, `observe` u `off`; el CI obligatorio en `HEAD` sigue siendo la red de seguridad independiente (`brigadestack work verify ci`). Consulta [modos de verificación y recibos](../verify-gate.md), [planificación de pruebas obligatorias](../verify-required.md) y [cierre de trabajo](../work-closeout.md).

## Grafo de código local

Consulta llamadores, llamados y radio de impacto localmente antes de modificar símbolos compartidos, sin servicios alojados. Cuando el grafo en Rust está indexado, `work verify run` también adjunta un resumen `code_graph_delta` al recibo.

```bash
brigadestack code sync --target .
brigadestack code impact retry_charge --target .
brigadestack code callers retry_charge --target .
brigadestack code context "payments retry policy" --target .
```

`brigadestack setup` instala `brigade-code-graph-mcp` para que los agentes consulten la estructura directamente por MCP. Consulta [inteligencia de código](../code-intelligence.md).

## Visibilidad de sesiones, reserva de tareas y despacho de workers

Evita que agentes en paralelo editen los mismos archivos o tomen la misma tarea dos veces.

```bash
# Revisar sesiones activas, archivos modificados y estado de verificación
brigadestack work brief --target .

# Reservar una tarea en el registro local (una segunda reserva es rechazada)
brigadestack work claim payments-retry-fix

# Consultar sesiones activas y reservas entre máquinas (vía Fleet Hub)
brigadestack fleet sessions --json
brigadestack fleet claims
```

| Integración | Qué aporta BrigadeStack |
| --- | --- |
| Claude Code, Codex, Cursor, OpenCode | Instrucciones de espacio de trabajo, hooks de verificación, sincronización MCP, skills y buzones de handoff. |
| [T3 Code](../t3-governed-delegation.md) | Presencia de sesión y subtareas locales con seguimiento de reservas, estado, resultados y confirmaciones. |
| [Orca](../orca-governed-delegation.md) | Workers locales de Orca con seguimiento de reservas, recibos y resultados. |
| [ChatGPT Dot](../grokbot-dot.md) y [Claude Duet](../duet-connector.md) | Conectores autoalojados para memoria, skills, mensajes del Hub y vistas de flota de solo lectura. |

## Memoria revisada, handoffs, sincronización MCP y skills

Las decisiones del proyecto viven como tarjetas Markdown en `memory/cards/`. Los agentes redactan borradores de handoff (`brigadestack handoff draft`) en lugar de editar la memoria directamente; un responsable revisa y archiva lo duradero para que cualquier agente lo encuentre con `brigadestack memory search`.

```bash
brigadestack handoff draft --type decision --inbox claude \
  --title "Payments retry policy" \
  --summary "Retry transient failures up to three times. Skip retries on 4xx responses." \
  --action create-card --target-card payments-retry-policy.md

brigadestack memory search "payments retry"
brigadestack memory reflect run --dry-run --target .
```

Comparte la configuración de servidores MCP en `.brigade/mcp.json` y previsualiza cambios con `brigadestack mcp sync`. Consulta [sincronización MCP](../mcp-sync.md), [cuidado de memoria](../memory-care.md) y [registro de skills](../skill-registry.md).

## Arquitectura y dirección hacia el motor Rust unificado

Hoy el CLI `brigade` en Python coordina los flujos mientras los motores y crates nativos en Rust viven en el workspace Cargo raíz bajo `engines/`: `verify`, `code-graph`, `hub`, `brigade-guard`, `work`, `memory` y `fleet-client` (junto con `evidence-ledger` en Go).

La dirección a largo plazo es un **único binario Rust unificado `brigade`** (`engines/brigade/`). Cada subsistema se está portando incrementalmente como crate librería en `engines/<subsystem>` leyendo y escribiendo los mismos formatos en disco que el CLI en Python, manteniendo compatibilidad total con espacios de trabajo y recibos existentes. Hasta completar todos los subcomandos, el CLI en Python sigue siendo el punto de entrada operativo. Consulta [engines/brigade/README.md](../../engines/brigade/README.md) y [ROADMAP.md](../../ROADMAP.md).

## Entre máquinas, límites y contribuciones

- **Entre máquinas:** Un Fleet Hub autoalojado en tu red comparte tarjetas de memoria, sesiones activas, reservas de checkout, mensajes y políticas de enrutamiento ([sincronización de flota](../fleet-sync.md), [guía del Hub en Windows](../runbooks/fleet-hub-windows.md)).
- **Límites:** Un handoff permanece en borrador hasta ser archivado. La reflexión solo propone actualizaciones y los conflictos siempre pasan por revisión humana. La imagen de contenedor del Hub es una vista previa solo para Linux y el listener de Dot solo funciona en Linux.
- **Contribuir:** Empieza con la [guía de contribución](../../CONTRIBUTING.md#your-first-pr).
