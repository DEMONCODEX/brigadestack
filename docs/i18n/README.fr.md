<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark-dark.svg">
    <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark.svg" alt="BrigadeStack by Escoffier Labs" width="380">
  </picture>
</p>

<h1 align="center">Vérifiez le travail des agents de code, coordonnez les sessions actives et partagez le contexte du dépôt.</h1>

<p align="center">
  <a href="../../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.es.md">Español</a> ·
  <strong>Français</strong> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.pt-BR.md">Português</a>
</p>

> Ceci est une traduction française du [README anglais](../../README.md), qui fait référence.

BrigadeStack est une boîte à outils CLI et MCP local-first pour exécuter plusieurs agents de code (Claude Code, Codex, Cursor, OpenCode, T3 Code, Orca) sans livrer de diffs non vérifiés ni provoquer de conflits entre sessions. Elle lie les exécutions de tests à l'empreinte exacte de l'arbre Git, applique des garde-fous de vérification avant arrêt ou push, analyse localement l'impact des symboles en Rust, suit les sessions actives et les réservations de tâches, et synchronise les cartes mémoire Markdown revues ainsi que les configurations MCP/skills entre outils.

## Installation

| Outil | Prérequis |
| --- | --- |
| pipx | Python 3.11+ |
| npm | Node.js 22+ |

```bash
pipx install brigadestack
# ou
npm install -g brigadestack
```

Après l'installation, exécutez `brigadestack` (ou `brigade`). Pour installer les moteurs natifs (dont le graphe de code Rust) et configurer vos outils locaux :

```bash
brigadestack setup
brigadestack operator quickstart --target . --harnesses claude,codex --no-care
```

## Reçus de vérification et portes locales

Un agent affirmant que « les tests passent » ne prouve pas quelle commande a tourné ni si l'arbre a changé ensuite. `brigadestack work verify run` exécute les vérifications avec `shell=False` et écrit un reçu consultable dans `.brigade/work/verify-runs/` lié à l'empreinte exacte de l'arbre Git.

```bash
brigadestack work verify run --target . --command "python -m pytest -q tests/test_payments.py"
```

<p align="center">
  <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/readme-check-record.svg" alt="Reçu de vérification affichant la commande, le code de sortie 0, les journaux stdout/stderr, l'empreinte de l'arbre et le commit de base" width="760">
</p>

Inspectez n'importe quel reçu avec `brigadestack work verify runs` et `brigadestack work verify show <run-id>` :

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

### Déclarer les vérifications requises et les plans sélectifs

Versionnez `verify/required-check.json` sur la branche par défaut afin que les hooks d'arrêt, la clôture et `push-check` valident les reçus par rapport à la base de fusion de confiance :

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
# 1. Planifier les tests requis pour le worktree courant
brigadestack work verify required --worktree --json

# 2. Exécuter la commande planifiée et enregistrer le reçu
brigadestack work verify run --target . \
  --argv-json '["./scripts/verify-focused","--","tests/test_payments.py","tests/test_retries.py"]'

# 3. Vérifier avant le push qu'un reçu valide correspond au commit HEAD
brigadestack work verify push-check --ref HEAD

# 4. Produire un résumé de clôture (vérifications locales + état CI sur HEAD)
brigadestack work closeout latest
```

Un reçu est rejeté si l'arbre a changé pendant l'exécution, si un wrapper (`env`, `timeout`, `PYTEST_ADDOPTS`) a altéré la commande ou si un échec plus récent existe sur le même arbre. Chaque espace choisit `strict`, `observe` ou `off` ; la CI requise sur `HEAD` reste le filet de sécurité indépendant (`brigadestack work verify ci`). Voir [modes de vérification et reçus](../verify-gate.md), [planification des tests requis](../verify-required.md) et [clôture de travail](../work-closeout.md).

## Graphe de code local

Interrogez localement les appelants, appelés et le rayon d'impact avant de modifier un symbole partagé, sans service hébergé. Une fois le graphe Rust indexé, `work verify run` joint aussi un résumé `code_graph_delta` au reçu.

```bash
brigadestack code sync --target .
brigadestack code impact retry_charge --target .
brigadestack code callers retry_charge --target .
brigadestack code context "payments retry policy" --target .
```

`brigadestack setup` installe `brigade-code-graph-mcp` pour permettre aux agents d'exécuter ces requêtes via MCP. Voir [intelligence de code](../code-intelligence.md).

## Visibilité des sessions, réservations de tâches et délégation

Empêchez des agents parallèles d'éditer les mêmes fichiers ou de revendiquer deux fois la même tâche.

```bash
brigadestack work brief --target .
brigadestack work claim payments-retry-fix
brigadestack fleet sessions --json
brigadestack fleet claims
```

| Intégration | Ce que BrigadeStack fournit |
| --- | --- |
| Claude Code, Codex, Cursor, OpenCode | Instructions d'espace de travail, hooks de vérification, synchronisation MCP, skills et boîtes de handoff. |
| [T3 Code](../t3-governed-delegation.md) | Présence de session et sous-tâches locales avec suivi des réservations, statuts, résultats et accusés. |
| [Orca](../orca-governed-delegation.md) | Workers Orca locaux avec suivi des réservations, reçus et résultats. |
| [ChatGPT Dot](../grokbot-dot.md) & [Claude Duet](../duet-connector.md) | Connecteurs auto-hébergés pour mémoire, skills, messages Hub et vues flotte en lecture seule. |

## Mémoire revue, handoffs, synchronisation MCP et skills

Les décisions projet sont stockées en cartes Markdown dans `memory/cards/`. Les agents rédigent des brouillons de handoff (`brigadestack handoff draft`) sans modifier directement la mémoire ; un responsable valide et classe ce qui doit durer, puis tout agent peut interroger la mémoire avec `brigadestack memory search`.

```bash
brigadestack handoff draft --type decision --inbox claude \
  --title "Payments retry policy" \
  --summary "Retry transient failures up to three times. Skip retries on 4xx responses." \
  --action create-card --target-card payments-retry-policy.md

brigadestack memory search "payments retry"
brigadestack memory reflect run --dry-run --target .
```

Partagez la configuration MCP dans `.brigade/mcp.json` et prévisualisez avec `brigadestack mcp sync`. Voir [synchronisation MCP](../mcp-sync.md), [entretien mémoire](../memory-care.md) et [registre de skills](../skill-registry.md).

## Architecture et direction vers un moteur Rust unifié

Aujourd'hui, le CLI Python `brigade` orchestre les flux tandis que les moteurs et crates natifs Rust cohabitent dans le workspace Cargo racine sous `engines/` : `verify`, `code-graph`, `hub`, `brigade-guard`, `work`, `memory` et `fleet-client` (aux côtés de `evidence-ledger` en Go).

La direction à long terme est un **binaire Rust unique et unifié `brigade`** (`engines/brigade/`). Chaque sous-système est porté progressivement sous forme de crate bibliothèque dans `engines/<subsystem>` utilisant les mêmes formats sur disque que le CLI Python, garantissant la compatibilité des espaces et reçus existants. Tant que tous les verbes ne sont pas portés, le CLI Python reste le point d'entrée actif. Voir [engines/brigade/README.md](../../engines/brigade/README.md) et [ROADMAP.md](../../ROADMAP.md).

## Multi-machines, limites et contribution

- **Multi-machines :** Un Fleet Hub auto-hébergé sur votre réseau partage cartes mémoire, présence de sessions, réservations de checkout, messages et politique de routage ([synchronisation flotte](../fleet-sync.md), [guide Hub Windows](../runbooks/fleet-hub-windows.md)).
- **Limites :** Un handoff reste un brouillon jusqu'à sa validation. La réflexion propose des mises à jour et tout conflit passe par une revue humaine. L'image conteneur du Hub est une préversion Linux uniquement, et le listener Dot fonctionne sous Linux uniquement.
- **Contribuer :** Consultez le [guide de contribution](../../CONTRIBUTING.md#your-first-pr).
