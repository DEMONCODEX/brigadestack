<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark-dark.svg">
    <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark.svg" alt="BrigadeStack by Escoffier Labs" width="380">
  </picture>
</p>

<h1 align="center">コーディングエージェントの作業を検証し、並列セッションを調整し、リポジトリの文脈を共有する。</h1>

<p align="center">
  <a href="../../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <strong>日本語</strong> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.pt-BR.md">Português</a>
</p>

> このドキュメントは [English README](../../README.md) の日本語訳です。最新かつ正式な仕様は英語版を参照してください。

BrigadeStack は、複数のコーディングエージェント（Claude Code、Codex、Cursor、OpenCode、T3 Code、Orca）を同時に運用する際に、未検証の差分を出荷せず、セッション同士の衝突を防ぐためのローカルファーストな CLI・MCP ツールキットです。テスト実行を正確な Git ツリーフィンガープリントに紐付け、停止前やプッシュ前に宣言された検証ゲートを強制し、ローカルの Rust コードグラフでシンボル影響範囲を解析し、稼働中セッションとタスクのクレイムを追跡し、レビュー済みの Markdown メモリカードおよび MCP・スキル設定をツール間で揃えます。

## インストール

| ツール | 要件 |
| --- | --- |
| pipx | Python 3.11+ |
| npm | Node.js 22+ |

```bash
pipx install brigadestack
# または
npm install -g brigadestack
```

インストール後に `brigadestack`（または `brigade`）を実行できます。ネイティブエンジン（Rust コードグラフを含む）を導入し、手元のハーネスを連携するには次を実行します。

```bash
brigadestack setup
brigadestack operator quickstart --target . --harnesses claude,codex --no-care
```

## 検証レシートとローカルゲート

エージェントが「テストは通った」と答えるだけでは、どのコマンドがどの引数で実行されたか、実行後にツリーが変わっていないかは証明できません。`brigadestack work verify run` は `shell=False` でチェックを実行し、正確な Git ツリーフィンガープリントに紐付いた監査可能なレシートを `.brigade/work/verify-runs/` に記録します。

```bash
brigadestack work verify run --target . --command "python -m pytest -q tests/test_payments.py"
```

<p align="center">
  <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/readme-check-record.svg" alt="コマンド、終了コード 0、stdout/stderr ログ、ツリーフィンガープリント、ベースラインコミットを示すチェックレコード" width="760">
</p>

レシートは `brigadestack work verify runs` および `brigadestack work verify show <run-id>` で確認できます。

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

### 必須チェックと選択的テスト計画の宣言

デフォルトブランチに `verify/required-check.json` をコミットしておくと、Stop フック、クローズアウト、プッシュ前チェックが作業ツリーではなく信頼できるマージベースの設定に基づいてレシートを検証します。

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
# 1. 現在のワークツリーに影響する必須テストを計画（設定は信頼できるベースから読み込み）
brigadestack work verify required --worktree --json

# 2. 計画されたコマンドを実行してレシートを記録
brigadestack work verify run --target . \
  --argv-json '["./scripts/verify-focused","--","tests/test_payments.py","tests/test_retries.py"]'

# 3. プッシュ対象のブランチ先端に一致する合格レシートがあるか確認
brigadestack work verify push-check --ref HEAD

# 4. クローズアウト要約を作成（ローカル検証 + `work verify ci` による HEAD の CI 結果）
brigadestack work closeout latest
```

実行中にツリーが変更された場合、`env`・`timeout`・`PYTEST_ADDOPTS` などのラッパーでコマンドが変質した場合、または同一ツリーでより新しい失敗がある場合はレシートは無効になります。ワークスペースは `strict`、`observe`、`off` モードを選択でき、`HEAD` 上の必須 CI が独立した最終確認として機能します（`brigadestack work verify ci`）。詳細は [検証モードとレシート](../verify-gate.md)、[必須テスト計画](../verify-required.md)、[作業クローズアウト](../work-closeout.md) を参照してください。

## ローカルコードグラフ

共有シンボルを編集する前に、呼び出し元・呼び出し先・影響範囲をローカルで即座に照会できます。ホステッドサービスは不要です。Rust コードグラフがインデックス済みの場合、`work verify run` は `code_graph_delta` 要約もレシートに添付します。

```bash
brigadestack code sync --target .
brigadestack code impact retry_charge --target .
brigadestack code callers retry_charge --target .
brigadestack code context "payments retry policy" --target .
```

`brigadestack setup` は `brigade-code-graph-mcp` を導入するため、エージェントは MCP 経由で構造クエリを直接実行できます。詳細は [コードインテリジェンス](../code-intelligence.md) を参照してください。

## セッション可視化・タスククレイム・ワーカーディスパッチ

複数のエージェントが同じファイルを同時編集したり、同じタスクを重複取得したりするのを防ぎます。

```bash
# 作業開始前に稼働中セッション、未コミットファイル、検証状態を確認
brigadestack work brief --target .

# ワークスペース台帳でタスクをクレイム（同じタスクへの2回目のクレイムは拒否）
brigadestack work claim payments-retry-fix

# Fleet Hub 経由で複数マシン上の稼働セッションとチェックアウトクレイムを確認
brigadestack fleet sessions --json
brigadestack fleet claims
```

| 対象 | BrigadeStack が提供するもの |
| --- | --- |
| Claude Code、Codex、Cursor、OpenCode | ワークスペース指示、検証フック、MCP 同期、スキル、ハンドオフ受信箱。 |
| [T3 Code](../t3-governed-delegation.md) | セッションプレゼンスおよび T3 親セッションから起動された子タスクのクレイム・状態・結果・確認追跡。 |
| [Orca](../orca-governed-delegation.md) | コーディネーター起動のローカル Orca ワーカーのクレイム、レシート、結果追跡。 |
| [ChatGPT Dot](../grokbot-dot.md) と [Claude Duet](../duet-connector.md) | メモリ・スキル・Hub メッセージ・読み取り専用フリートビュー用のセルフホストコネクタ（Dot は T3 タスク配送にも対応）。 |

## レビュー済みメモリ・ハンドオフ・MCP 同期・スキル

プロジェクトの意思決定は `memory/cards/` 配下のプレーンな Markdown カードとして保存されます。エージェントはメモリを直接書き換えず、ハンドオフ下書き（`brigadestack handoff draft`）を作成し、オーナーがレビューして採用したカードだけを他のエージェントが検索できます。

```bash
brigadestack handoff draft --type decision --inbox claude \
  --title "Payments retry policy" \
  --summary "Retry transient failures up to three times. Skip retries on 4xx responses." \
  --action create-card --target-card payments-retry-policy.md

brigadestack memory search "payments retry"
brigadestack memory reflect run --dry-run --target .
```

`.brigade/mcp.json` で MCP サーバー設定を共有し、`brigadestack mcp sync` で差分を確認できます。詳細は [MCP 同期](../mcp-sync.md)、[メモリケア](../memory-care.md)、[スキルレジストリ](../skill-registry.md) を参照してください。

## アーキテクチャと統合 Rust エンジンの方向性

現在、ワークフローの司令塔は Python 版 `brigade` CLI が担い、ルート Cargo ワークスペースの `engines/` 配下にネイティブ Rust エンジンおよびサブシステムクレート（`verify`、`code-graph`、`hub`、`brigade-guard`、`work`、`memory`、`fleet-client`）と Go 製 `evidence-ledger` が同居しています。

長期的な方向性は**単一の統合 `brigade` Rust バイナリ**（`engines/brigade/`）への集約です。各サブシステムは `engines/<subsystem>` のライブラリクレートとして段階的に移植されており、Python CLI と同一のディスク形式を読み書きするため、移行期間中も既存のワークスペースとレシートの互換性が保たれます。全サブコマンドの移植が完了するまでは Python CLI が引き続き標準エントリポイントです。詳細は [engines/brigade/README.md](../../engines/brigade/README.md) と [ROADMAP.md](../../ROADMAP.md) を参照してください。

## マルチマシン運用・制約・コントリビューション

- **マルチマシン運用:** 管理下のネットワーク上でセルフホスト Fleet Hub を動かせば、複数マシン間でメモリカード、セッション状態、チェックアウトクレイム、メッセージ、ルーティングポリシーを共有できます（[Fleet 同期](../fleet-sync.md)、[Windows Hub 運用手順](../runbooks/fleet-hub-windows.md)）。
- **制約:** ハンドオフはレビューして配置するまで下書きのままです。リフレクションは提案のみを行い、競合は常に人間がレビューします。コンテナ版 Hub イメージは Linux プレビュー版、Dot リスナーは Linux 専用です。
- **コントリビューション:** [コントリビューターガイド](../../CONTRIBUTING.md#your-first-pr) を参照してください。
