<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark-dark.svg">
    <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark.svg" alt="BrigadeStack by Escoffier Labs" width="380">
  </picture>
</p>

<h1 align="center">验证编码智能体的工作、协调并行会话并共享仓库上下文。</h1>

<p align="center">
  <a href="../../README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.pt-BR.md">Português</a>
</p>

> 本文档为 [English README](../../README.md) 的简体中文译本。英文原版为规范参考。

BrigadeStack 是一套本地优先的 CLI 与 MCP 工具集，适用于同时运行多个编码智能体（Claude Code、Codex、Cursor、OpenCode、T3 Code、Orca）的场景，避免合并未经验证的改动或让多个会话互相踩踏。它将测试运行结果与精确的 Git 树指纹绑定，在停止或推送前执行声明的检查门禁，通过本地 Rust 代码图分析符号影响，跟踪活跃会话与任务认领，并在多个工具之间同步经过审核的 Markdown 记忆卡片与 MCP/技能配置。

## 安装

| 工具 | 依赖 |
| --- | --- |
| pipx | Python 3.11+ |
| npm | Node.js 22+ |

```bash
pipx install brigadestack
# 或
npm install -g brigadestack
```

安装完成后运行 `brigadestack`（或 `brigade`）。安装原生引擎（包括 Rust 代码图引擎）并配置本地工具链：

```bash
brigadestack setup
brigadestack operator quickstart --target . --harnesses claude,codex --no-care
```

## 验证回执与本地门禁

仅凭智能体口头声称“测试已通过”，并不能证明实际执行了哪条命令、传入了哪些参数，也无法保证测试后代码树未发生改动。`brigadestack work verify run` 以 `shell=False` 执行检查，并在 `.brigade/work/verify-runs/` 下生成与精确 Git 树指纹绑定的可审计回执。

```bash
brigadestack work verify run --target . --command "python -m pytest -q tests/test_payments.py"
```

<p align="center">
  <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/readme-check-record.svg" alt="包含命令、退出码 0、stdout/stderr 日志、树指纹与基线提交的检查记录" width="760">
</p>

使用 `brigadestack work verify runs` 与 `brigadestack work verify show <run-id>` 查看任意回执：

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

### 声明必需检查与选择性测试计划

在默认分支提交 `verify/required-check.json`，使本地停止钩子、收尾检查与推送前检查基于受信任的合并基线校验回执，而非盲信工作区内容：

```json
{
  "schema": "brigade.verify_required_check.v1",
  "argv_prefix": ["./scripts/verify-focused"],
  "needs_arguments": true,
  "needs_passed_tests": true,
  "needs_plan_coverage": true
}
```

规划当前工作区受影响的测试，通过 `verify run` 执行并记录回执，在推送前完成检查：

```bash
# 1. 为当前工作区规划必需测试（从受信任基线读取规划配置）
brigadestack work verify required --worktree --json

# 2. 执行规划命令并写入回执
brigadestack work verify run --target . \
  --argv-json '["./scripts/verify-focused","--","tests/test_payments.py","tests/test_retries.py"]'

# 3. 推送前校验当前分支顶端是否存在匹配的通过回执
brigadestack work verify push-check --ref HEAD

# 4. 生成收尾摘要（汇总本地检查与 `work verify ci` 读取的 HEAD CI 状态）
brigadestack work closeout latest
```

若检查期间代码树发生变化、命令被包装器（如 `env`、`timeout`、`PYTEST_ADDOPTS`）改写，或同一代码树上出现了更新的失败记录，则该回执不予采信。工作区可选择 `strict`、`observe` 或 `off` 模式；`HEAD` 上的必需 CI 仍是独立兜底（`brigadestack work verify ci`）。详见 [验证模式与回执](../verify-gate.md)、[必需测试规划](../verify-required.md) 与 [工作收尾](../work-closeout.md)。

## 本地代码图

在修改共享符号前，直接在本地查询调用方、被调用方与影响范围，无需托管的代码智能服务。当 Rust 代码图已建立索引时，`work verify run` 还会将 `code_graph_delta` 摘要写入验证回执。

```bash
brigadestack code sync --target .
brigadestack code impact retry_charge --target .
brigadestack code callers retry_charge --target .
brigadestack code context "payments retry policy" --target .
```

`brigadestack setup` 会安装 `brigade-code-graph-mcp`，使智能体能够通过 MCP 直接执行结构化查询。详见 [代码智能](../code-intelligence.md)。

## 会话可见性、任务认领与工作节点调度

避免并行智能体同时编辑同一批文件或重复认领同一任务。

```bash
# 开始前查看活跃会话、未提交文件与验证状态
brigadestack work brief --target .

# 在工作区账本中认领任务（同一任务的第二次认领会被拒绝）
brigadestack work claim payments-retry-fix

# 通过 Fleet Hub 查看跨机器的活跃会话与检出认领
brigadestack fleet sessions --json
brigadestack fleet claims
```

| 集成对象 | BrigadeStack 提供的能力 |
| --- | --- |
| Claude Code、Codex、Cursor、OpenCode | 工作区指令、验证钩子、MCP 同步、技能与交接草稿箱。 |
| [T3 Code](../t3-governed-delegation.md) | 会话在线状态，以及由 T3 父会话启动的本地子任务（跟踪认领、状态、结果与确认）。 |
| [Orca](../orca-governed-delegation.md) | 协调器启动的本地 Orca 工作节点，记录认领、工作回执与结果。 |
| [ChatGPT Dot](../grokbot-dot.md) 与 [Claude Duet](../duet-connector.md) | 自托管连接器，用于访问记忆、技能、Hub 消息和只读舰队视图（Dot 还可派发 T3 舰队任务）。 |

## 经审核的记忆、交接、MCP 同步与技能

项目决策以纯 Markdown 卡片形式保存在 `memory/cards/` 下。智能体不会直接修改记忆：智能体先起草交接单（`brigadestack handoff draft`），由负责人审核归档，随后任意智能体均可跨检出检索。

```bash
# 1. 由一个智能体起草交接单
brigadestack handoff draft --type decision --inbox claude \
  --title "Payments retry policy" \
  --summary "Retry transient failures up to three times. Skip retries on 4xx responses." \
  --action create-card --target-card payments-retry-policy.md

# 2. 审核草稿（handoff list / handoff show <id>）并将通过的卡片归档至 memory/cards/
# 3. 从其他智能体或检出中搜索已归档卡片
brigadestack memory search "payments retry"

# 4. 检查现有卡片是否存在重复项、新证据或冲突
brigadestack memory reflect run --dry-run --target .
```

通过 `.brigade/mcp.json` 共享 MCP 服务器配置，并用 `brigadestack mcp sync` 预览变更。搭配 `--write` 时会保留 Codex、OpenCode 的原生认证以及 Claude Code 的认证辅助配置。详见 [MCP 同步](../mcp-sync.md)、[记忆维护](../memory-care.md) 与 [技能注册表](../skill-registry.md)。

## 架构与统一 Rust 引擎方向

目前由 Python 版 `brigade` CLI 负责工作流编排，同时根 Cargo 工作区的 `engines/` 目录下已经包含原生 Rust 引擎与子系统 crate：`verify`、`code-graph`、`hub`、`brigade-guard`、`work`、`memory` 与 `fleet-client`（以及 Go 编写的 `evidence-ledger`）。

长期方向是收敛为**单一统一的 `brigade` Rust 二进制文件**（`engines/brigade/`）。各子系统正以独立库 crate（`engines/<subsystem>`）的方式渐进迁移，读写与 Python CLI 完全一致的磁盘格式，确保现有工作区和回执在过渡期间保持兼容。在全部子命令完成迁移前，Python CLI 仍是主要入口。进度与贡献规范见 [engines/brigade/README.md](../../engines/brigade/README.md) 与 [ROADMAP.md](../../ROADMAP.md)。

## 跨机器协作、限制与贡献

- **跨机器协作：** 通过自托管的 Fleet Hub 在可控网络内共享记忆卡片、会话状态、检出认领、消息与路由策略。详见 [Fleet 同步](../fleet-sync.md) 与 [Windows Hub 运维手册](../runbooks/fleet-hub-windows.md)。
- **已知限制：** 交接单在审核归档前始终为草稿；反思机制仅提出建议，冲突一律交由人工审核。容器版 Hub 镜像目前为 Linux 预览版，Dot 监听器仅支持 Linux。
- **参与贡献：** 从预留议题开始并阅读 [贡献指南](../../CONTRIBUTING.md#your-first-pr)。
