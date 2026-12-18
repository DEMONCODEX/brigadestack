<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark-dark.svg">
    <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark.svg" alt="BrigadeStack by Escoffier Labs" width="380">
  </picture>
</p>

<h1 align="center">코딩 에이전트 작업을 검증하고, 활성 세션을 조율하며, 저장소 컨텍스트를 공유하세요.</h1>

<p align="center">
  <a href="../../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <strong>한국어</strong> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.pt-BR.md">Português</a>
</p>

> 이 문서는 [English README](../../README.md)의 한국어 번역본입니다. 최신 기준 문서는 영문 원본을 참고하세요.

BrigadeStack은 여러 코딩 에이전트(Claude Code, Codex, Cursor, OpenCode, T3 Code, Orca)를 함께 운영할 때 검증되지 않은 변경 사항이 배포되거나 세션끼리 충돌하지 않도록 돕는 로컬 우선 CLI 및 MCP 툴킷입니다. 테스트 실행을 정확한 Git 트리 지문에 묶고, 종료 또는 푸시 전 선언된 검증 게이트를 적용하며, 로컬 Rust 코드 그래프로 심볼 영향 범위를 분석하고, 활성 세션과 작업 클레임을 추적하며, 검토된 Markdown 메모리 카드와 MCP/스킬 설정을 도구 전반에서 일관되게 유지합니다.

## 설치

| 도구 | 요구 사항 |
| --- | --- |
| pipx | Python 3.11+ |
| npm | Node.js 22+ |

```bash
pipx install brigadestack
# 또는
npm install -g brigadestack
```

설치 후 `brigadestack`(또는 `brigade`)을 실행할 수 있습니다. 네이티브 엔진(Rust 코드 그래프 포함)을 설치하고 로컬 하네스를 연결하려면 다음을 실행하세요.

```bash
brigadestack setup
brigadestack operator quickstart --target . --harnesses claude,codex --no-care
```

## 검증 영수증과 로컬 게이트

에이전트가 "테스트가 통과했다"고 말하는 것만으로는 어떤 명령이 실행되었는지, 실행 이후 작업 트리가 바뀌지 않았는지 증명할 수 없습니다. `brigadestack work verify run`은 `shell=False`로 검사를 실행하고 정확한 Git 트리 지문에 연결된 감사 가능한 영수증을 `.brigade/work/verify-runs/`에 기록합니다.

```bash
brigadestack work verify run --target . --command "python -m pytest -q tests/test_payments.py"
```

<p align="center">
  <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/readme-check-record.svg" alt="명령, 종료 코드 0, stdout/stderr 로그, 트리 지문, 기준 커밋을 보여주는 검증 레코드" width="760">
</p>

`brigadestack work verify runs`와 `brigadestack work verify show <run-id>`로 영수증을 확인할 수 있습니다.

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

### 필수 검사 선언 및 선택적 테스트 계획

기본 브랜치에 `verify/required-check.json`을 커밋해 두면 로컬 종료 훅, 마감 요약, 푸시 전 검사가 작업 트리가 아니라 신뢰할 수 있는 병합 기준(merge base)의 정책으로 영수증을 검증합니다.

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
# 1. 현재 워크트리에 영향을 받는 필수 테스트 계획
brigadestack work verify required --worktree --json

# 2. 계획된 명령을 실행하고 영수증 기록
brigadestack work verify run --target . \
  --argv-json '["./scripts/verify-focused","--","tests/test_payments.py","tests/test_retries.py"]'

# 3. 푸시할 브랜치 끝에 일치하는 통과 영수증이 있는지 검증
brigadestack work verify push-check --ref HEAD

# 4. 마감 요약 작성 (로컬 검사 + `work verify ci`의 HEAD CI 상태)
brigadestack work closeout latest
```

검사 도중 트리가 변경되었거나, `env`/`timeout`/`PYTEST_ADDOPTS` 같은 래퍼가 명령을 변형했거나, 동일 트리에 더 최신 실패가 있으면 영수증은 인정되지 않습니다. 워크스페이스는 `strict`, `observe`, `off` 모드를 선택할 수 있으며 `HEAD`의 필수 CI가 독립적인 안전망 역할을 합니다(`brigadestack work verify ci`). 자세한 내용은 [검증 모드와 영수증](../verify-gate.md), [필수 테스트 계획](../verify-required.md), [작업 마감](../work-closeout.md)을 참고하세요.

## 로컬 코드 그래프

공유 심볼을 수정하기 전에 호출자, 피호출자, 영향 범위를 로컬에서 바로 조회하세요. 호스팅 서비스가 필요 없습니다. Rust 코드 그래프가 인덱싱되어 있으면 `work verify run`이 검증 영수증에 `code_graph_delta` 요약도 첨부합니다.

```bash
brigadestack code sync --target .
brigadestack code impact retry_charge --target .
brigadestack code callers retry_charge --target .
brigadestack code context "payments retry policy" --target .
```

`brigadestack setup`은 `brigade-code-graph-mcp`를 설치해 에이전트가 MCP로 직접 구조 질의를 수행할 수 있게 합니다. 자세한 내용은 [코드 인텔리전스](../code-intelligence.md)를 참고하세요.

## 세션 가시성, 작업 클레임 및 워커 디스패치

병렬 에이전트가 같은 파일을 동시에 수정하거나 같은 작업을 중복 선점하지 않도록 막습니다.

```bash
# 작업 시작 전 활성 세션, 수정된 파일, 검증 상태 확인
brigadestack work brief --target .

# 워크스페이스 원장에 작업 클레임 (동일 작업의 두 번째 클레임은 거부됨)
brigadestack work claim payments-retry-fix

# Fleet Hub를 통해 여러 머신의 활성 세션과 체크아웃 클레임 조회
brigadestack fleet sessions --json
brigadestack fleet claims
```

| 대상 | BrigadeStack 제공 기능 |
| --- | --- |
| Claude Code, Codex, Cursor, OpenCode | 워크스페이스 지침, 검증 훅, MCP 동기화, 스킬, 핸드오프 수신함. |
| [T3 Code](../t3-governed-delegation.md) | 세션 상태 및 T3 상위 세션이 실행한 로컬 하위 작업의 클레임, 상태, 결과, 확인 추적. |
| [Orca](../orca-governed-delegation.md) | 코디네이터가 실행한 로컬 Orca 워커의 클레임, 영수증, 결과 추적. |
| [ChatGPT Dot](../grokbot-dot.md) 및 [Claude Duet](../duet-connector.md) | 메모리, 스킬, Hub 메시지, 읽기 전용 플릿 뷰용 자체 호스팅 커넥터(Dot은 T3 작업 전달 지원). |

## 검토된 메모리, 핸드오프, MCP 동기화 및 스킬

프로젝트 결정 사항은 `memory/cards/` 아래의 일반 Markdown 카드로 관리됩니다. 에이전트는 메모리를 직접 수정하지 않고 핸드오프 초안(`brigadestack handoff draft`)을 남기며, 소유자가 검토해 반영한 카드를 다른 에이전트가 검색합니다.

```bash
brigadestack handoff draft --type decision --inbox claude \
  --title "Payments retry policy" \
  --summary "Retry transient failures up to three times. Skip retries on 4xx responses." \
  --action create-card --target-card payments-retry-policy.md

brigadestack memory search "payments retry"
brigadestack memory reflect run --dry-run --target .
```

`.brigade/mcp.json`으로 MCP 서버 설정을 공유하고 `brigadestack mcp sync`로 변경 사항을 미리 확인할 수 있습니다. 자세한 내용은 [MCP 동기화](../mcp-sync.md), [메모리 관리](../memory-care.md), [스킬 레지스트리](../skill-registry.md)를 참고하세요.

## 아키텍처와 통합 Rust 엔진 방향

현재는 Python 기반 `brigade` CLI가 워크플로를 조율하며, 루트 Cargo 워크스페이스의 `engines/` 아래에 네이티브 Rust 엔진 및 하위 시스템 크레이트(`verify`, `code-graph`, `hub`, `brigade-guard`, `work`, `memory`, `fleet-client`)와 Go 기반 `evidence-ledger`가 함께 동작합니다.

장기 방향은 **단일 통합 `brigade` Rust 바이너리**(`engines/brigade/`)입니다. 각 하위 시스템은 Python CLI와 동일한 디스크 형식을 읽고 쓰는 라이브러리 크레이트(`engines/<subsystem>`)로 단계적으로 포팅되고 있으며, 전환 기간에도 기존 워크스페이스와 영수증 호환성이 유지됩니다. 모든 명령이 포팅될 때까지는 Python CLI가 기본 진입점으로 유지됩니다. 자세한 내용은 [engines/brigade/README.md](../../engines/brigade/README.md)와 [ROADMAP.md](../../ROADMAP.md)를 참고하세요.

## 멀티 머신, 제한 사항 및 기여

- **멀티 머신:** 직접 제어하는 네트워크에서 자체 호스팅 Fleet Hub를 운영하면 여러 머신 간에 메모리 카드, 세션 상태, 체크아웃 클레임, 메시지, 라우팅 정책을 공유할 수 있습니다([Fleet 동기화](../fleet-sync.md), [Windows Hub 런북](../runbooks/fleet-hub-windows.md)).
- **제한 사항:** 핸드오프는 검토 및 등록 전까지 초안으로 남습니다. 리플렉션은 제안만 생성하며 충돌은 항상 사람이 검토합니다. 컨테이너 Hub 이미지는 Linux 프리뷰이며 Dot 리스너는 Linux 전용입니다.
- **기여하기:** [기여 가이드](../../CONTRIBUTING.md#your-first-pr)를 확인하세요.
