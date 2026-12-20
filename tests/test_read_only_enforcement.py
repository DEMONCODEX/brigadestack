"""Read-only enforcement classification and `brigade run` advisory (issue #87)."""

from __future__ import annotations

from brigade import agents
from brigade.roster import Agent, Roster


def test_read_only_enforcement_classification():
    assert agents.read_only_enforcement("codex") == "hard"
    assert agents.read_only_enforcement("aider") == "hard"
    assert agents.read_only_enforcement("grok") == "hard"
    assert agents.read_only_enforcement("goose") == "soft"
    assert agents.read_only_enforcement("crush") == "soft"
    assert agents.read_only_enforcement("kimi") == "soft"
    assert agents.read_only_enforcement("claude") == "hard"
    assert agents.read_only_enforcement("opencode") == "none"
    assert agents.read_only_enforcement("ollama:llama3") == "none"
    assert agents.read_only_enforcement("totally-unknown") == "none"


def _roster() -> Roster:
    return Roster(
        orchestrator="lead",
        agents={
            "lead": Agent(name="lead", cli="claude", role="orchestrator"),
            "safe": Agent(name="safe", cli="codex", role="builder"),  # hard
            "cursor": Agent(name="cursor", cli="cursor", role="builder"),  # hard, read_only wins
            "cloud": Agent(name="cloud", cli="aider", role="builder"),  # hard-enforced
            "soft": Agent(name="soft", cli="goose", role="builder"),  # soft
            "open": Agent(name="open", cli="opencode", role="builder"),  # none
        },
    )
