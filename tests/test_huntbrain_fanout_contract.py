"""#162: static contract for huntbrain.md's parallel fan-out instructions.

Root cause of #162 was prompt-only: huntbrain.md never told the model to put
independent `Agent` calls in one message, and its work-registry step wrapped
EVERY spawn in its own check -> start -> spawn -> complete Bash sequence, so
every recorded engagement spawned exactly one specialist per message. The
harness itself runs same-message Agent calls concurrently. These checks keep
the instructions that restore fan-out from silently drifting back out.
"""

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HUNTBRAIN = os.path.join(ROOT, ".claude", "agents", "huntbrain.md")


def _text() -> str:
    with open(HUNTBRAIN) as f:
        return re.sub(r"\s+", " ", f.read())


def test_instructs_independent_agent_calls_in_one_message():
    t = _text()
    assert "Parallel fan-out" in t
    assert re.search(r"independent[^.]*`Agent` calls in ONE (assistant )?message", t), \
        "huntbrain.md must tell the model to send independent Agent calls in one message"


def test_dependent_phases_stay_sequential():
    t = _text()
    assert re.search(r"depends on[^.]*output[^.]*(sequential|only after|wait)", t, re.IGNORECASE), \
        "fan-out must be limited to independent work; dependent phases stay ordered"


def test_no_parallel_state_changing_work_on_same_host():
    t = _text()
    assert re.search(r"never[^.]*two[^.]*state-changing[^.]*same host", t, re.IGNORECASE)


def test_fanout_does_not_trade_away_depth():
    t = _text()
    assert re.search(r"full (spawn )?brief", t, re.IGNORECASE)


def test_dedup_uses_atomic_claim_keyed_on_agent_host_task():
    t = _text()
    assert "scripts/check-work.sh claim <agent> <host> \"<task>\"" in t
    assert "DUPLICATE" in t
    assert "(agent, host, task)" in t


def test_claims_batched_before_the_single_spawn_message():
    t = _text()
    assert re.search(r"claim[^.]*all[^.]*(one|a single) Bash call", t, re.IGNORECASE)


def test_old_per_host_wait_guard_is_gone():
    """The old guard ("if the same agent is already in_progress on that host,
    don't spawn a duplicate, wait for it") keyed on host only and forced a
    Bash round-trip between every spawn."""
    t = _text()
    assert "already `in_progress` on that host, don't spawn a duplicate, wait for it" not in t
    assert "check-work.sh start <agent>" not in t


def test_fanout_is_bounded_and_busy_is_handled():
    t = _text()
    assert re.search(r"at most 3[^.]*(live|at once)", t, re.IGNORECASE)
    assert "BUSY" in t


def test_label_prefix_table_matches_registry_and_roster():
    """huntbrain.md lists every agent's fixed label prefixes exactly as
    work_registry.TASK_PREFIXES enforces them, and every agent in that table
    is a real .claude/agents/*.md file."""
    import work_registry

    t = _text()
    assert "INVALID LABEL" in t
    for agent, prefixes in work_registry.TASK_PREFIXES.items():
        assert os.path.isfile(os.path.join(ROOT, ".claude", "agents", f"{agent}.md")), agent
        row = re.search(rf"`{re.escape(agent)}`:([^;.]*)", t)
        assert row, f"huntbrain.md has no label row for {agent}"
        listed = set(re.findall(r"`([a-z-]+)`", row.group(1)))
        assert listed == set(prefixes), (agent, listed, prefixes)


def test_busy_from_abandoned_claims_is_released_not_waited_on():
    """After a crash/compaction, claims nobody completed hold the 3 slots for
    up to 2h; huntbrain must release the ones it isn't running, not wait."""
    t = _text()
    assert re.search(r"BUSY[^.]*work_ids?[^.]*(not|isn't|aren't)[^.]*running", t, re.IGNORECASE)
    assert 'complete <work_id> "abandoned"' in t
