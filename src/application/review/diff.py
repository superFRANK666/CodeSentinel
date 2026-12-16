"""Match observed findings one-to-one and make any coverage gaps explicit."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from typing import Any, Callable

from .inputs import LEVELS, Finding, Report, ReportError

STATES = ("new", "escalated", "unverified", "reduced", "absent", "unchanged")
RANK = {name: i for i, name in enumerate(LEVELS)}


def _pairs(before: list[Finding], after: list[Finding]) -> tuple[dict[int, int], set[int]]:
    """Exact matches take precedence. Only a unique remaining anchor can follow a line move."""
    pairs: dict[int, int] = {}
    used: set[int] = set()

    def match(
        key: Callable[[Finding], tuple[Any, ...]], *, unique: bool = False, fallback: bool = False
    ) -> None:
        available: dict[tuple[Any, ...], deque[int]] = defaultdict(deque)
        for i, old in enumerate(before):
            if i not in used and (old.anchor or not unique):
                available[key(old)].append(i)
        if unique:
            counts = Counter(key(row) for i, row in enumerate(after) if i not in pairs and row.anchor)
        for j, new in enumerate(after):
            if j in pairs:
                continue
            k = key(new)
            queue = available.get(k)
            if not queue or (unique and (len(queue) != 1 or counts[k] != 1)):
                continue
            if fallback and before[queue[0]].anchor and new.anchor:
                # Different known evidence at the same location is a replacement.
                continue
            i = queue.popleft()
            pairs[j] = i
            used.add(i)

    def location(f: Finding) -> tuple[str, str, int, int]:
        return f.path, f.rule, f.line, f.column

    match(lambda f: (*location(f), f.anchor, f.severity))
    match(lambda f: (*location(f), f.anchor))
    match(lambda f: (f.path, f.rule, f.anchor), unique=True)
    match(location, fallback=True)
    return pairs, used


def _order(f: Finding) -> tuple[Any, ...]:
    return f.path, f.rule, f.line, f.column, f.anchor, RANK[f.severity]


def _position(f: Finding | None) -> dict[str, Any] | None:
    return {"line": f.line, "column": f.column, "severity": f.severity} if f else None


def _distribution(items: list[Finding]) -> dict[str, int]:
    counts = Counter(row.severity for row in items)
    return {level: counts[level] for level in LEVELS}


def compare(
    before: Report, after: Report, threshold: str | None = None, summary_only: bool = False
) -> dict[str, Any]:
    """An incomplete comparison always takes precedence over a severity gate."""
    if before.source != after.source:
        raise ReportError("请在同一入口的报告之间对比。Python JSON 可与精简快照混用")
    if threshold is not None and threshold not in LEVELS:
        raise ReportError("无效的门槛级别")

    limits = set(before.limitations + after.limitations)
    if before.engine != after.engine:
        limits.add("engine_changed")
    if before.minimum != after.minimum:
        limits.add("severity_changed")
    if before.policy != after.policy:
        limits.add("policy_changed")
    if before.scope_digest != after.scope_digest:
        limits.add("scope_changed")
    if before.source == "python" and (not before.files or not after.files):
        limits.add("empty_scope")

    # In a per-file report a gap in one file does not invalidate all the others.
    global_gap = bool(limits)
    if threshold and after.minimum:
        required = "low" if threshold == "info" and after.source == "python" else threshold
        if RANK[after.minimum] < RANK[required]:
            limits.add("below_minimum")
    if before.minimum is None or after.minimum is None:
        limits.add("unknown_minimum")
    missing = before.files.keys() - after.files.keys()
    failed_before = {p for p, s in before.files.items() if s != "completed"}
    failed_after = {p for p, s in after.files.items() if s != "completed"}
    if missing:
        limits.add("missing_files")
    if failed_before:
        limits.add("before_incomplete")
    if failed_after:
        limits.add("after_incomplete")
    gaps = missing | failed_before | failed_after

    old = sorted(before.findings, key=_order)
    current = sorted(after.findings, key=_order)
    pairs, used = _pairs(old, current)
    counts = dict.fromkeys(STATES, 0)
    changes: list[dict[str, Any]] = []
    breaches = moved = 0

    def record(prev: Finding | None, now: Finding | None) -> None:
        nonlocal breaches, moved
        item = now or prev
        assert item
        if prev and now:
            delta = RANK[prev.severity] - RANK[now.severity]
            state = "escalated" if delta > 0 else "reduced" if delta < 0 else "unchanged"
            if (now.line, now.column) != (prev.line, prev.column):
                moved += 1
        elif global_gap or item.path in gaps or (not now and "unknown_minimum" in limits):
            state = "unverified"
        else:
            state = "new" if now else "absent"
        counts[state] += 1
        triggers = (
            threshold is not None
            and state in ("new", "escalated")
            and RANK[item.severity] <= RANK[threshold]
        )
        if triggers:
            breaches += 1
        if not summary_only:
            changes.append(
                {
                    "status": state,
                    "triggers_gate": triggers,
                    "path": item.path,
                    "rule": item.rule,
                    "before": _position(prev),
                    "after": _position(now),
                }
            )

    for i, row in enumerate(current):
        record(old[pairs[i]] if i in pairs else None, row)
    for i, row in enumerate(old):
        if i not in used:
            record(row, None)

    if limits:
        decision, code = "blocked", 12
    elif breaches:
        decision, code = "fail", 11
    else:
        decision, code = ("pass" if threshold else "off"), 0
    coverage: dict[str, Any] = {
        "complete": not limits,
        "reasons": sorted(limits),
        "missing_files": len(missing),
        "incomplete_before": len(failed_before),
        "incomplete_after": len(failed_after),
    }
    review: dict[str, Any] = {
        "schema": "codesentinel.compare.v1",
        "summary_only": summary_only,
        "summary": {"before": len(old), "after": len(current), **counts, "moved": moved},
        "severity": {"before": _distribution(old), "after": _distribution(current)},
        "coverage": coverage,
        "gate": {"threshold": threshold, "decision": decision, "matches": breaches, "exit_code": code},
    }
    if not summary_only:
        coverage["files"] = [
            {"path": path, "before": before.files.get(path), "after": after.files.get(path)}
            for path in sorted(gaps)
        ]

        def priority(item: dict[str, Any]) -> tuple[Any, ...]:
            pos = item["after"] or item["before"]
            return (
                STATES.index(item["status"]),
                RANK[pos["severity"]],
                item["path"],
                pos["line"],
                item["rule"],
            )

        review["changes"] = sorted(changes, key=priority)
    return review
