"""Select nonoverlapping spans from all active detection rules."""

from bisect import bisect_right
from dataclasses import dataclass, replace

from oneleaks.models import Rule, severity_rank


@dataclass
class Candidate:
    rule: Rule
    start: int
    end: int
    whole_field: bool = False


def resolve_overlaps(candidates: list[Candidate]) -> list[Candidate]:
    """Select one label per span and preserve independently sensitive field values.

    Args:
        candidates: Active, unsuppressed matches in original source coordinates.

    Returns:
        Disjoint spans in source order. A match strictly inside a credential
        field contributes its severity to the whole value. Equal spans and
        other overlaps compete by rule priority.
    """
    # Query parameters can sit inside a credential field containing a URL.
    # The outermost sensitive literal owns all strictly nested evidence.
    fields: list[tuple[int, int]] = []
    for c in sorted((c for c in candidates if c.whole_field), key=lambda c: (c.start, -c.end)):
        if not fields or c.end > fields[-1][1]:
            fields.append((c.start, c.end))
    whole = []
    nested_severity: dict[tuple[int, int], str] = {}
    for candidate in candidates:
        index = bisect_right(fields, candidate.start, key=lambda span: span[0]) - 1
        if index >= 0:
            bounds = fields[index]
            if candidate.end <= bounds[1] and (candidate.start, candidate.end) != bounds:
                nested_severity[bounds] = max(
                    nested_severity.get(bounds, candidate.rule.severity),
                    candidate.rule.severity,
                    key=severity_rank,
                )
                continue
        whole.append(candidate)
    ordered = sorted(
        whole,
        key=lambda c: (-c.rule.priority, -(c.end - c.start), c.start, c.rule.id),
    )
    accepted: list[Candidate] = []
    for candidate in ordered:
        if any(candidate.start < a.end and a.start < candidate.end for a in accepted):
            continue
        severity = nested_severity.get((candidate.start, candidate.end))
        if severity and severity_rank(severity) > severity_rank(candidate.rule.severity):
            candidate = replace(candidate, rule=replace(candidate.rule, severity=severity))
        accepted.append(candidate)
    accepted.sort(key=lambda c: c.start)
    return accepted
