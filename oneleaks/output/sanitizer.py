"""Typed-placeholder sanitization, referential consistency, mapping export, and reversal."""

from __future__ import annotations

import re

from oneleaks.models import Finding, MappingEntry, SanitizedResult

_PLACEHOLDER_RE = re.compile(r"<(?P<type>[A-Z0-9_]+)_(?P<idx>\d+)>")


def _seed_counters(seed_mapping: dict[str, MappingEntry] | None) -> dict[str, int]:
    counters: dict[str, int] = {}
    if not seed_mapping:
        return counters
    for placeholder in seed_mapping:
        m = _PLACEHOLDER_RE.fullmatch(placeholder)
        if not m:
            continue
        type_key, idx = m.group("type"), int(m.group("idx"))
        counters[type_key] = max(counters.get(type_key, 0), idx)
    return counters


def sanitize_text(
    text: str,
    findings: list[Finding],
    *,
    reveal: bool = False,
    seed_mapping: dict[str, MappingEntry] | None = None,
) -> SanitizedResult:
    """Replace disjoint findings using offsets into the original input.

    Args:
        text: Original decoded source used to produce the findings.
        findings: Nonoverlapping matches in any order.
        reveal: Return the original values in a reversible mapping.
        seed_mapping: Reuse known placeholders and continue their per-type counters.

    Returns:
        The assembled text, input findings and optional mapping.
    """
    fingerprint_to_placeholder: dict[str, str] = {}
    if seed_mapping:
        for seed_placeholder, entry in seed_mapping.items():
            if entry.fingerprint:
                fingerprint_to_placeholder[entry.fingerprint] = seed_placeholder

    counters = _seed_counters(seed_mapping)
    mapping = dict(seed_mapping or {}) if reveal else None

    parts: list[str] = []
    cursor = 0
    for finding in sorted(findings, key=lambda f: f.start):
        fingerprint = finding.fingerprint or ""
        placeholder = fingerprint_to_placeholder.get(fingerprint) if fingerprint else None
        if placeholder is None:
            type_key = finding.type.upper()
            counters[type_key] = counters.get(type_key, 0) + 1
            placeholder = f"<{type_key}_{counters[type_key]}>"
            if fingerprint:
                fingerprint_to_placeholder[fingerprint] = placeholder
        parts.extend((text[cursor : finding.start], placeholder))
        cursor = finding.end
        if mapping is not None:
            mapping[placeholder] = MappingEntry(
                value=text[finding.start : finding.end],
                rule_id=finding.rule_id,
                fingerprint=finding.fingerprint,
            )

    parts.append(text[cursor:])
    return SanitizedResult(
        text="".join(parts),
        findings=list(findings),
        mapping=mapping,
    )


def desanitize(text: str, mapping: dict[str, MappingEntry]) -> str:
    """Restore mapped tokens in one pass over the supplied text.

    Args:
        text: Text containing placeholders to restore.
        mapping: Placeholder keys and their original values, including seeded keys.

    Returns:
        Restored text. Unknown placeholders and token-like text inside restored
        values are preserved verbatim.
    """
    if not mapping:
        return text
    pattern = _PLACEHOLDER_RE
    if any(pattern.fullmatch(key) is None for key in mapping):
        # Older or caller-supplied mappings can use custom placeholder spellings.
        pattern = re.compile(
            "|".join(re.escape(key) for key in sorted(mapping, key=len, reverse=True))
        )

    def restore(match: re.Match[str]) -> str:
        key = match.group()
        return mapping[key].value if key in mapping else key

    return pattern.sub(restore, text)
