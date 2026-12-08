"""Validate, suppress, and resolve candidates for one decoded document."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from oneleaks.config import Config
from oneleaks.detection.context import SourceContext
from oneleaks.detection.detectors import (
    entropy_candidates,
    generic_assignment_candidates,
    is_placeholder_credential,
    regex_candidates,
)
from oneleaks.detection.exclusions import (
    _public_certificate_ranges,
    _rules_to_skip_for_file,
    is_suppressed,
)
from oneleaks.detection.findings import build_findings
from oneleaks.detection.overlaps import Candidate, resolve_overlaps
from oneleaks.detection.validators import VALIDATORS
from oneleaks.models import Finding, Rule
from oneleaks.rules import RuleRegistry
from oneleaks.rules.builtins import (
    ENTROPY_RULE,
    GENERIC_ASSIGNMENT_RULE,
    HEURISTIC_RULE_IDS,
    type_to_rule_id,
)


def _normalize_for_validator(validator_name: str, raw: str) -> str:
    if validator_name in ("luhn", "credit_card"):
        return re.sub(r"[ -]", "", raw)
    return raw


def _generate_candidates(text: str, registry: RuleRegistry, path: str | None) -> list[Candidate]:
    candidates: list[Candidate] = []

    context = SourceContext(text, path)
    field_bounds = {(f.start, f.end) for f in context.fields}
    for rule in registry.rules:
        for match in regex_candidates(text, rule, context):
            raw = text[match.start : match.end]
            if rule.validator is not None:
                validator_fn = VALIDATORS.get(rule.validator)
                if validator_fn is None or not validator_fn(
                    _normalize_for_validator(rule.validator, raw)
                ):
                    continue
            if rule.category == "secret" and is_placeholder_credential(
                raw, password=rule.scope == "url_scheme"
            ):
                continue
            candidates.append(
                Candidate(rule, match.start, match.end, (match.start, match.end) in field_bounds)
            )

    for match in generic_assignment_candidates(text, context=context):
        candidates.append(
            Candidate(GENERIC_ASSIGNMENT_RULE, match.start, match.end, whole_field=True)
        )

    for match in entropy_candidates(text):
        candidates.append(Candidate(rule=ENTROPY_RULE, start=match.start, end=match.end))

    for py_rule in registry.python_rules:
        rule = Rule(
            id=py_rule.id,
            category=py_rule.category,
            type=py_rule.type,
            severity=py_rule.severity,
            priority=py_rule.priority,
        )
        for py_match in py_rule.detect(text):
            candidates.append(
                Candidate(
                    rule,
                    py_match.start,
                    py_match.end,
                    (py_match.start, py_match.end) in field_bounds,
                )
            )

    return candidates


def scan_text(
    text: str,
    registry: RuleRegistry,
    *,
    path: str | None = None,
    fingerprint_key: bytes | None = None,
    disabled_rules: frozenset[str] = frozenset(),
    severity_overrides: dict[str, str] | None = None,
) -> list[Finding]:
    candidates = _generate_candidates(text, registry, path)
    candidates = [c for c in candidates if c.rule.id not in disabled_rules]
    # Before overlap resolution, not after: a rule-scoped
    # `# oneleaks: allow <id>` must remove only that rule's candidate, leaving
    # any lower-priority rule on the same span free to win and still report.
    candidates = [c for c in candidates if not is_suppressed(text, c.start, c.rule.id)]
    if pem_spans := _public_certificate_ranges(text):
        candidates = [
            c
            for c in candidates
            if c.rule.id not in HEURISTIC_RULE_IDS
            or not any(start <= c.start and c.end <= end for start, end in pem_spans)
        ]
    if severity_overrides:
        candidates = [
            replace(c, rule=replace(c.rule, severity=severity_overrides[c.rule.id]))
            if c.rule.id in severity_overrides
            else c
            for c in candidates
        ]
    candidates = resolve_overlaps(candidates)

    return build_findings(text, candidates, path, fingerprint_key)


def _disabled_rule_ids(cfg: Config) -> frozenset[str]:
    ids = type_to_rule_id()
    return frozenset(cfg.disabled_rules) | frozenset(
        ids[name] for name, enabled in cfg.pii.items() if not enabled and name in ids
    )


def scan_text_with_config(
    text: str,
    registry: RuleRegistry,
    cfg: Config,
    *,
    path: str | None = None,
    base: Path | None = None,
    fingerprint_key: bytes | None = None,
) -> list[Finding]:
    """Apply the configured detection policy to one document.

    Args:
        text: Decoded source whose offsets will be reported.
        registry: Built-in and caller-supplied rules for the scan.
        cfg: Path allowances, disabled rules, PII choices and severity overrides.
        path: Source path, when known, for allowances and file-specific rules.
        base: Directory used to resolve relative input paths.
        fingerprint_key: Optional key for deterministic finding fingerprints.

    Returns:
        Masked, nonoverlapping findings in source order. Allowed paths return
        an empty list before any detector receives their text.
    """
    if (
        path is not None
        and cfg.allow_paths
        and cfg.matches_path(path, cfg.allow_paths, base or Path.cwd())
    ):
        return []
    return scan_text(
        text,
        registry,
        path=path,
        fingerprint_key=fingerprint_key,
        disabled_rules=_rules_to_skip_for_file(path, _disabled_rule_ids(cfg)),
        severity_overrides=cfg.severity_overrides,
    )
