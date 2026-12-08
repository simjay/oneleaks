"""Define heuristic rules and load bundled declarative rules."""

from functools import cache
from importlib import resources

from oneleaks.models import Rule
from oneleaks.rules.parser import parse_yaml_rules

GENERIC_ASSIGNMENT_RULE = Rule(
    id="generic-secret",
    category="secret",
    type="generic_credential",
    severity="medium",
    priority=50,
)

ENTROPY_RULE = Rule(
    id="high-entropy-string",
    category="secret",
    type="high_entropy_string",
    severity="medium",
    priority=10,
)

HEURISTIC_RULE_IDS = frozenset((GENERIC_ASSIGNMENT_RULE.id, ENTROPY_RULE.id))


@cache
def builtin_entries(filename: str) -> tuple[dict, ...]:
    """Load the bundled YAML file once per process.

    Args:
        filename: Packaged rule resource name, such as pii.yaml.

    Returns:
        Parsed entries shared by registry loading and PII configuration.
    """
    text = resources.files("oneleaks.rules").joinpath(filename).read_text(encoding="utf-8")
    return tuple(parse_yaml_rules(text, source=f"builtin:{filename}"))


@cache
def type_to_rule_id() -> dict[str, str]:
    """Map every configurable PII type to its registered rule ID."""
    return {entry["type"]: entry["id"] for entry in builtin_entries("pii.yaml")}


def known_types() -> frozenset[str]:
    """Return the PII types accepted in configuration."""
    return frozenset(type_to_rule_id())
