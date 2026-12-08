"""Parse and validate declarative rule definitions."""

from __future__ import annotations

import json
import re

import yaml

from oneleaks.errors import ConfigError, yaml_error_detail
from oneleaks.models import Category, Rule, Severity

_REQUIRED_FIELDS = ("id", "category", "type", "severity")
_RULE_FIELDS = {*_REQUIRED_FIELDS, "pattern", "keywords", "validator", "priority", "scope"}

# Default priority tiers when a rule doesn't specify one explicitly.
# provider-specific/structured > generic pattern > entropy-only.
DEFAULT_PRIORITY_WITH_PATTERN = 80


def _validate_entry(entry: dict, source: str) -> None:
    missing = [f for f in _REQUIRED_FIELDS if f not in entry]
    if missing:
        raise ConfigError(f"rule in {source} is missing required field(s): {', '.join(missing)}")

    for field_name in _REQUIRED_FIELDS:
        if not isinstance(entry[field_name], str):
            raise ConfigError(f"rule in {source}: '{field_name}' must be a string")

    rule_id = entry["id"]
    if entry["category"] not in {c.value for c in Category}:
        raise ConfigError(f"rule '{rule_id}' has unknown category: {entry['category']}")
    if entry["severity"] not in {s.value for s in Severity}:
        raise ConfigError(f"rule '{rule_id}' has unknown severity: {entry['severity']}")
    if unknown := entry.keys() - _RULE_FIELDS:
        names = ", ".join(sorted(map(str, unknown)))
        raise ConfigError(f"rule '{rule_id}' in {source}: unknown field(s): {names}")
    if not isinstance(entry.get("pattern"), str) or not entry["pattern"]:
        raise ConfigError(f"rule '{rule_id}': 'pattern' must be a nonempty string")

    keywords = entry.get("keywords")
    if keywords is not None and (
        not isinstance(keywords, list) or not all(isinstance(k, str) for k in keywords)
    ):
        raise ConfigError(f"rule '{rule_id}': 'keywords' must be a list of strings")

    validator = entry.get("validator")
    if validator is not None and not isinstance(validator, str):
        raise ConfigError(f"rule '{rule_id}': 'validator' must be a string")

    priority = entry.get("priority")
    if priority is not None and type(priority) is not int:
        raise ConfigError(f"rule '{rule_id}': 'priority' must be an integer")


def _compile_pattern(entry: dict) -> re.Pattern[str]:
    pattern = entry["pattern"]
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ConfigError(f"rule '{entry['id']}' has invalid regex: {exc}") from exc


def build_rule(entry: dict, source: str = "<config>") -> Rule:
    _validate_entry(entry, source)
    pattern = _compile_pattern(entry)
    keywords = tuple(entry.get("keywords") or ())

    priority = entry.get("priority")
    if priority is None:
        priority = DEFAULT_PRIORITY_WITH_PATTERN

    return Rule(
        id=entry["id"],
        category=entry["category"],
        type=entry["type"],
        severity=entry["severity"],
        pattern=pattern,
        keywords=keywords,
        validator=entry.get("validator"),
        priority=priority,
        scope=entry.get("scope", "text"),
    )


def _rule_entries(data: object, source: str) -> list[dict]:
    if not isinstance(data, dict) or not isinstance(entries := data.get("rules"), list):
        raise ConfigError(f"{source}: expected a top-level 'rules' list")
    if not all(isinstance(entry, dict) for entry in entries):
        raise ConfigError(f"{source}: every rule must be a mapping")
    return entries


def parse_yaml_rules(text: str, source: str = "<yaml>") -> list[dict]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source}: invalid YAML: {yaml_error_detail(exc)}") from exc
    return _rule_entries(data, source)


def parse_json_rules(text: str, source: str = "<json>") -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{source}: invalid JSON: {exc.msg} (line {exc.lineno})") from exc
    return _rule_entries(data, source)
