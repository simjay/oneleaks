"""Register built-in rules, declarative files, and explicitly supplied Python rules."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from oneleaks.detection.validators import VALIDATORS
from oneleaks.errors import ConfigError, read_text_file
from oneleaks.models import PythonRule, Rule
from oneleaks.rules.builtins import HEURISTIC_RULE_IDS, builtin_entries
from oneleaks.rules.parser import build_rule, parse_json_rules, parse_yaml_rules

if TYPE_CHECKING:
    from oneleaks.config import Config

RuleSource = str | Path | Rule | PythonRule
RuleSources = Iterable[RuleSource] | None


class RuleRegistry:
    def __init__(self) -> None:
        self.rules: list[Rule] = []
        self.python_rules: list[PythonRule] = []
        self._ids = set(HEURISTIC_RULE_IDS)

    def _register_id(self, rule_id: str) -> None:
        if rule_id in self._ids:
            raise ConfigError(f"duplicate rule id: {rule_id}")
        self._ids.add(rule_id)

    def add_rule(self, rule: Rule) -> None:
        if rule.scope not in ("text", "field_value", "url_scheme", "mailbox"):
            raise ConfigError(f"rule '{rule.id}': invalid scope")
        if rule.validator is not None and rule.validator not in VALIDATORS:
            raise ConfigError(f"rule '{rule.id}': unknown validator '{rule.validator}'")
        self._register_id(rule.id)
        self.rules.append(rule)

    def add_python_rule(self, rule: PythonRule) -> None:
        self._register_id(rule.id)
        self.python_rules.append(rule)

    def load_entries(self, entries: list[dict], source: str = "<config>") -> None:
        for entry in entries:
            self.add_rule(build_rule(entry, source))

    def load_yaml_text(self, text: str, source: str = "<yaml>") -> None:
        self.load_entries(parse_yaml_rules(text, source), source)

    def load_yaml_file(self, path: str | Path) -> None:
        text = read_text_file(path, what="rule file")
        self.load_yaml_text(text, source=str(path))

    def load_json_file(self, path: str | Path) -> None:
        text = read_text_file(path, what="rule file")
        self.load_entries(parse_json_rules(text, str(path)), str(path))

    def load_builtin(self) -> None:
        for filename in ("secrets.yaml", "pii.yaml"):
            self.load_entries(list(builtin_entries(filename)), source=f"builtin:{filename}")

    def load_source(self, source: RuleSource) -> None:
        """Accepts a path (str/Path) to a .yaml/.yml/.json rule file, a Rule,
        or a PythonRule instance.
        """
        if isinstance(source, PythonRule):
            self.add_python_rule(source)
            return
        if isinstance(source, Rule):
            self.add_rule(source)
            return
        path = Path(source)
        if path.suffix in (".yaml", ".yml"):
            self.load_yaml_file(path)
        elif path.suffix == ".json":
            self.load_json_file(path)
        else:
            raise ConfigError(f"unsupported rule source: {source}")

    def load_sources(self, sources: Iterable[RuleSource]) -> None:
        for source in sources:
            self.load_source(source)


def build_registry(rules: RuleSources, cfg: Config) -> RuleRegistry:
    """Prepare the rules shared by all documents in a scan.

    Args:
        rules: Additional rules supplied explicitly by the caller.
        cfg: Configuration with declarative rule paths and their resolution root.

    Returns:
        A populated registry of built-in, configured and caller-supplied rules.

    Raises:
        ConfigError: A rule source is unreadable, invalid or duplicates a rule ID.
    """
    registry = RuleRegistry()
    registry.load_builtin()
    for rule_path in cfg.rule_paths:
        registry.load_source((cfg.root or Path()) / rule_path)
    if rules is not None:
        registry.load_sources(rules)
    return registry
