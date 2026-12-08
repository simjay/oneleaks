"""`.oneleaks.yaml` loading. Unknown top-level fields are a hard error."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from oneleaks.errors import ConfigError, read_text_file, yaml_error_detail
from oneleaks.models import Severity
from oneleaks.rules.builtins import known_types as known_pii_types

_KNOWN_TOP_LEVEL_KEYS = {
    "version",
    "exclude",
    "pii",
    "rule_paths",
    "allow",
    "disabled_rules",
    "severity_overrides",
}

_KNOWN_SEVERITIES = {s.value for s in Severity}

# The only schema this build understands. A config claiming a different one was
# written for a oneleaks that reads fields differently, so running it under
# these rules would apply settings the author never asked for. Baseline files
# are checked the same way, in baseline.py.
CONFIG_VERSION = 1


@dataclass
class Config:
    """Parsed `.oneleaks.yaml`, or construct one directly to pass to
    `scan(config=...)` without a YAML file. `allow_paths` here corresponds to
    the YAML's nested `allow: {paths: [...]}`, flattened for convenience.
    """

    version: int = 1
    exclude: list[str] = field(default_factory=list)
    pii: dict[str, bool] = field(default_factory=dict)
    rule_paths: list[str] = field(default_factory=list)
    allow_paths: list[str] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)
    severity_overrides: dict[str, str] = field(default_factory=dict)
    root: Path | None = None
    """Directory containing the loaded config. In-memory configs use scan-relative paths."""

    def matches_path(self, path: str, patterns: list[str], base: Path) -> bool:
        """Match file-backed config from its directory and in-memory config from the scan root."""
        if not patterns:
            return False
        absolute = Path(os.path.abspath(base / path))
        root = self.root or base
        if self.root is not None and not absolute.is_relative_to(root):
            # A worktree can be reached through a directory symlink (e.g. /tmp on macOS).
            # Keep the filename lexical so a symlinked file retains its own policy.
            absolute = absolute.parent.resolve() / absolute.name
        relative = (
            absolute.relative_to(root).as_posix()
            if absolute.is_relative_to(root)
            else Path(path).as_posix()
        )
        for pattern in patterns:
            candidate = absolute.as_posix() if os.path.isabs(pattern) else relative
            if fnmatch.fnmatch(candidate, pattern) or candidate.startswith(
                pattern.rstrip("/") + "/"
            ):
                return True
        return False


ConfigSource = Config | str | Path | None


def _mapping(value: object, name: str, source: str) -> dict:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ConfigError(f"{source}: '{name}' must be a mapping with string keys")
    return value


def _string_list(value: object, name: str, source: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"{source}: '{name}' must be a list of strings")
    return value


def parse_config(text: str, source: str = "<config>") -> Config:
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source}: invalid YAML: {yaml_error_detail(exc)}") from exc
    data = _mapping({} if document is None else document, "config", source)
    if unknown := data.keys() - _KNOWN_TOP_LEVEL_KEYS:
        raise ConfigError(f"{source}: unknown config field(s): {', '.join(sorted(unknown))}")

    version = data.get("version", CONFIG_VERSION)
    if type(version) is not int or version != CONFIG_VERSION:
        raise ConfigError(
            f"{source}: unsupported config version {version!r} (expected {CONFIG_VERSION})"
        )

    pii = _mapping(data.get("pii", {}), "pii", source)
    if unknown := pii.keys() - known_pii_types():
        raise ConfigError(f"{source}: unknown pii detector(s): {', '.join(sorted(unknown))}")
    for name, enabled in pii.items():
        if not isinstance(enabled, bool):
            raise ConfigError(f"{source}: 'pii.{name}' must be a boolean")

    overrides = _mapping(data.get("severity_overrides", {}), "severity_overrides", source)
    for name, severity in overrides.items():
        if not isinstance(severity, str) or severity not in _KNOWN_SEVERITIES:
            raise ConfigError(f"{source}: invalid severity for '{name}' in severity_overrides")

    allow = _mapping(data.get("allow", {}), "allow", source)
    if unknown := allow.keys() - {"paths"}:
        raise ConfigError(f"{source}: unknown allow field(s): {', '.join(sorted(unknown))}")

    return Config(
        version=version,
        exclude=_string_list(data.get("exclude", []), "exclude", source),
        pii=pii,
        rule_paths=_string_list(data.get("rule_paths", []), "rule_paths", source),
        allow_paths=_string_list(allow.get("paths", []), "allow.paths", source),
        disabled_rules=_string_list(data.get("disabled_rules", []), "disabled_rules", source),
        severity_overrides=overrides,
    )


def load_config(path: str | Path) -> Config:
    text = read_text_file(path, what="config file")
    cfg = parse_config(text, source=str(path))
    cfg.root = Path(path).resolve().parent
    return cfg


def resolve_config(config: ConfigSource) -> Config:
    if config is None:
        return Config()
    return config if isinstance(config, Config) else load_config(config)


DEFAULT_CONFIG_FILENAME = ".oneleaks.yaml"


def discover_config(start: Path | None = None) -> Config | None:
    """Look for `.oneleaks.yaml` in `start` (default: cwd), then each parent
    directory up to the filesystem root. Used by the CLI and MCP server only.
    The Python API never auto-loads config, to keep library calls
    side-effect-free.

    Walking up matters because the config almost always sits at the project
    root while the scan is often launched from somewhere below it: a
    pre-commit hook, an editor integration, or just `cd src && oneleaks scan`.
    Checking only the starting directory made every one of those silently
    ignore the project's excludes, allow-paths and disabled rules.
    """
    base = (start or Path.cwd()).resolve()
    for directory in (base, *base.parents):
        candidate = directory / DEFAULT_CONFIG_FILENAME
        if candidate.is_file():
            return load_config(candidate)
    return None
