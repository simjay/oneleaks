"""Python entry points for scanning and sanitization."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from oneleaks.config import Config, ConfigSource, resolve_config
from oneleaks.detection.scanner import scan_text_with_config
from oneleaks.inputs.directory import iter_documents
from oneleaks.inputs.reading import resolve_text_input
from oneleaks.models import Finding, MappingEntry, SanitizedResult, ScanResult
from oneleaks.output.sanitizer import sanitize_text
from oneleaks.rules.registry import RuleRegistry, RuleSources, build_registry


def scan_documents(
    documents: Iterable[tuple[str, str]], registry: RuleRegistry, cfg: Config, *, base: Path
) -> list[Finding]:
    """Scan a stream of decoded documents using the same registry.

    Args:
        documents: Pairs of relative path and decoded text in traversal order.
        registry: Rules prepared for the entire scan.
        cfg: Detection policy to apply to each document.
        base: Root directory for resolving the relative paths.

    Returns:
        Findings in document order, then by source offset within each document.
    """
    return [
        finding
        for path, text in documents
        for finding in scan_text_with_config(text, registry, cfg, path=path, base=base)
    ]


def scan(
    content: str | bytes | Path, *, rules: RuleSources = None, config: ConfigSource = None
) -> ScanResult:
    """Detect secrets and personal data and report their source spans.

    Args:
        content: Literal text, encoded text, or a Path to a file or directory.
        rules: Additional declarative rule files, Rule objects or explicit Python rules.
        config: Scan policy or its YAML path. Omitting it uses the built-in defaults.

    Returns:
        Findings in source order within each file. Offsets are zero-based character
        indices in decoded text. The end offset is exclusive.

    Raises:
        ConfigError: The configuration or a rule definition is invalid.
        ScanError: A directory entry cannot be read or the input type is unsupported.
        OSError: Reading an explicitly requested file fails.
    """
    cfg = resolve_config(config)
    registry = build_registry(rules, cfg)
    if isinstance(content, Path) and content.is_dir():
        findings = scan_documents(
            iter_documents(content, cfg), registry, cfg, base=content.absolute()
        )
        findings.sort(key=lambda f: (f.path or "", f.start))
    else:
        text, path = resolve_text_input(content, skip_unreadable=True)
        findings = [] if text is None else scan_text_with_config(text, registry, cfg, path=path)
    return ScanResult(findings=findings)


def sanitize(
    content: str | bytes | Path,
    *,
    rules: RuleSources = None,
    config: ConfigSource = None,
    reveal: bool = False,
    seed_mapping: dict[str, MappingEntry] | None = None,
) -> SanitizedResult:
    """Replace detected values with typed placeholders in a single source.

    Args:
        content: Literal text, encoded text, or the path to one file.
        rules: Additional rules accepted by scan().
        config: Scan policy or its YAML path.
        reveal: Include a reversible mapping containing the original values.
        seed_mapping: Reuse existing placeholders for matching fingerprints.

    Returns:
        Sanitized text, the findings that produced it and the requested mapping.

    Raises:
        ConfigError: The configuration or a rule definition is invalid.
        ScanError: The input is a directory, binary, or an unsupported type.
        OSError: The input file cannot be read.
    """
    cfg = resolve_config(config)
    registry = build_registry(rules, cfg)
    text, path = resolve_text_input(content)
    assert text is not None  # skip_unreadable defaults to False: raises rather than returns None
    findings = scan_text_with_config(text, registry, cfg, path=path)
    return sanitize_text(text, findings, reveal=reveal, seed_mapping=seed_mapping)
