"""Public Python API for scanning working-tree changes, the index, and history."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from oneleaks.api import scan_documents
from oneleaks.config import ConfigSource, resolve_config
from oneleaks.detection.scanner import scan_text_with_config
from oneleaks.inputs import git as git_input
from oneleaks.models import ScanResult
from oneleaks.rules.registry import RuleSources, build_registry


def scan_changed(
    *, cwd: str | None = None, rules: RuleSources = None, config: ConfigSource = None
) -> ScanResult:
    """Scan changed working-tree files and untracked files.

    Args:
        cwd: Directory inside the target repository. Defaults to the current directory.
        rules: Additional rule sources accepted by scan().
        config: Scan configuration or the path to its YAML file.

    Returns:
        Findings from the selected files, with paths relative to the repository root.

    Raises:
        ScanError: Git is unavailable or cannot enumerate the files.
        ConfigError: The configuration or a supplied rule is invalid.
    """
    cwd = str(git_input.repo_root(cwd))
    cfg = resolve_config(config)
    findings = scan_documents(
        git_input.changed_documents(cwd), build_registry(rules, cfg), cfg, base=Path(cwd)
    )
    return ScanResult(findings=findings)


def scan_staged(
    *, cwd: str | None = None, rules: RuleSources = None, config: ConfigSource = None
) -> ScanResult:
    """Scan the index version of each staged file.

    Args:
        cwd: Directory inside the target repository. Defaults to the current directory.
        rules: Additional rule sources accepted by scan().
        config: Scan configuration or the path to its YAML file.

    Returns:
        Findings from the selected files, with paths relative to the repository root.

    Raises:
        ScanError: Git is unavailable or cannot enumerate the files.
        ConfigError: The configuration or a supplied rule is invalid.
    """
    cwd = str(git_input.repo_root(cwd))
    cfg = resolve_config(config)
    findings = scan_documents(
        git_input.staged_documents(cwd), build_registry(rules, cfg), cfg, base=Path(cwd)
    )
    return ScanResult(findings=findings)


def scan_history(
    *,
    cwd: str | None = None,
    rules: RuleSources = None,
    config: ConfigSource = None,
    since: str | None = None,
    max_commits: int = 5000,
    all_refs: bool = False,
) -> ScanResult:
    """Scan added hunks and record the commit that introduced each finding.

    Args:
        cwd: Directory inside the target repository. Defaults to the current directory.
        rules: Additional rule sources accepted by scan().
        config: Scan configuration or the path to its YAML file.
        since: Optional date expression accepted by git log.
        max_commits: Maximum number of recent commits to inspect. Zero removes the cap.
        all_refs: Include every ref reachable by git log --all.

    Returns:
        Findings with file-relative line numbers and commit IDs, plus a flag
        indicating whether the commit limit truncated the scan.

    Raises:
        ScanError: Git is unavailable or a history query fails.
        ConfigError: The configuration or a supplied rule is invalid.
    """
    cwd = str(git_input.repo_root(cwd))
    cfg = resolve_config(config)
    registry = build_registry(rules, cfg)

    commits, truncated = git_input.commit_list(
        cwd, since=since, max_commits=max_commits, all_refs=all_refs
    )

    findings = []
    for sha, parent in commits:
        for hunk in git_input.commit_diff_hunks(sha, parent, cwd):
            for finding in scan_text_with_config(
                hunk.blob,
                registry,
                cfg,
                path=hunk.path,
                base=Path(cwd),
            ):
                line = (finding.line or 1) + hunk.start_line - 1
                findings.append(replace(finding, line=line, commit=sha))

    return ScanResult(findings=findings, truncated=truncated)
