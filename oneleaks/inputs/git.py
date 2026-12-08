"""Read source documents and history hunks using the Git executable."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from oneleaks.errors import ScanError
from oneleaks.inputs.reading import decode_text

# The well-known SHA1 of git's empty tree object, used as the "parent" of a
# root commit (which has no real parent to diff against).
_EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<newstart>\d+)(?:,\d+)? @@")


def _git_bytes(args: list[str], cwd: str | None = None) -> bytes:
    try:
        result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=True)
    except FileNotFoundError as exc:
        raise ScanError("git executable not found") from exc
    except subprocess.CalledProcessError as exc:
        raise ScanError(_git_failure_message(os.fsdecode(exc.stderr))) from exc
    return result.stdout


def _run_git(args: list[str], cwd: str | None = None) -> str:
    return _git_bytes(args, cwd).decode("utf-8", errors="replace")


def _git_paths(args: list[str], cwd: str | None) -> list[str]:
    """Read filenames using Git's NUL-delimited output.

    Args:
        args: A git diff or ls-files command that lists paths.
        cwd: Worktree root.

    Returns:
        Paths decoded with the filesystem encoding, including embedded newlines.

    Raises:
        ScanError: Git is unavailable or the command fails.
    """
    data = _git_bytes([*args, "-z"], cwd)
    return [os.fsdecode(path) for path in data.split(b"\0") if path]


def _git_failure_message(stderr: str) -> str:
    """Turn git's stderr into a message for the user, without echoing back the
    internal command oneleaks happened to run (`git log --format=%H,%P ...` is
    an implementation detail, and "not a git repository" is the actual problem).

    Truncated: some git failures (e.g. an unrecognized option) respond with
    git's full usage text, which is thousands of characters of noise in a CLI
    error line.
    """
    detail = " ".join(stderr.split()).removeprefix("fatal: ")
    if "not a git repository" in detail:
        return "not a git repository"
    if len(detail) > 200:
        detail = detail[:200] + "..."
    return f"git command failed: {detail}" if detail else "git command failed"


def repo_root(cwd: str | None) -> Path:
    """Resolve Git paths from the repository root, including when invoked below it."""
    up = _run_git(["rev-parse", "--show-cdup"], cwd=cwd).rstrip("\n")
    return (Path(cwd or ".") / up).resolve()


def _has_head(cwd: str | None = None) -> bool:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "-q", "HEAD"],
            cwd=cwd,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ScanError("git executable not found") from exc
    return result.returncode == 0


def _changed_files(cwd: str | None = None) -> list[str]:
    diff = ["diff", "--name-only", "--diff-filter=ACMR"]
    if _has_head(cwd):
        paths = _git_paths([*diff, "HEAD"], cwd)
    else:
        paths = _staged_files(cwd) + _git_paths(diff, cwd)
    untracked = _git_paths(["ls-files", "--others", "--exclude-standard"], cwd)
    return sorted(set(paths + untracked))


def _staged_files(cwd: str | None = None) -> list[str]:
    return sorted(_git_paths(["diff", "--name-only", "--cached", "--diff-filter=ACMR"], cwd))


def _read_working_tree_file(path: str, cwd: str | None = None) -> bytes | None:
    full = (Path(cwd) if cwd else Path.cwd()) / path
    try:
        return full.read_bytes()
    except OSError:
        return None


def _read_staged_blob(path: str, cwd: str | None = None) -> bytes | None:
    try:
        result = subprocess.run(
            ["git", "show", f":{path}"], cwd=cwd, capture_output=True, check=True
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None
    return result.stdout


def _documents(
    paths: list[str], reader: Callable[[str, str | None], bytes | None], cwd: str
) -> Iterator[tuple[str, str]]:
    for path in paths:
        data = reader(path, cwd)
        if data is not None and (text := decode_text(data)) is not None:
            yield path, text


def changed_documents(cwd: str) -> Iterator[tuple[str, str]]:
    """Yield relative paths and decoded working-tree texts for changed and untracked files."""
    return _documents(_changed_files(cwd), _read_working_tree_file, cwd)


def staged_documents(cwd: str) -> Iterator[tuple[str, str]]:
    """Yield relative paths and decoded index contents for staged changes."""
    return _documents(_staged_files(cwd), _read_staged_blob, cwd)


@dataclass(frozen=True)
class CommitHunk:
    path: str
    start_line: int
    blob: str


def commit_list(
    cwd: str | None,
    *,
    since: str | None,
    max_commits: int,
    all_refs: bool,
) -> tuple[list[tuple[str, str]], bool]:
    """Returns [(sha, parent_sha), ...] oldest-first, and whether the list was
    truncated. Capping keeps the *most recent* max_commits commits (the ones
    most likely to matter), not the oldest.
    """
    args = ["log", "--format=%H,%P"]
    if all_refs:
        args.insert(1, "--all")
    if since:
        args.append(f"--since={since}")
    lines = [line for line in _run_git(args, cwd=cwd).splitlines() if line]

    truncated = bool(max_commits) and len(lines) > max_commits
    if max_commits:
        lines = lines[:max_commits]  # git log is newest-first, keep the newest N
    lines.reverse()  # then process oldest-first, so `commit` means "introduced in"

    commits = []
    for line in lines:
        sha, _, parents = line.partition(",")
        parent = parents.split()[0] if parents.strip() else _EMPTY_TREE_SHA
        commits.append((sha, parent))
    return commits, truncated


def commit_diff_hunks(sha: str, parent: str, cwd: str | None) -> list[CommitHunk]:
    """Parses `git diff --unified=0` output into one blob per hunk, made of
    only the *added* lines (joined with newlines, so multi-line formats like
    a PEM private key stay adjacent for the detection pipeline to match:
    scanning line-by-line would split BEGIN/END markers into disconnected
    strings the PEM regex could never join). Only additions are collected.
    Removed lines are ignored. Renamed/deleted files and binary diffs
    contribute nothing (a deletion-only hunk has no `+` lines to collect).
    """
    diff_text = _run_git(["diff", "--unified=0", "--no-color", parent, sha], cwd=cwd)

    hunks: list[CommitHunk] = []
    current_path: str | None = None
    binary = False
    added_lines: list[str] = []
    hunk_start: int | None = None

    def flush() -> None:
        if current_path is not None and hunk_start is not None and added_lines:
            hunks.append(CommitHunk(current_path, hunk_start, "\n".join(added_lines)))

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            flush()
            added_lines, hunk_start, binary, current_path = [], None, False, None
        elif line.startswith("Binary files "):
            binary = True
        elif line.startswith("+++ "):
            flush()
            added_lines, hunk_start = [], None
            target = line[4:]
            current_path = None if target == "/dev/null" else target.removeprefix("b/")
        elif line.startswith("@@"):
            flush()
            added_lines = []
            m = _HUNK_HEADER_RE.match(line)
            hunk_start = int(m.group("newstart")) if m else None
        elif binary:
            continue
        elif line.startswith("+") and not line.startswith("+++"):
            added_lines.append(line[1:])
    flush()
    return hunks
