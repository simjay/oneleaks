"""Read eligible files from a directory tree."""

import os
from collections.abc import Iterator
from pathlib import Path

from oneleaks.config import Config
from oneleaks.errors import ScanError
from oneleaks.inputs.reading import decode_text

DEFAULT_MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
DEFAULT_EXCLUDED_DIR_NAMES = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    # Local tool caches. Gitignored, but a directory scan walks the filesystem
    # regardless of git status, and cached artifacts here trip the entropy
    # detector.
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
}


def iter_documents(target: Path, cfg: Config) -> Iterator[tuple[str, str]]:
    """Read eligible text files beneath a directory.

    Args:
        target: Directory to walk. Reported paths are relative to this root.
        cfg: Path exclusions to apply before reading.

    Yields:
        Relative path and decoded source text for each eligible file.

    Raises:
        ScanError: An eligible file could not be inspected or read.
    """
    base = target.absolute()
    for root, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in DEFAULT_EXCLUDED_DIR_NAMES]
        for filename in filenames:
            path = Path(root) / filename
            display = path.relative_to(target).as_posix()
            if cfg.matches_path(display, cfg.exclude, base):
                continue
            try:
                if path.stat().st_size > DEFAULT_MAX_FILE_SIZE:
                    continue
                text = decode_text(path.read_bytes())
            except OSError as exc:
                raise ScanError(f"cannot read {path}: {exc.strerror}") from exc
            if text is not None:
                yield display, text
