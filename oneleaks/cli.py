"""Compatibility entry point for python -m oneleaks.cli."""

from oneleaks.entrypoints.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
