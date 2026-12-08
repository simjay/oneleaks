PY := oneleaks tests benchmarks

# mkdocs-material prints an unconditional multi-line advocacy notice about
# MkDocs 2.0 on every invocation (see material/templates/__init__.py: it
# never checks the installed mkdocs version). It's red-on-stderr and reads
# like a build error in CI logs, but says nothing about this project. Our
# actual response to MkDocs 2.0 is the `mkdocs<2.0` pin in pyproject.toml.
# The opt-out variable has been renamed once already, and the warning now comes
# from the `properdocs` package rather than mkdocs itself. Both names are set so
# the build stays quiet across versions.
export NO_MKDOCS_2_WARNING := true
export DISABLE_MKDOCS_2_WARNING := true

.PHONY: install format lint test bench build wheel-check publish publish-test \
        docs-serve docs-build docs-deploy clean ci

install:
	uv sync --all-extras
	uv run pre-commit install

format:
	uv run ruff format $(PY)
	uv run ruff check --fix $(PY)

lint:
	uv run ruff check $(PY)
	uv run ruff format --check $(PY)
	uv run mypy oneleaks

test:
	uv run pytest --cov=oneleaks --cov-report=term-missing

bench:
	uv run python benchmarks/scan.py

build:
	uv build

wheel-check:
	@set -eu; \
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	dist_dir=$${WHEEL_CHECK_DIST_DIR:-$$tmp}; \
	uv build --out-dir "$$dist_dir"; \
	uv export --locked --no-dev --extra mcp --no-emit-project --no-hashes -o "$$tmp/constraints.txt" > /dev/null; \
	uv venv --python "$$(uv run --locked python -c 'import sys; print(sys.executable)')" "$$tmp/venv"; \
	set -- "$$dist_dir"/*.whl; test "$$#" -eq 1; \
	uv pip install --python "$$tmp/venv/bin/python" -c "$$tmp/constraints.txt" "$$1[mcp]"; \
	cd "$$tmp"; unset PYTHONPATH; venv/bin/python -I "$(CURDIR)/tests/e2e/check_wheel.py"

# Manual/local publish fallback. Primary path is the tag-triggered GitHub
# Actions trusted-publish workflow (.github/workflows/publish.yml), which
# needs no token. Requires UV_PUBLISH_TOKEN in the environment.
publish: build
	uv publish

publish-test: build
	uv publish --publish-url https://test.pypi.org/legacy/

docs-serve:
	uv run mkdocs serve

docs-build:
	uv run mkdocs build --strict

# Publish the same artifact that passes CI on main.
docs-deploy:
	gh workflow run ci.yml --ref main

clean:
	rm -rf dist build *.egg-info .pytest_cache .mypy_cache .ruff_cache .hypothesis site

ci: lint test docs-build wheel-check
