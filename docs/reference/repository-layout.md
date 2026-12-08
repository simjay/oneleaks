# Repository layout

Start in `oneleaks/api.py` to follow a public call into the scanner. For a wrong redaction span, check
the boundary in `context.py`, the matching rule, and then overlap resolution.
The sanitizer replaces the character range selected by the scanner.

```mermaid
flowchart TD
    R["Repository root"] --> P["oneleaks/ · Python package"]
    R --> T["tests/ · verification"]
    R --> D["docs/ · documentation source"]
    R --> S["benchmarks/ · performance measurements"]
    R --> W[".github/workflows/ · CI and publication"]
    P --> B["rules/ · load and register definitions"]
    P --> N["inputs/ · read documents"]
    P --> F["detection/ · select findings"]
    P --> O["output/ · redact, restore and report"]
    P --> EP["entrypoints/ · CLI and MCP"]
    T --> U["unit/ · individual functions"]
    T --> I["integration/ · public behavior in one process"]
    T --> E["e2e/ · real CLI and MCP processes"]
    D --> G["getting-started/ and guides/ · usage"]
    D --> A["advanced/ and reference/ · internals and interfaces"]
    D --> V["assets/ · site and README artwork"]
```

## Python package

```text
oneleaks/                     Installable library
├── __init__.py               Export the public Python API and package version
├── api.py                    Coordinate scanning and sanitization for Python callers
├── git.py                    Public API for changed, staged and historical scans
├── cli.py                    Forward python -m oneleaks.cli to the CLI
├── mcp_server.py             Forward python -m oneleaks.mcp_server to the MCP server
├── config.py                 Load scan settings and resolve path patterns
├── models.py                 Define rules, matches, findings, results and mapping entries
├── errors.py                 Define public errors and safe error-reporting helpers
├── py.typed                  Tell type checkers to use the installed package’s annotations
├── entrypoints/              Translate CLI and MCP requests into library calls
│   ├── __init__.py           Identify the adapters package
│   ├── cli.py                Parse arguments, write command output and choose exit codes
│   ├── baseline.py           Read, write and filter previously reviewed findings for the CLI
│   └── mcp_server.py         Expose scan, sanitize and restore operations as MCP tools
├── inputs/                   Read source documents
│   ├── __init__.py           Identify the input package
│   ├── reading.py            Decode bytes, recognize binary inputs and read individual files
│   ├── directory.py          Walk eligible files and yield relative paths and decoded text
│   └── git.py                Read Git working trees, staged blobs and commit diff hunks
├── rules/                    Load and register detection rules
│   ├── __init__.py           Export the rule registry and rule source types
│   ├── parser.py             Parse YAML and JSON and compile declarative patterns
│   ├── builtins.py           Define heuristic rules, load bundled rules and derive PII keys
│   ├── registry.py           Register rules, check IDs and resolve configured rule sources
│   ├── secrets.yaml          Declare credential patterns and their priorities
│   └── pii.yaml              Declare personal-data patterns, keywords and validators
├── detection/                Produce findings for one decoded source
│   ├── __init__.py           Identify the detection package
│   ├── scanner.py            Apply path policy and coordinate matching and validation
│   ├── context.py            Locate source fields, quoted values, forms and URI components
│   ├── detectors.py          Propose spans from regex, assignment and entropy evidence
│   ├── validators.py         Check formats, country lengths, checksums and address ranges
│   ├── exclusions.py         Identify file-specific, certificate and inline suppression
│   ├── overlaps.py           Choose disjoint spans and preserve nested severity
│   └── findings.py           Build masked findings, compute fingerprints and serialize
└── output/                   Render or transform scan results
    ├── __init__.py           Identify the output package
    ├── sanitizer.py          Replace spans, reuse placeholders and restore mapped text
    └── sarif.py              Export findings for SARIF-compatible code-scanning tools
```

## Tests

```text
tests/                              Test suite and shared fixtures
├── README.md                       Test placement and fixture conventions
├── conftest.py                     Set a deterministic fingerprint key during tests
├── helpers.py                      Extract rule IDs for assertions
├── test_properties.py              Check invariants with generated inputs
├── unit/                           Exercise individual functions
│   ├── test_baseline.py            Baseline persistence and filtering
│   ├── test_config.py              Configuration schema, defaults and validation
│   ├── test_models.py              Result properties and severity ordering
│   ├── secrets/                    Secret candidate generation
│   │   └── test_detectors.py       Entropy and assignment heuristics
│   └── pii/                        Structural validation
│       └── test_validators.py      Checksums, identifiers, addresses and JWTs
├── integration/                    Exercise the pipeline within one process
│   ├── test_custom_rules.py        Rule registration, custom scopes and invalid definitions
│   ├── scanning/                   Input handling and scanner policy
│   │   ├── test_scanner.py         Files, encodings, configuration, exclusions and suppression
│   │   ├── test_detection_spans.py Exact detection offsets and sanitized text
│   │   └── test_git.py             Changed, staged and historical scans of temporary repos
│   ├── secrets/                    Built-in credential detection
│   │   └── test_secret_rules.py    Provider and structured secret formats
│   ├── pii/                        Built-in personal-data detection
│   │   └── test_pii_rules.py       PII types, toggles and validated matches
│   ├── commands/                   Public command and tool behavior
│   │   ├── test_cli.py             CLI options, output and exit status in process
│   │   └── test_mcp_server.py      MCP tool results through direct calls
│   ├── output/                     Reports and text transformations
│   │   ├── test_sanitizer.py       Placeholders, mappings and restoration
│   │   └── test_sarif.py           SARIF rules, locations and fingerprints
│   └── false_positives/            Regressions for benign input
│       ├── test_false_positives.py Check the clean corpus and individual noise cases
│       └── clean_files/            Representative benign files used by those tests
│           ├── certificate.pem     Public certificate with an encoded body
│           ├── go.sum              Go module versions and integrity hashes
│           ├── hosts.conf          Private, loopback and documentation addresses
│           ├── logo.svg            Drawing coordinates that resemble addresses
│           ├── package-lock.json   Dependency metadata and integrity strings
│           ├── proxy_docs.rst      Documentation with placeholder proxy logins
│           ├── signatures.py       Python annotations, expressions and markup
│           └── urls.md             Ordinary links with long paths and identifiers
└── e2e/                            Exercise process boundaries
    ├── check_wheel.py              Check both installed commands and bundled data in isolation
    ├── test_cli_subprocess.py      Start the real CLI and check its streams and status
    └── test_mcp_stdio.py           Connect an MCP client to the server over stdio
```

## Documentation and artwork

```text
docs/                           MkDocs site source
├── index.md                    Documentation home and first redaction example
├── getting-started/            First use and configuration
│   ├── quickstart.md           Install, scan and sanitize
│   └── configuration.md        Configure rules, paths, severity and PII types
├── guides/                     Task-oriented instructions
│   ├── cli.md                  Commands, arguments, output and exit codes
│   ├── mcp.md                  Connect an agent and call the MCP tools
│   ├── rules.md                Write and register custom rules
│   └── sanitization.md         Use placeholders, mappings and reversal
├── advanced/                   Implementation and design
│   ├── architecture.md         Trace a scan from input through redaction
│   └── concepts.md             Explain checksums, entropy and design choices
├── reference/                  Lookup pages
│   ├── api.md                  Generate the public API reference from docstrings
│   ├── changelog.md            Include the root changelog in the site
│   └── repository-layout.md    This file and directory map
└── assets/                     Documentation styles and artwork used by the site and README
    ├── home.css                Homepage typography, actions and redaction example
    ├── favicon.svg             Browser tab icon
    ├── mark.svg                Standalone mark using the surrounding text color
    ├── mark-on-dark.svg        Mark for dark backgrounds
    ├── mark-on-light.svg       Mark for light backgrounds
    ├── logotype-on-dark.svg    Wordmark for dark backgrounds
    ├── logotype-on-light.svg   Wordmark for light backgrounds
    ├── lockup-on-dark.svg      Combined mark and wordmark for dark backgrounds
    └── lockup-on-light.svg     Combined mark and wordmark for light backgrounds
```

## Project tools and delivery

```text
./                               Project root
├── README.md                    Project overview, installation and examples
├── CONTRIBUTING.md              Local development, tests and documentation publication
├── AGENTS.md                    Repository instructions for coding agents
├── CHANGELOG.md                 Release history and unreleased changes
├── SECURITY.md                  Security reporting and handling guidance
├── LICENSE                      Project license
├── pyproject.toml               Package metadata, dependencies, entry points and tool settings
├── uv.lock                      Resolved dependency versions for reproducible environments
├── Makefile                     Local and CI commands for checks, builds and publication
├── mkdocs.yml                   Site navigation, theme, extensions and API reference settings
├── .oneleaks.yaml               Scan policy used on this repository
├── .gitignore                   Git exclusions for generated files and local state
├── .pre-commit-config.yaml      Hooks run by contributors to this repository
├── .pre-commit-hooks.yaml       Hooks that other repositories can install from oneleaks
├── .readthedocs.yaml            Read the Docs build settings
├── action.yml                   Reusable scan action for other GitHub repositories
├── benchmarks/                  Performance measurements
│   └── scan.py                  Time text, directory and Git scans on synthetic inputs
└── .github/                     Repository automation for GitHub
    └── workflows/               GitHub Actions workflow definitions
        ├── checks.yml           Run shared checks and upload verified artifacts
        ├── ci.yml               Check pull requests and deploy the verified site from main
        └── publish.yml          Verify a tagged release and publish the tested distributions to PyPI
```

A local build writes the rendered documentation to `site/`. Edit its Markdown
and assets under `docs/`. The local Git database lives in `.git/`. A development
checkout may also contain `.venv/`, tool caches and coverage output. The
project's [architecture guide](../advanced/architecture.md) shows how the
runtime modules work together.
