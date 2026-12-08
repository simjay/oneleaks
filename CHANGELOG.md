# Changelog

All notable changes to this project are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-08

### Upgrading from 0.1.0

Use the public package imports for scanning, sanitization, and restoration:

```python
from oneleaks import scan, sanitize, desanitize
```

The former `oneleaks.scanner` and `oneleaks.sanitizer` module paths have moved.
The `oneleaks.git` API, CLI, and MCP commands retain their existing entry points.
Configuration and declarative rules now reject unknown fields and invalid
settings with a `ConfigError`. Review custom rules and baselines when upgrading:
more complete matches can change finding spans, fingerprints, and severities.

### Detection and sanitization

- Whole-field credential matches redact the full value, including embedded PII. Nested findings contribute their configured severity before CLI thresholds are evaluated.
- Form fields, URL user information, quoted shell values, and dotenv assignments preserve their source boundaries. Grouped IBANs and labeled IPv6 addresses retain adjacent text.
- Additional provider patterns and structural checks improve coverage. Context checks reduce false positives in lockfiles, public certificates, source code, and ordinary URLs.
- Restoring a mapping preserves literal placeholder text inside the original values. Exported mapping files are written atomically with owner-only permissions.
- File, directory, Git, and sanitizer inputs share the same path policy. Allowed paths bypass detection, and staged and changed Git paths support embedded newlines.

### Tooling and documentation

- The CLI supports SARIF output and category and severity filters. The repository ships reusable pre-commit hooks and a GitHub Action.
- The wheel includes inline type information. Release CI exercises the installed CLI and MCP server before publishing its verified distributions.
- The documentation includes a runnable redaction example, the detection pipeline, and an annotated package layout.

## [0.1.0] - 2026-08-08

### Added
- Initial implementation of the v0.1 scope: `oneleaks.scan()` / `oneleaks.sanitize()` / `oneleaks.desanitize()` Python API and `oneleaks` CLI.
- Detection engine: rule registry (built-in, YAML, JSON, and Python rules), regex matching with keyword-context gating, generic credential-assignment detection, Shannon-entropy detection, structural-anchor detection (PEM private keys, JWTs, connection-string credentials), and priority-based overlap resolution.
- ~20 built-in provider secret rules (AWS, GitHub, GitLab, OpenAI, Anthropic, Slack, Stripe, Twilio, Datadog, Google, Azure, PyPI, npm) and 7 PII detectors (email, phone, SSN, credit card, IPv4, IPv6, IBAN) with real validators (Luhn, IBAN Mod-97, SSN, `ipaddress`, JWT structure).
- Safe findings: type-specific masked previews, HMAC-SHA256 fingerprints.
- Sanitization: typed numbered placeholders, referential consistency, optional reversible mapping export (`reveal=True`, `seed_mapping`) and `desanitize()`.
- File and directory scanning with binary/size/exclude filtering, plus `.oneleaks.yaml` config with strict unknown-field rejection.
- Inline suppression (`# oneleaks: allow`), path/rule exclusions and allowlisting.
- Git integration: `scan_changed()` / `scan_staged()`.
- CLI: `scan` / `sanitize` / `desanitize` subcommands, stdin/stdout, `--json`, `--fail-on`, `--map`, exit codes.

### Known gaps
- `pii_ml=True` is declared as an installable extra but not yet wired to a Presidio adapter.
- `severity_overrides` in config is parsed but not yet applied to findings.
- Rule-level `include_paths` / `exclude_paths` are parsed but not yet enforced.
- Full positive/negative/boundary test coverage across all built-in provider rules, Hypothesis property tests, and performance benchmarks are still outstanding.

[Unreleased]: https://github.com/simjay/oneleaks/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/simjay/oneleaks/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/simjay/oneleaks/releases/tag/v0.1.0
