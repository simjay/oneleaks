# Configuration

Save this as `.oneleaks.yaml` in your project root to skip `vendor/` during directory scans. All other settings use their defaults.

```yaml title=".oneleaks.yaml"
version: 1
exclude:
  - "vendor/**"
```

The CLI and MCP server start in their working directory and use the closest `.oneleaks.yaml` they find there or in a parent. Path patterns are relative to the config file. In Python, pass the file explicitly with `scan(..., config=".oneleaks.yaml")`. Unknown top-level fields raise a configuration error.

## Fields

| Field | Type | Description |
|---|---|---|
| `version` | int | Config schema version. Currently `1`. |
| `exclude` | globs | Files never read during directory scans. |
| `pii` | name → bool | Turn individual PII detectors on or off. Unknown keys are rejected. |
| `rule_paths` | paths | YAML/JSON rule files. Relative paths start in the directory containing the config file. |
| `allow.paths` | globs | Skip detection for matching paths, including custom Python rules. |
| `disabled_rules` | rule IDs | Rules to skip entirely, built-in or custom. |
| `severity_overrides` | rule ID → severity | Change a rule's severity. One of `low`, `medium`, `high`, `critical`. |

Some directories are **always** excluded regardless of your `exclude` list:

```text
.git/  node_modules/  .venv/  venv/  __pycache__/  dist/  build/
.pytest_cache/  .mypy_cache/  .ruff_cache/  .hypothesis/
```

Lock files are handled differently. `go.sum`, `package-lock.json`, `yarn.lock`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `Gemfile.lock` and about a dozen others are recognised by name, and two rules are switched off in them: `high-entropy-string` and `generic-secret`.

Both flag a value on shape alone, and a lockfile is almost entirely integrity hashes, which are indistinguishable from a credential by entropy. Leaving them on meant hundreds of false positives on any Go or Node repository.

Only those two detectors are skipped, not the whole file. A private-registry URL carrying `user:password` in a lockfile is a real leak, so every provider, connection-string and PII rule still runs.

Available `pii` keys: `email`, `phone`, `ssn`, `credit_card`, `ipv4`, `ipv6`, `iban`, `imei`, `mac_address`, `bank_routing_number`.

!!! tip "Choosing a path filter"

    Use `exclude` to skip reading matching files during directory traversal. Git scans and explicitly requested files bypass this traversal filter.

    Use `allow.paths` for intentional content such as test fixtures. The input reader can still read the file. The scanner checks its path before running any detector, so it produces no findings and sanitization preserves the original text.

## Path scoping

There's no per-rule `include_paths` or `exclude_paths`. Path scoping is config-level only, through `exclude` and `allow.paths`.

## Loading a custom rule

To scan internal ticket IDs, first save this rule beside your `.oneleaks.yaml`.

```yaml title="company-rules.yaml"
rules:
  - id: internal-ticket
    category: sensitive
    type: ticket_id
    severity: medium
    pattern: '\bTICKET-[0-9]{6}\b'
```

Then add this field to your existing `.oneleaks.yaml`.

```yaml
rule_paths:
  - company-rules.yaml
```

```bash
echo 'TICKET-482619' | oneleaks scan -
```

The command reports one medium-severity `internal-ticket` finding and exits with `1`. See [Custom rules](../guides/rules.md) for the full rule schema.

## Adopting oneleaks on an existing codebase

A [baseline](#baselines) is the primary tool: snapshot today's findings, then fail only on new ones.

These compose well alongside it:

- **`--fail-on high`**: let low and medium findings report without breaking the build, then tighten over time.
- **`allow.paths`**: exempt directories of known-intentional content.
- **`disabled_rules` / `severity_overrides`**: silence or downgrade one noisy rule instead of a whole path.
- **`# oneleaks: allow <rule-id>`**: a targeted, reviewable, line-level exemption. See [Custom Rules](../guides/rules.md#inline-suppression).

## Baselines

A baseline records the rule ID, path, and keyed fingerprint of each finding you have reviewed and accepted. Commit the baseline so developers and CI share the same list. Keep the fingerprint key in your secret store.

### The stable-key requirement

Generate a random key once in your password manager. Use that same value for every baseline run, including CI. To load it into a Bash or Zsh session, run this command, paste the key, and press Enter. The key stays hidden as you type.

```bash
read -rs ONELEAKS_FINGERPRINT_KEY && export ONELEAKS_FINGERPRINT_KEY
```

In CI, inject `ONELEAKS_FINGERPRINT_KEY` from the repository’s secret store. Without it, a baseline scan exits with `2`. Changing it gives the same values different fingerprints. Keep it private because a leaked key lets someone test guesses against fingerprints of low-entropy values. See [Fingerprinting](../advanced/architecture.md#fingerprinting).

### Create or refresh a baseline

First review the findings from `oneleaks scan .`. When you are ready to accept them, run this from the project root.

```bash
oneleaks scan . --baseline .oneleaks-baseline.json --update-baseline
```

This replaces the entire baseline with the current findings, including newly discovered ones. Findings that have been fixed drop out. Review the file’s diff before committing it.

### Check for new findings

```bash
oneleaks scan . --baseline .oneleaks-baseline.json --fail-on high
```

This reports new findings at every severity and exits with `1` if any are high or critical. Omit `--fail-on high` to fail on any new finding.

### Baselines are a CLI concept

A baseline affects what the scan command reports. A baselined secret still gets redacted by `sanitize()`. Use `allow.paths` only for content that should also pass through sanitization unchanged.
