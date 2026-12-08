# Configuration

oneleaks reads an optional `.oneleaks.yaml` from your project root.

The CLI looks in the current folder, then each folder above it, and uses the closest one it finds. So if you run a scan from a subfolder, it still picks up the project's config.

Write path patterns relative to the configuration file. An `allow.paths` pattern matches the same file during a directory scan, a single-file scan, or sanitization. A literal directory name includes its descendants.

!!! note "The CLI and MCP server discover the config"

    The Python API never loads config on its own. You pass it explicitly with `scan(config=...)`, so library calls stay side-effect-free.

Unknown top-level fields are a hard error, not silently ignored.

```yaml
version: 1

exclude:
  - "node_modules/**"
  - "vendor/**"

pii:
  email: true
  phone: true
  ssn: true
  credit_card: true
  ipv4: false   # not everyone considers IP addresses sensitive
  ipv6: false
  iban: true

rule_paths:
  - ".oneleaks/rules/company-rules.yaml"

allow:
  paths:
    - "tests/fixtures/**"

disabled_rules:
  - datadog-api-key

severity_overrides:
  datadog-api-key: low
```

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

## Adopting oneleaks on an existing codebase

A [baseline](#baselines) is the primary tool: snapshot today's findings, then fail only on new ones.

These compose well alongside it:

- **`--fail-on high`**: let low and medium findings report without breaking the build, then tighten over time.
- **`allow.paths`**: exempt directories of known-intentional content.
- **`disabled_rules` / `severity_overrides`**: silence or downgrade one noisy rule instead of a whole path.
- **`# oneleaks: allow <rule-id>`**: a targeted, reviewable, line-level exemption. See [Custom Rules](../guides/rules.md#inline-suppression).

## Baselines

A baseline records `(rule_id, path, fingerprint)` for findings your team has seen and decided not to block on yet.

It lets you turn oneleaks on for a repo that already has findings, with no flag-day: snapshot what exists today, and only new findings fail the build.

Baselines store **no raw values**, only rule IDs, paths, and HMAC fingerprints. They're safe to commit, and *should* be committed so the whole team and CI agree on what's accepted.

**Create or refresh:**

```bash
oneleaks scan . --baseline .oneleaks-baseline.json --update-baseline
```

This writes a full snapshot, not a merge. A finding that's gone because someone fixed the secret simply drops out on the next update, so accepted debt shrinks as it's paid down.

**Check against it** by omitting `--update-baseline`:

```bash
oneleaks scan . --baseline .oneleaks-baseline.json --fail-on high
```

Only findings *not* in the baseline are reported or affect the exit code.

### The stable-key requirement

Baseline matching uses `Finding.fingerprint`, an HMAC keyed off a random value generated **fresh per process**, unless `ONELEAKS_FINGERPRINT_KEY` is set.

Without a stable key, today's fingerprints would never match tomorrow's, or CI's, or a teammate's. The baseline would silently match nothing.

So `--baseline` refuses to run until the variable is set, rather than failing quietly.

!!! danger "Never commit the key next to the baseline"

    Use the same key everywhere the baseline is read or written, and store it like any other shared secret: a password manager, or a CI secret store.

    A leaked key makes every fingerprint in the baseline brute-forceable for low-entropy values like SSNs. See [Fingerprinting](../advanced/architecture.md#fingerprinting).

### Baselines are a CLI concept

`--baseline` is a CLI flag only. It is not a `.oneleaks.yaml` field or a `Config` option.

That's deliberate. A baselined finding is **still a real secret** sitting in the code. Triaged, but not safe.

Config filters like `allow.paths` apply to `scan()`, git scanning, **and** `sanitize()`, because an allowlisted path is treated as genuinely not sensitive. Routing baselines through the same path would have let a triaged-but-real secret stop being redacted, and reach sanitized output.

Keeping `--baseline` CLI-only avoids that trap.
