# CLI Reference

Use `oneleaks --version` to check your installation. Each command accepts `--help`.

## `oneleaks scan`

Choose what to scan. Run the Git examples inside the repository you want to check.

=== "Files"

    ```bash
    oneleaks scan .
    ```

    Replace `.` with one or more file or directory paths to narrow the scan.

=== "Changed files"

    ```bash
    oneleaks scan --changed
    ```

    Includes working-tree changes and untracked files.

=== "Staged files"

    ```bash
    oneleaks scan --staged
    ```

    Checks the contents staged for the next commit, including when the file on disk has changed since staging.

=== "History"

    ```bash
    oneleaks scan --history
    ```

    Scans added lines in commits, including values deleted in a later commit.

To accept previously reviewed findings, follow the [baseline setup](../getting-started/configuration.md#baselines).

| Flag | Description |
|---|---|
| `paths` (positional) | Files, directories, or `-` for stdin. Defaults to `.` if omitted. Multiple paths may be given. Mutually exclusive with `--changed`/`--staged`/`--history`. |
| `--changed` | Scan git working-tree changes + untracked files instead of `paths`. |
| `--staged` | Scan git staged (index) content instead of `paths`. |
| `--history` | Scan git commit history for secrets, including ones later removed from the working tree. See [Git History Scanning](#git-history-scanning) below. |
| `--since DATE` | With `--history`: only commits after this date (passed straight to `git log --since=`). |
| `--max-commits N` | With `--history`: cap on commits scanned, most recent first. Default `5000`. `0` = unlimited. |
| `--all-refs` | With `--history`: scan all branches/tags, not just the current branch's history. |
| `--category {secret,pii,sensitive}` | Report only the selected category. Repeat the flag to include more than one. |
| `--severity {low,medium,high,critical}` | Report only findings at or above this severity. |
| `--sarif PATH` | Also write the reported findings to a SARIF 2.1.0 file. |
| `--json` | Emit machine-readable JSON instead of human-readable lines. |
| `--fail-on {low,medium,high,critical}` | Only findings at or above this severity affect the exit code. Lower-severity findings still print/appear in output. |
| `--config PATH` | Path to a `.oneleaks.yaml` config file. Defaults to the closest `.oneleaks.yaml` in the working directory or its parents. |
| `--baseline PATH` | Only report findings not already recorded in this baseline file. Requires `ONELEAKS_FINGERPRINT_KEY` to be set. See [Baselines](../getting-started/configuration.md#baselines). |
| `--update-baseline` | With `--baseline`: overwrite it with this run's findings instead of filtering against it. |

### Git history scanning

By default, `--history` checks the current branch, starting with its most recent commit. It stops after 5,000 commits and warns on stderr if the scan was truncated.

| To change the history scan | Add to `oneleaks scan --history` |
|---|---|
| Start at a date | `--since "2025-01-01"` |
| Remove the commit limit | `--max-commits 0` |
| Include other branches and tags | `--all-refs` |

Each finding identifies the commit and line as `path:line@abcd1234`. The scanner joins added lines within each diff hunk so it can recognize multi-line values such as PEM keys. See [Git history scanning](../advanced/architecture.md#git-history-scanning).

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No reported finding meets the failure threshold. |
| `1` | At least one reported finding meets the threshold. By default, any finding qualifies. |
| `2` | The command or configuration failed. |

To print all findings but fail CI only on high or critical ones, set `--fail-on high`. Try it with a low-severity email under the default configuration.

```bash
echo 'alice@example.com' | oneleaks scan - --fail-on high
```

```text title="Output (exit 0)"
[low] email (email) at <text>:1 -- a***@example.com

1 finding: 1 low
```

Using `--severity high` on the same input would print `No findings.` and also exit with `0`.

### JSON output shape

```bash
echo 'alice@example.com' | oneleaks scan - --json
```

```json
{
  "safe": false,
  "risk": "low",
  "findings": [
    {
      "rule_id": "email",
      "category": "pii",
      "type": "email",
      "severity": "low",
      "path": null,
      "line": 1,
      "column": 1,
      "start": 0,
      "end": 17,
      "preview": "a***@example.com",
      "fingerprint": "pii_8267c3ebdb71041e",
      "commit": null
    }
  ]
}
```

The fingerprint varies with the key. This command exits with `1`. With `--fail-on high`, the email still appears in `findings`, while `safe` becomes `true` and `risk` becomes `null`. Only history findings have a `commit` value.

## `oneleaks sanitize`

Redact text from stdin. This prints `Contact <EMAIL_1>` and exits with `0`. To read a file, replace `-` with its path.

```bash
echo 'Contact alice@example.com' | oneleaks sanitize -
```

For a reversible example, save the sanitized text and its mapping in separate files. Run this in a scratch directory.

```bash
echo 'Contact alice@example.com' | oneleaks sanitize - --map mapping.json > sanitized.txt
```

The command writes a warning to stderr. Only the redacted text goes to `sanitized.txt`.

| Flag | Description |
|---|---|
| `path` (positional) | File to sanitize, or `-` for stdin. |
| `--map PATH` | Write a placeholder → raw-value mapping file, enabling later reversal with `oneleaks desanitize`. **Never written unless you pass this flag.** |
| `--config PATH` | Path to a `.oneleaks.yaml` config file. |

!!! danger "The mapping file contains raw values by design"

    It's written with `0600` permissions and a stderr warning. Treat it exactly as sensitively as the original content, and don't commit it.

## `oneleaks desanitize`

```bash
oneleaks desanitize sanitized.txt --map mapping.json
```

With the files created above, this prints `Contact alice@example.com` and exits with `0`.

Mismatches are tolerated in both directions rather than raising: placeholders missing from the input, and placeholder-shaped tokens missing from the mapping, are left untouched.

| Flag | Description |
|---|---|
| `path` (positional) | Sanitized file to restore, or `-` for stdin. |
| `--map PATH` (required) | Mapping file written by a prior `sanitize --map`. |


## Triaging a noisy first run

To review only high and critical credentials in the current directory, combine the two report filters.

```bash
oneleaks scan . --category secret --severity high
```

Use `--category secret` alone to see credentials at every severity, or `--severity high` alone to include high and critical findings across all categories. Both filters apply to the report and exit code. Use [`--fail-on`](#exit-codes) when lower-severity findings should stay visible in CI.

For findings you have reviewed and accepted, use a [baseline](../getting-started/configuration.md#baselines).
