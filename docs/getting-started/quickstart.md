# Quickstart

## Install

Use Python 3.11 or newer.

=== "Standard"

    ```bash
    pip install oneleaks
    ```

=== "With MCP server"

    ```bash
    pip install "oneleaks[mcp]"
    ```

=== "From source"

    ```bash
    git clone https://github.com/simjay/oneleaks
    cd oneleaks
    pip install -e ".[mcp]"
    ```

## Your first scan

=== "CLI"

    ```bash
    echo 'alice@example.com' | oneleaks scan -
    ```

    ```text title="Scan output"
    [low] email (email) at <text>:1 -- a***@example.com

    1 finding: 1 low
    ```

    This scan exits with `1` because it found an email. A clean scan exits with `0`. An error exits with `2`.

=== "Python"

    ```python
    import oneleaks

    result = oneleaks.scan("alice@example.com")
    print(result.findings[0].preview)
    ```

    ```text title="Masked preview"
    a***@example.com
    ```

    Here, `result.safe` is `False` and `result.risk` is `"low"`.

Each finding carries a masked preview and an HMAC fingerprint for recognizing repeated values.

## Scanning files and directories

Run `oneleaks scan .` to scan the current directory. In Python, pass a `Path` to read from disk and a string to scan literal text.

```python
from pathlib import Path
import oneleaks

oneleaks.scan(Path("config.yaml"))  # contents of one file
oneleaks.scan(Path("."))            # files in the current directory tree
oneleaks.scan("config.yaml")        # the literal text config.yaml
```

Directory scans skip binary files, files larger than 10 MiB, and directories such as `.git/`, `node_modules/`, and `.venv/`. An explicit file path bypasses the size limit. See [Configuration](configuration.md#fields) for the directory defaults and the detectors skipped for lockfiles.

## Sanitizing

```python
import oneleaks

text = (
    "From: alice@example.com\n"
    "Reply-To: alice@example.com\n"
    "key=sk-proj-" + "a" * 20
)
print(oneleaks.sanitize(text).text)
```

```text title="Sanitized output"
From: <EMAIL_1>
Reply-To: <EMAIL_1>
key=<OPENAI_API_KEY_1>
```

Both email headers reuse `<EMAIL_1>`. The API key gets its own typed placeholder. To restore the original values later, see [reversible sanitization](../guides/sanitization.md#reversible-sanitization).

## Scanning Git

```python
import oneleaks

oneleaks.git.scan_changed()  # working-tree changes and untracked files
oneleaks.git.scan_staged()   # content staged for the next commit
oneleaks.git.scan_history()  # committed changes, including values deleted later
```

## Next steps

- [CLI reference](../guides/cli.md) lists commands, flags, and exit codes.
- [Configuration](configuration.md) describes project settings in `.oneleaks.yaml`.
- [Baselines](configuration.md#baselines) let you report new findings in a repository with existing ones.
- [Custom rules](../guides/rules.md) extend detection with your own patterns.
- [MCP server](../guides/mcp.md) exposes scanning and sanitization to an agent.
