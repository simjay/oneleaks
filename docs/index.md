# Scan and redact secrets and personal data

Scan a Git change before committing, or redact a log before sharing it. oneleaks runs locally on Python 3.11 or later.

[Install oneleaks](getting-started/quickstart.md){ .md-button .md-button--primary }
[How scanning works](advanced/architecture.md)
{: .home-actions }

<figure class="redaction-example" markdown="1">

<div class="redaction-pair" markdown="1">

```json title="input.json"
{
  "password": "amber dune (947)",
  "owner": "alice@example.org"
}
```

```json title="Sanitized output"
{
  "password": "<GENERIC_CREDENTIAL_1>",
  "owner": "<EMAIL_1>"
}
```

</div>

```python title="Python"
from pathlib import Path
from oneleaks import sanitize
print(sanitize(Path("input.json")).text)
```

</figure>

## What it finds

| Category | Examples |
|---|---|
| **Secrets** | Provider API keys, private keys, JWTs, connection strings, generic credential assignments, high-entropy tokens |
| **PII** | Email, phone, SSN, credit card, IPv4/IPv6, IBAN, IMEI, MAC address, routing numbers |
| **Custom rules** | YAML or JSON patterns, or explicitly supplied Python rules |

## Where to go next

**Start here**

- [Quickstart](getting-started/quickstart.md): install, first scan, first sanitize
- [Configuration](getting-started/configuration.md): `.oneleaks.yaml`, and adopting oneleaks on an existing codebase

**Using it**

- [CLI Reference](guides/cli.md): every command and flag
- [Custom Rules](guides/rules.md): add your own patterns
- [Sanitization](guides/sanitization.md): the reversible-mapping workflow
- [MCP Server](guides/mcp.md): expose oneleaks to agent runtimes

**Understanding it**

- [How Scanning & Sanitization Work](advanced/architecture.md): the pipeline, stage by stage
- [Concepts](advanced/concepts.md): entropy, validators, fingerprinting, and the reasoning behind the design
- [API Reference](reference/api.md): generated from docstrings
- [Repository layout](reference/repository-layout.md): what each file and directory owns
