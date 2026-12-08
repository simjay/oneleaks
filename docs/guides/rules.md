# Custom Rules

Three rule sources compose into one registry:

| Source | Written as | Auto-loadable? |
|---|---|---|
| Built-in | YAML shipped with oneleaks | Always on |
| YAML / JSON | Data | Yes, via `rule_paths` or `rules=[...]` |
| Python | Code | **No**, explicit registration only |

Rule IDs must be unique across all three. A duplicate, including one colliding with a built-in, raises `ConfigError` at load time.

## YAML rules

```yaml
rules:
  - id: company-api-key
    category: secret        # secret | pii | sensitive
    type: company_api_key
    severity: high          # low | medium | high | critical
    pattern: '\bCOMPANY_[A-Za-z0-9]{32}\b'
    keywords:
      - token
      - api_key
    priority: 100
```

```python
result = oneleaks.scan(text, rules=["company-rules.yaml"])
```

### Fields

| Field | Required | Description |
|---|---|---|
| `id` | yes | Unique identifier. |
| `category` | yes | `secret`, `pii`, or `sensitive`. |
| `type` | yes | Finding type. Drives the placeholder name: `company_api_key` → `<COMPANY_API_KEY_1>`. |
| `severity` | yes | `low`, `medium`, `high`, or `critical`. |
| `pattern` | yes | Regex. See the named-group tip below. |
| `scope` | optional | `text` searches the source (default). `field_value` matches a complete assigned value. `url_scheme` matches the lowercase scheme and reports the password in its authority. `mailbox` searches text and excludes the `@` separating URI user information from the host. |
| `keywords` | optional | Keywords belonging to the field or its free-text context. |
| `validator` | optional | `luhn`, `credit_card`, `iban`, `ssn`, `ipv4`, `ipv6`, `public_ipv4`, `public_ipv6`, `jwt`, or `aba_routing`. |
| `priority` | optional | Overlap-resolution tier. Higher wins a contested span. |

!!! tip "Capture just part of a match with a `value` group"

    Name a group `value` and the finding spans only that group, not the whole match.

    For example, `ticket=(?P<value>[0-9]{8})` selects the eight digits and preserves the label. URL-scheme rules already return the password span.

A rule that identifies a whole sensitive field protects that literal even when
a higher-priority rule recognizes an email or another value inside it. The
outer finding takes the higher of its configured severity and those of its
strictly contained matches. Identical spans still use priority to select a label.

**Priority defaults:** 80 for a declarative rule. For context, built-in rules use 90-110, generic assignment uses 50, and entropy uses 10. See [overlap resolution](../advanced/architecture.md#4-overlap-resolution).

**Keywords** in assignments match complete components of the owning field name.
For example, `datadog` applies to `datadog_api_key`. A separate `commit` field
on the same line has its own context. In free text, the scanner looks back up
to 60 characters on the same line, stopping at the previous field.

## JSON rules

Same shape, JSON-encoded:

```json
{
  "rules": [
    {
      "id": "company-token",
      "category": "secret",
      "type": "company_token",
      "severity": "high",
      "pattern": "\\bCTOK_[A-Za-z0-9]{8}\\b"
    }
  ]
}
```

## Python rules

For logic a regex cannot express, such as a proprietary checksum or an internal ID format:

```python
import oneleaks
from oneleaks import PythonRule, RuleMatch

class EmployeeIdRule(PythonRule):
    id = "employee-id"
    category = "pii"
    type = "employee_id"
    severity = "medium"

    def detect(self, text):
        idx = text.find("EMP-")
        if idx == -1:
            return []
        return [RuleMatch(start=idx, end=idx + 10)]

result = oneleaks.scan(text, rules=[EmployeeIdRule()])
```

!!! danger "Python rules are never auto-loaded"

    They come only from an explicit `rules=[...]` argument in your own code, never from repository config.

    Silently loading executable rules from a file anyone could commit would be a remote-code-execution vector in your CI.

    Declarative YAML and JSON rules can never execute code. That's a hard security boundary, not a convention.

## Inline suppression

```python
TOKEN = "fake-secret"  # oneleaks: allow
TOKEN = "fake-secret"  # oneleaks: allow generic-secret
```

Bare `allow` suppresses every rule on that line. Adding a rule ID scopes it to just that rule, so anything else on the line still reports.

For path- and rule-level exemptions, see [Configuration](../getting-started/configuration.md).

## Path scoping

There is no per-rule `include_paths` or `exclude_paths`. Scoping is config-level only, through `exclude` and `allow.paths` in [Configuration](../getting-started/configuration.md#fields).
