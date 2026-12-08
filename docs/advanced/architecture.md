# How Scanning & Sanitization Work

A finding records the exact characters that `sanitize()` will replace. Both
operations use the same scanner. The field containing a value can change how
much of the source is sensitive.

| Input | Sanitized output |
|---|---|
| `password = "Blue!alice@example.org!72"` | `password = "<GENERIC_CREDENTIAL_1>"` |
| `message = "Contact alice@example.org today"` | `message = "Contact <EMAIL_1> today"` |
| `db = "postgres://dev:Mint-94!@localhost/app"` | `db = "postgres://dev:<CONNECTION_STRING_CREDENTIAL_1>@localhost/app"` |

## The detection pipeline

```mermaid
flowchart TD
    A["Decoded source text"] --> L{"Path allowed?"}
    L -->|Yes| X["Return no findings"]
    L -->|No| B["Locate field values and URL authorities"]
    B --> C["Recognize credential assignments"]
    B --> D["Match structured rules and validate values"]
    L -->|No| E["Scan free text with patterns, entropy and custom rules"]
    C --> F["Pool original source spans"]
    D --> F
    E --> F
    F --> G["Remove disabled and suppressed candidates"]
    G --> P["Apply configured severities"]
    P --> H["Resolve overlaps and select complete spans"]
    H --> I["Build masked findings"]
    I --> J["Scan returns findings"]
    I --> K["Sanitize replaces each selected span"]
```

A configured scan checks the document path first. A match in `allow.paths` returns an empty result before any detector runs.

### 1. Candidate generation

The scanner reads single-line assignments in JSON, configuration snippets and
source code. It keeps character offsets into the original text, including any
escape sequences inside a quoted value. Identifier components let
`DB_PASSWORD` and `dbPassword` share a rule. Spaces and parentheses are valid
inside quoted credentials. A dotenv file can contain a dotted password.
In a Python file, unquoted member access is an expression. In raw text, the
scanner treats forms such as `settings.API_TOKEN` as probable references and
keeps mixed-case dotted passphrases. A standalone `${DB_PASSWORD}` can be a
substitution. Shell single quotes make `'$Winter947'` a literal.

For a URL, the authority ends at the path, query or fragment. An `@` inside
the path therefore supplies no evidence of a password. A URL rule checks the
scheme and returns only the password from the user information. An apostrophe
in a URI password survives tokenization. Form and query fields have separate
value spans, so redacting `user=alice&password=Winter.River47&mode=read`
preserves both neighboring fields. Offsets refer to the original spelling,
including percent escapes in a query value.

| Detector | Evidence |
|---|---|
| Declarative rule | A pattern over text, a complete field value, or a URL scheme. A validator can then check the value. |
| Generic assignment | A credential field name and a literal value. |
| Entropy | A complete base64-alphabet run with sufficient variation. |
| Explicit Python rule | Source offsets returned by the caller's detector. |

Keyword-gated rules use the field name when a match belongs to an assignment.
A free-text match can use up to 60 preceding characters on the same line,
bounded by the previous field. Validators can normalize a value internally.
For example, a grouped IBAN is checked without its spaces while its finding
covers the original groups and spaces.

The field reader recognizes common scalar syntax. Full language evaluation,
multiline assignment parsing and decoding nested string literals are outside
its scope. Free-text patterns still scan the original source.

### 2. Disabled-rule filtering

Rules switched off in `.oneleaks.yaml` are removed next, through
`disabled_rules` or `pii: {<type>: false}`.

This runs early on purpose, so a disabled rule never competes for a span in
stage 4.

### 3. Suppression

Inline `# oneleaks: allow` comments are applied here, optionally scoped to one
rule ID.

!!! warning "This stage must run before overlap resolution"

    It used to run after, and that was a real bug. Take this line:

    ```python
    api_key = "AKIAABCDEFGHIJKLMNOP"  # oneleaks: allow aws-access-key-id
    ```

    Two rules match that span. `aws-access-key-id` has priority 100 and the
    generic-assignment rule has 50. Overlap resolution keeps only the winner.

    Suppressing after resolution meant the generic-assignment candidate was
    already gone. Removing the winner then left nothing, so a comment scoped to
    one rule silently suppressed the whole line.

    Suppressing first leaves the generic rule in the pool, free to win the span
    and still be reported.

### 4. Overlap resolution

One value often matches several rules. An OpenAI key is both
`openai-api-key`-shaped and high-entropy.

A generic assignment or a built-in or custom rule covering a complete field
can identify the entire literal as sensitive. A strictly contained match
contributes its configured severity to that field. A custom rule selecting a
smaller capture group supplies evidence only for that group's span.
For example, a card number embedded in a longer password raises the
password finding to high severity. Disabling the assignment rule leaves the
card candidate eligible on its own.

Equal spans and remaining overlaps compete by priority, then by span length,
source offset and rule ID. Each accepted finding has disjoint source offsets.
For a provider token that fills a password field exactly, the provider rule
wins and supplies the placeholder type.

| Tier | Priority | Examples |
|---|---|---|
| Structural anchor | 110 | PEM, JWT, connection string |
| Provider-specific | 90 to 100 | AWS, GitHub, OpenAI |
| Keyword-anchored generic | 70 | Datadog, Azure |
| Generic assignment | 50 | `password = ...` |
| Entropy only | 10 | high-entropy string |

Structural anchors outrank provider patterns for a concrete reason. A
connection-string password can look like an email's `local@domain` shape. The
more structurally specific match should win regardless of span length.

This is also the stage that requires secrets and PII to stay in one pool.
Splitting them into separate pipelines would let both claim the same span.

### 5. Finding construction

Each surviving candidate becomes a `Finding` carrying line and column, a masked
`preview`, and a `fingerprint`.

Previews are type-specific. Email becomes `a***@example.com`, and a private key
becomes `<PRIVATE_KEY>`.

**A `Finding` never holds the raw value.**

??? note "Why every entry point shares one function"

    Config filtering runs through a single shared function,
    `scan_text_with_config()`, used identically by `scan()`, all three
    `git.scan_*()` functions, and `sanitize()`.

    Each of those once applied config itself, and each shipped with a different
    piece missing. Both `git.py` and `sanitize()` went out without
    `allow.paths` support at some point.

    One shared function means that class of bug cannot reappear at a fourth
    call site.

## Fingerprinting

A fingerprint identifies a value without storing it:

```text
HMAC-SHA256(key, rule_id + ":" + normalized_value)
```

The result is truncated and prefixed by category: `sec_`, `pii_`, `sen_`, or
`fnd_` for a custom Python rule with a non-standard category.

The key is picked in this order:

1. An explicit key passed by the caller
2. The `ONELEAKS_FINGERPRINT_KEY` environment variable
3. A random 32-byte key, generated once per process

!!! info "Why HMAC instead of a plain hash"

    It matters most for PII, because PII values are often low-entropy.

    There are only about 10 billion possible SSNs. That makes `sha256(ssn)`
    reversible: an attacker hashes all of them once and builds a lookup table.

    A secret key defeats that, as long as the key never travels alongside the
    fingerprints it produced. The same risk applies to
    [mapping files](../guides/sanitization.md#the-mapping-file-is-a-vault-not-a-log).

## Sanitization

`sanitize()` reuses `scan()`'s findings. It is not a second detection system.

**1. Assign placeholders.** Each finding gets `<TYPE_N>`, where `TYPE` is its
type uppercased and `N` counts up per type.

Before assigning a new number, oneleaks checks the finding's fingerprint against
ones already seen. A repeated value reuses its placeholder.

That is why `alice@example.com` appearing three times becomes `<EMAIL_1>` all
three times, rather than `<EMAIL_1>`, `<EMAIL_2>`, `<EMAIL_3>`. Passing
`seed_mapping` extends that across separate calls.

**2. Assemble the output in source order.** Append the text between the previous
finding and the current one, then append its placeholder. After the last
finding, append the remaining source and join the parts once. Every offset
continues to refer to the original input.

**3. Build the mapping, only if asked.** With `reveal=True`, each placeholder
records a `MappingEntry(value, rule_id, fingerprint)`. Otherwise this step
is skipped and `result.mapping` stays `None`.

This is the one deliberate exception to "never return raw values by default". See [Sanitization](../guides/sanitization.md) for how to handle that mapping
safely.

### Reversing it

`desanitize()` visits each placeholder in the supplied text once. A restored
value can itself contain placeholder-shaped text and is copied verbatim.

Unmatched placeholders are left alone rather than raising, in both directions.
Sanitized text often passes through an LLM before coming back, and the model may
not echo every placeholder verbatim.

## Git history scanning

`git.scan_history()` finds secrets that were committed and later removed.
Scanning current content can never do that.

Rescanning every file at every commit would work, but it is wasteful. A file
touched 50 times would be read 50 times in full.

Instead `commit_diff_hunks()` parses `git diff --unified=0` per commit and
keeps only the added lines, grouped by hunk. Each hunk's added lines are joined
into one blob and run through the normal pipeline.

!!! important "Joining a hunk into one blob is correctness, not optimization"

    Scanning added lines one at a time would break multi-line formats.

    A PEM private key's `-----BEGIN-----` and `-----END-----` markers sit many
    lines apart. Scanned as isolated strings, the two markers never appear in
    the same text, so the regex can never match across them.

    Joining preserves that adjacency while still only scanning what the commit
    actually introduced.

Line numbers are then translated from hunk-relative back to file-relative using
the hunk header, and stamped with the commit SHA that introduced them
(`Finding.commit`).

## Measuring throughput

Run `make bench` on the target Python version to time text, directory and Git change scans. History cost depends on the commits and added hunks selected.
Use `--since` or `--max-commits` to bound a history scan.

## See also

- [Concepts](concepts.md), for the reasoning behind these choices
- [Sanitization](../guides/sanitization.md), for putting values back later
- [Custom Rules](../guides/rules.md), for the rule format and priorities
- [CLI Reference](../guides/cli.md#git-history-scanning), for the `--history` options

The [repository layout](../reference/repository-layout.md) describes every module in the pipeline.
