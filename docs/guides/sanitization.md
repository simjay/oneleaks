# Sanitization

`sanitize()` reuses whatever `scan()` found, so it redacts secrets and PII in
the same call. There is no second detector to keep in step, and
no separate pass for each kind.

## Typed, numbered placeholders

```python
text = "Email alice@example.com using key sk-proj-" + "x" * 20 + ". Contact alice@example.com again."

print(oneleaks.sanitize(text).text)
```

```text
Email <EMAIL_1> using key <OPENAI_API_KEY_1>. Contact <EMAIL_1> again.
```

One call, two kinds: the key is a secret, the address is PII, and both
are redacted together.

Two more things are happening:

- **Repeated values reuse one placeholder.** Both mentions of `alice@example.com` become `<EMAIL_1>`, so the text still reads coherently.
- **Distinct values get distinct numbers.** A second address would be `<EMAIL_2>`.

## Reversible sanitization

`sanitize()` replaces detected values and leaves unmatched text as supplied. Pass `reveal=True` to keep a mapping for restoration:

```python
result = oneleaks.sanitize(text, reveal=True)

result.mapping
# {"<EMAIL_1>": MappingEntry(value="alice@example.com", rule_id="email", ...)}

restored = oneleaks.desanitize(result.text, result.mapping)
assert restored == text
```

`result.mapping` defaults to `None`.

### Keeping mappings in the host

Have the application receive the original tool output and sanitize it before constructing the model request. In this example, `send_messages` is the model client. Only the sanitized text enters its transcript.

```python
import oneleaks

--8<-- "tests/integration/output/test_sanitizer.py:host-transcript"
```

Keep the returned mapping in the host and restore values locally when an authorized action requires them. Omit `reveal=True` when restoration is unnecessary.

### Consistency across multiple calls

For an agent making many tool calls in one session, `seed_mapping` carries numbering and reuse across calls:

```python
r1 = oneleaks.sanitize(tool_output_1, reveal=True)
r2 = oneleaks.sanitize(tool_output_2, reveal=True, seed_mapping=r1.mapping)
```

A value appearing in both outputs now reuses the same placeholder.

## The mapping file is a vault, not a log

!!! danger "Treat an exported mapping exactly like the original secrets"

    Writing a mapping to disk with `oneleaks sanitize --map mapping.json` produces **tokenization**, not redaction. It is reversible by design.

    A leaked mapping file is as bad as a leaked secret, because it undoes the whole protection.

    The CLI writes it with `0600` permissions and a stderr warning. **Never commit it.**

## Algorithm notes

- The sanitizer copies untouched source slices and inserts placeholders in source order, then joins the pieces once.
- Overlapping findings are resolved *before* replacement. See [overlap resolution](../advanced/architecture.md#4-overlap-resolution).
- `desanitize()` restores each mapped token in the supplied text once, preserving any literal tokens inside a restored value. Placeholders missing from the input, or placeholder-shaped tokens missing from the mapping, are left alone rather than raising. Sanitized text often round-trips through a model that will not echo every placeholder verbatim.
