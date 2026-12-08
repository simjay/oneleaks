"""Candidate generation: regex rules, generic sensitive-assignment detection, entropy."""

from __future__ import annotations

import math
import re
from collections.abc import Iterator

from oneleaks.detection.context import SourceContext
from oneleaks.detection.validators import iban_source_length
from oneleaks.models import Rule, RuleMatch


def regex_candidates(text: str, rule: Rule, context: SourceContext) -> list[RuleMatch]:
    """Locate complete values using a declarative rule.

    Args:
        text: Original source used for finding offsets.
        rule: Pattern, scope and optional keyword requirements.
        context: Field and URI boundaries shared by all rules in this scan.

    Returns:
        Source spans before structural validation and overlap resolution.
    """
    if rule.pattern is None:
        return []
    if rule.scope == "url_scheme":
        return [
            span
            for scheme, span in context.url_passwords
            if rule.pattern.fullmatch(scheme)
            and (not rule.keywords or context.has_keyword(text, span.start, rule.keywords))
        ]
    found: Iterator[tuple[int, re.Match[str] | None]]
    if rule.scope == "field_value":
        found = ((f.start, rule.pattern.fullmatch(text[f.start : f.end])) for f in context.fields)
    else:
        found = ((0, m) for m in rule.pattern.finditer(text))

    matches: list[RuleMatch] = []
    for offset, m in found:
        if m is None:
            continue
        if rule.keywords and not context.has_keyword(text, offset + m.start(), rule.keywords):
            continue
        start, end = m.span("value") if "value" in rule.pattern.groupindex else m.span()
        if start < 0:
            continue
        start += offset
        end += offset
        # The @ between URI userinfo and host belongs to the URL.
        if rule.scope == "mailbox" and text.find("@", start, end) in context.userinfo_delimiters:
            continue
        if rule.validator == "iban" and rule.scope == "text":
            end = start + iban_source_length(text[start:end])
        matches.append(RuleMatch(start, end))
    return matches


# --- Generic sensitive-assignment detection -------------------------------------------------

# Match complete suffix components: dbPassword and DB_PASSWORD share "password".
_SECRET_SUFFIXES = (
    " password",
    " passwd",
    " secret",
    " api key",
    " apikey",
    " token",
    " private key",
    " credential",
    " secret key",
    " secret access key",
)

_PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change_me",
    "your-secret-here",
    "xxx",
    "xxxx",
    "true",
    "false",
    "null",
    "none",
    "todo",
    "fixme",
    "redacted",
    "password",
    "secret",
    "<password>",
    "<secret>",
    "example",
    "test",
    "read",
    "write",
    # `http://user:pass@host` is how every proxy tutorial is written.
    "pass",
    "user",
    "username",
}

_VARIABLE = re.compile(r"\$(?:\w+|\{[^{}]+\}|\{\{[^{}]+\}\})")
_MEMBER = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*|\[[^\]\n]+\])+")


def generic_assignment_candidates(
    text: str, min_length: int = 4, *, context: SourceContext | None = None
) -> list[RuleMatch]:
    """Find literal values assigned to a credential field.

    Args:
        text: Original source, including quotes and escape sequences.
        min_length: Minimum literal length in source characters.
        context: Precomputed field boundaries when called from a scan.

    Returns:
        Complete source spans for literal credentials. File syntax, quote
        style and form boundaries determine which expressions denote references.
    """
    context = context or SourceContext(text)
    matches = []
    for field in context.fields:
        if not (" " + field.name).endswith(_SECRET_SUFFIXES):
            continue
        value = text[field.start : field.end]
        if len(value) < min_length or value.strip().lower() in _PLACEHOLDER_VALUES:
            continue
        if not field.form:
            if field.quote != "'" and not context.literal_strings and _VARIABLE.fullmatch(value):
                continue
            if not field.quote and not context.environment:
                if value.isalpha() or any(ch in value for ch in "()<>|"):
                    continue
                # With no language hint, indexing and module.CONSTANT provide
                # stronger evidence of code than a dot in an ordinary passphrase.
                if _MEMBER.fullmatch(value) and (
                    context.python
                    or "[" in value
                    or (value[0].islower() and value.rsplit(".", 1)[-1].isupper())
                ):
                    continue
        matches.append(RuleMatch(field.start, field.end))
    return matches


# --- Placeholder credentials ------------------------------------------------------------------

# Words that only ever turn up in examples. The clearest case is AWS's own
# documentation key, AKIAIOSFODNN7EXAMPLE, which is copied into thousands of
# tutorials and config files.
#
# Only self-labelling markers. Heuristics like "a long run of one repeated
# character" look safe but are not forbidden in a real token, and suppressing a
# live credential is far worse than reporting a sample.
_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "yourkey",
    "your_key",
    "your-key",
    "randomstring",
    "insert_",
)


def is_placeholder_credential(value: str, *, password: bool = False) -> bool:
    """Whether a well-formed credential is labelling itself as a sample.

    Shape alone cannot tell a real key from the one in a vendor's quickstart,
    so a provider rule matches both. Applied to secret rules only: an email
    address in documentation is still an address the caller asked to redact.
    """
    lowered = value.strip().lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    return not password and any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


# --- Entropy detection -----------------------------------------------------------------------

_BASE64_START = re.compile(r"[A-Za-z0-9+/_-]{20,100}")
_BASE64_TAIL = re.compile(r"[A-Za-z0-9+/_-]{1,100}")


def _base64_spans(text: str) -> Iterator[RuleMatch]:
    """Read a whole alphabet run in bounded chunks so its tail stays in the finding."""
    pos = 0
    while first := _BASE64_START.search(text, pos):
        end = first.end()
        while tail := _BASE64_TAIL.match(text, end):
            end = tail.end()
        if text.startswith("=", end):
            end += 1
            if text.startswith("=", end):
                end += 1
        yield RuleMatch(first.start(), end)
        pos = end


# `/` is in the base64 alphabet, so a URL path reads as one long candidate.
# Those score inside the range real tokens occupy, so no threshold separates
# them and the shape has to: path segments are lowercase words, random base64
# segments are not.
#
# Lowercase-only is deliberate. Allowing mixed case suppresses roughly 1% of
# real base64 tokens; lowercase-only costs about 1 in 8000.
_LOWERCASE_WORD_RE = re.compile(r"^[a-z][a-z-]+$")


def _looks_like_a_web_link(candidate: str) -> bool:
    if candidate.count("/") < 2:
        return False
    return sum(1 for seg in candidate.split("/") if _LOWERCASE_WORD_RE.match(seg)) >= 2


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

DEFAULT_ENTROPY_THRESHOLD = 4.3
DEFAULT_MIN_LENGTH = 20


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def entropy_candidates(
    text: str,
    threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    min_length: int = DEFAULT_MIN_LENGTH,
) -> list[RuleMatch]:
    """Only considers base64-alphabet candidates. Pure-hex runs (git hashes,
    checksums) and anything shaped like a UUID are excluded by their own checks
    rather than relying on entropy, since entropy alone can't distinguish
    structured-but-random-looking data from a real secret. See
    docs/advanced/concepts.md for why token-efficiency scoring (BPE, as used by
    Betterleaks) isn't used here instead.
    """
    matches: list[RuleMatch] = []
    for span in _base64_spans(text):
        candidate = text[span.start : span.end]
        if len(candidate) < min_length:
            continue
        if all(c in "0123456789abcdefABCDEF" for c in candidate):
            continue  # pure hex: indistinguishable from a git hash/commit ID by entropy alone
        if _UUID_RE.match(candidate):
            continue
        if _looks_like_a_web_link(candidate):
            continue
        if len(set(candidate)) <= 2:
            continue  # trivially repetitive
        if shannon_entropy(candidate) < threshold:
            continue
        matches.append(span)
    return matches
