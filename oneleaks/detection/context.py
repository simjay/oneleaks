"""Source boundaries shared by detectors. All offsets index the original text."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from operator import attrgetter
from pathlib import Path
from urllib.parse import unquote_plus

from oneleaks.models import RuleMatch

_FIELD = re.compile(
    r"""(?<![\w-])(?P<quote>["']?)(?P<key>[a-zA-Z_][\w-]*)(?P=quote)"""
    r"[ \t]*(?P<separator>[:=])[ \t]*"
)
_SCALAR = re.compile(
    r""""(?P<double>(?:\\[^\n]|[^"\\\n])*)"|'(?P<single>(?:\\[^\n]|[^'\\\n])*)'|"""
    r"""(?P<bare>(?!//|[\[{])(?:[^\s"'\[\]{},;]|\{[^{}\s]*\}|\[[^\[\]\s]*\])+)"""
)
_SCHEME = re.compile(r"(?<![A-Za-z0-9.+-])([A-Za-z][A-Za-z0-9.+-]*)://")
# An apostrophe is legal URI user information. The outer string supplies its own limit.
_URI_PARTS = re.compile(
    r"""(?P<authority>[^/?#\s"<>`]*)(?:/[^?#\s"<>`]*)?(?:\?(?P<query>[^#\s"<>`]*))?"""
    r"""(?:\#[^\s"<>`]*)?"""
)
_NEXT_PAIR = re.compile(r"&(?=[\w.%+-]+=)")
_QUERY_PAIR = re.compile(r"(?:^|&)([^&=]+)=([^&]*)")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def words(name: str) -> str:
    """Normalize a field or keyword to space-separated, lowercase identifier components."""
    return " ".join(re.findall(r"[a-z0-9]+", _CAMEL.sub(" ", name).lower()))


@dataclass(frozen=True)
class Field:
    """Normalized assignment name and half-open offsets into the original source."""

    name: str
    key_start: int
    start: int
    end: int
    quote: str = ""
    form: bool = False


def _fields(text: str, *, infer_form: bool) -> list[Field]:
    fields = []
    # Index pair boundaries once. Re-reading the rest of a long form for
    # every value would make form parsing quadratic.
    separators = [m.start() for m in _NEXT_PAIR.finditer(text)] if infer_form else []
    pos = 0
    while match := _FIELD.search(text, pos):
        pos = match.end()
        limit = len(text)
        form = False
        if (
            separators
            and match["separator"] == "="
            and text[pos : pos + 1] not in ('"', "'")
            and not _SCHEME.match(text, pos)
        ):
            index = bisect_left(separators, pos)
            if index < len(separators):
                limit = separators[index]
            form = match.start() > 0 and text[match.start() - 1] == "&"
        scalar = _SCALAR.match(text, pos, limit)
        if scalar is None:
            continue
        group = scalar.lastgroup
        assert group is not None
        start, end = scalar.span(group)
        quote = text[pos] if group != "bare" else ""
        fields.append(
            Field(
                words(match["key"]),
                match.start(),
                start,
                end,
                quote,
                form or end == limit < len(text),
            )
        )
        pos = scalar.end()
    return fields


class SourceContext:
    """Recognize single-line scalar assignments and URI authorities once per scan.

    Args:
        text: Original source. Spans include escapes and exclude surrounding quotes.
        path: Optional filename for distinguishing environment files from source code.
    """

    def __init__(self, text: str, path: str | None = None) -> None:
        name = Path(path or "").name.lower()
        self.environment = (
            name == ".env"
            or name.startswith(".env.")
            or name.endswith((".env", ".sh", ".bash", ".zsh"))
        )
        self.python = name.endswith((".py", ".pyi"))
        self.literal_strings = self.python or name.endswith((".json", ".toml"))
        self.fields = _fields(text, infer_form=not self.environment)
        self.url_passwords: list[tuple[str, RuleMatch]] = []
        self.userinfo_delimiters: set[int] = set()
        if "://" in text:
            self._read_urls(text)

    def _read_urls(self, text: str) -> None:
        """Read URI components inside their enclosing text and retain encoded source offsets."""
        schemes = list(_SCHEME.finditer(text))
        urls: list[tuple[int, int]] = []
        parameters = []
        for index, scheme in enumerate(schemes):
            limit = schemes[index + 1].start() if index + 1 < len(schemes) else len(text)
            owner = bisect_right(self.fields, scheme.start(), key=attrgetter("start")) - 1
            if owner >= 0 and self.fields[owner].quote and scheme.start() < self.fields[owner].end:
                limit = min(limit, self.fields[owner].end)
            elif scheme.start() and text[scheme.start() - 1] == "'":
                close = text.find("'", scheme.end(), limit)
                if close >= 0:
                    limit = close
            parts = _URI_PARTS.match(text, scheme.end(), limit)
            assert parts is not None  # Empty authority is legal to tokenize.
            urls.append((scheme.start(), parts.end()))
            userinfo, at, host = parts["authority"].rpartition("@")
            if at and host:
                start = parts.start("authority")
                end = start + len(userinfo)
                self.userinfo_delimiters.add(end)
                colon = userinfo.find(":")
                if 0 <= colon < len(userinfo) - 1:
                    self.url_passwords.append(
                        (scheme[1].lower(), RuleMatch(start + colon + 1, end))
                    )

            if query := parts["query"]:
                offset = parts.start("query")
                for pair in _QUERY_PAIR.finditer(query):
                    parameters.append(
                        Field(
                            words(unquote_plus(pair[1])),
                            offset + pair.start(1),
                            offset + pair.start(2),
                            offset + pair.end(2),
                            form=True,
                        )
                    )

        # A URI can occur inside a larger assigned literal. Keep that outer
        # field, but use URI grammar for everything beginning inside the URI.
        preserved = []
        for field in self.fields:
            index = bisect_right(urls, (field.key_start, len(text) + 1)) - 1
            if index < 0 or field.key_start >= urls[index][1]:
                preserved.append(field)
        self.fields = sorted(preserved + parameters, key=attrgetter("key_start"))

    def has_keyword(self, text: str, start: int, keywords: tuple[str, ...]) -> bool:
        """Check the owning field, or look back within the current free-text phrase.

        Args:
            text: The source used to build this context.
            start: Start of the candidate in source characters.
            keywords: Rule keywords, including multiword labels.

        Returns:
            Whether a keyword belongs to this field or precedes an unstructured match.
        """
        index = bisect_right(self.fields, start, key=attrgetter("key_start")) - 1
        lower = max(0, start - 60, text.rfind("\n", max(0, start - 60), start) + 1)
        if index >= 0:
            field = self.fields[index]
            if field.start <= start < field.end:
                # A label can contain spaces, e.g. "routing number: ...".
                previous_end = self.fields[index - 1].end if index else 0
                prefix = text[max(lower, previous_end) : field.key_start]
                label = words(prefix + " " + field.name)
                for keyword in keywords:
                    term = words(keyword)
                    if f" {term} " in f" {field.name} ":
                        return True
                    if " " in term and (" " + label).endswith(" " + term):
                        return True
                return False
            lower = max(lower, field.end)
        window = text[lower:start].lower()
        return any(kw.lower() in window for kw in keywords)
