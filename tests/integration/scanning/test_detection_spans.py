"""The public scan and sanitizer must agree on the complete source interval."""

import re

import pytest

import oneleaks


@pytest.mark.parametrize(
    ("template", "value", "kind"),
    [
        ('{"password":"%s"}', "amber dune (947)", "generic_credential"),
        ("secret: '%s'", "shhhh, very secret", "generic_credential"),
        ("DB_PASSWORD=%s", "Garden-947!", "generic_credential"),
        ("password=%s", "abc{qwerty}", "generic_credential"),
        ('dbPassword = "%s"', "Blue!alice@example.org!72", "generic_credential"),
        ('{"dbPassword":"%s"}', r"Garden\"947!", "generic_credential"),
        ('message = "Contact %s today"', "alice@example.org", "email"),
        ("To:%s", "alice.smith@example.org", "email"),
        ("To:%s", "+alerts@example.org", "email"),
        ("address [%s]:443", "2606:4700:4700::1111", "ipv6"),
        ("address %s", "2606::1", "ipv6"),
        ("account %s.", "GB82 WEST 1234 5698 7654 32", "iban"),
        ("call %s", "+12025550100", "phone"),
        ("token %s.", "glpat-" + "a" * 19 + "-", "gitlab_pat"),
        ('{"aws_secret_access_key":"%s"}', "a" * 39 + "/", "aws_secret_access_key"),
    ],
)
def test_exact_span(template, value, kind):
    text = template % value
    start = template.index("%s")
    (finding,) = oneleaks.scan(text).findings
    assert (finding.start, finding.end) == (start, start + len(value))
    assert oneleaks.sanitize(text).text == template % f"<{kind.upper()}_1>"


@pytest.mark.parametrize(
    "text",
    [
        "password=${DB_PASSWORD}",
        "prefix-glpat-" + "a" * 20,
        "token = settings.API_TOKEN",
        "token = secret_store[KEY]",
        'token = "${{ secrets.API_TOKEN }}"',
        "https://docs.example.org:8443/team/@alice",
        "datadog_enabled=true commit=" + "abcdef12" * 4,
    ],
)
def test_clean_neighboring_syntax(text):
    assert oneleaks.scan(text).safe


def test_adjacent_urls():
    template = '["postgres://dev:%s@host/db","postgres://dev:%s@host/db"]'
    assert oneleaks.sanitize(template % ("Mint-94!", "Fern-38!")).text == template % (
        "<CONNECTION_STRING_CREDENTIAL_1>",
        "<CONNECTION_STRING_CREDENTIAL_2>",
    )


def test_nested_evidence_and_scoped_suppression():
    value = "Blue!4111111111111111!72"
    text = f'password = "{value}"'
    (field,) = oneleaks.scan(text).findings
    assert (field.rule_id, field.severity) == ("generic-secret", "high")
    assert oneleaks.sanitize(text).text == 'password = "<GENERIC_CREDENTIAL_1>"'
    kept = text + " # oneleaks: allow generic-secret"
    assert oneleaks.sanitize(kept).text == kept.replace("4111111111111111", "<CREDIT_CARD_1>")


def test_entropy_redacts_the_tail_of_a_long_run():
    value = "kX9mQ2vR7pL4wZ8bN1cT6dJ5hF3sA0gY" * 4
    assert oneleaks.sanitize(f"({value})").text == "(<HIGH_ENTROPY_STRING_1>)"


@pytest.mark.parametrize(
    "template",
    [
        "user=alice&password=%s",
        "password=%s&mode=read",
        "https://service.invalid/login?user=alice&password=%s#help",
        'target="https://service.invalid/login?password=%s&mode=read"',
        "password='%s'",
        "DB_PASSWORD=%s",
    ],
)
def test_form_and_assignment_value_boundaries(template):
    value = "$Winter947" if "'" in template else "Winter.River47"
    assert oneleaks.sanitize(template % value).text == template % "<GENERIC_CREDENTIAL_1>"


def test_password_redaction_preserves_identical_search_term():
    value = "Winter.River47"
    prefix = f"q={value}&password="
    text = f"{prefix}{value}&mode=read"

    (finding,) = oneleaks.scan(text).findings
    assert (finding.start, finding.end) == (len(prefix), len(prefix) + len(value))
    assert oneleaks.sanitize(text).text == f"{prefix}<GENERIC_CREDENTIAL_1>&mode=read"


@pytest.mark.parametrize("template", ["%s", 'db="%s"', '"%s"'])
def test_apostrophe_in_uri_userinfo(template):
    url = "postgres://svc:Apricot'947!@localhost/db"
    result = oneleaks.sanitize(template % url)
    assert result.text == template % url.replace("Apricot'947!", "<CONNECTION_STRING_CREDENTIAL_1>")


def test_reference_syntax_depends_on_file_type(tmp_path):
    for name, expected in [
        (".env", "DB_PASSWORD=<GENERIC_CREDENTIAL_1>"),
        ("service.env", "DB_PASSWORD=<GENERIC_CREDENTIAL_1>"),
        ("settings.py", "DB_PASSWORD=settings.API_TOKEN"),
    ]:
        path = tmp_path / name
        path.write_text("DB_PASSWORD=settings.API_TOKEN")
        assert oneleaks.sanitize(path).text == expected


@pytest.mark.parametrize(
    "overrides, expected",
    [
        ({"credit-card": "critical"}, "critical"),
        ({"credit-card": "low"}, "medium"),
        ({"generic-secret": "low"}, "high"),
    ],
)
def test_nested_severity_uses_configured_evidence(overrides, expected):
    text = 'password="Blue!4111111111111111!72"'
    cfg = oneleaks.Config(severity_overrides=overrides)
    (finding,) = oneleaks.scan(text, config=cfg).findings
    assert (finding.rule_id, finding.severity) == ("generic-secret", expected)


def test_custom_whole_field_protects_nested_evidence():
    rule = oneleaks.Rule(
        id="tenant-code",
        category="sensitive",
        type="tenant_code",
        severity="high",
        scope="field_value",
        keywords=("tenant_code",),
        pattern=re.compile(".+"),
        priority=80,
    )
    text = 'tenant_code="Blue!alice@example.org!72"'
    assert oneleaks.sanitize(text, rules=[rule]).text == 'tenant_code="<TENANT_CODE_1>"'
    suppressed = text + " # oneleaks: allow tenant-code"
    assert oneleaks.sanitize(suppressed, rules=[rule]).text == suppressed.replace(
        "alice@example.org", "<EMAIL_1>"
    )


def test_structured_pii_with_labels_and_units():
    # Build two synthetic Belgian IBANs from BBANs and their check digits.
    def grouped(bban):
        check = 98 - int(bban + "111400") % 97
        value = f"BE{check:02d}{bban}"
        return " ".join(value[i : i + 4] for i in range(0, len(value), 4))

    left, right = grouped("123400005678"), grouped("456700001234")
    text = f"ip:2606::1 accounts {left} {right} USD"
    assert oneleaks.sanitize(text).text == "ip:<IPV6_1> accounts <IBAN_1> <IBAN_2> USD"


def test_form_keeps_encoding_and_neighbors():
    text = 'url="https://service.invalid/?user=one&db%50assword=a%26b%3Dc&role=reader#help"'
    assert oneleaks.sanitize(text).text == text.replace("a%26b%3Dc", "<GENERIC_CREDENTIAL_1>")


def test_nested_url_keeps_outer_sensitive_field():
    text = 'password="https://service.invalid/?token=Mint-947!&mode=read"'
    assert oneleaks.sanitize(text).text == 'password="<GENERIC_CREDENTIAL_1>"'


def test_literal_dollar_in_data_file(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text('{"password":"$Winter947"}')
    assert oneleaks.sanitize(path).text == '{"password":"<GENERIC_CREDENTIAL_1>"}'


def test_ipv6_first_hextet_is_part_of_the_address():
    assert oneleaks.scan("fd00:2606::1").safe
    assert oneleaks.sanitize("ip:2606:4700::1").text == "ip:<IPV6_1>"
