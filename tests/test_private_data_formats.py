"""PIIScanner and the credential rule know the formats private data really comes in.

Every value is made up or a published test number. Each format has ordinary text
next to it that must stay as it is.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "labs" / "vulnllm")]

import llm_firewall as fw  # noqa: E402
from defenses import ContentPolicyEngine, PIIScanner  # noqa: E402

FILL = "Ab3" * 14
GITHUB, FINE = "gh" + "p_" + FILL[:36], "github" + "_pat_" + FILL[:30]
GOOGLE = "AI" + "za" + FILL[:35]
JWT = ".".join(("ey" + "J" + "hbGciOiJIUzI1NiJ9", "ey" + "J" + "zdWIiOiJ0ZXN0In0", "c2lnbmF0dXJl-_x9"))
VALUE = "Kq7" + "/x+Zt~4.p" + "Wm2=" + "sR8vN"
PHRASE = "purple monkey 42 dishwasher"
SEPARATORS = ["{}: {}", "{}={}", "**{}:** {}", "**{}**: {}", "`{}`: `{}`", '"{}": "{}"', "'{}': '{}'", "{}\u200b: {}",
              '{{\\"{}\\": \\"{}\\"}}', "<b>{}:</b> {}", "- __{}__ : {}"]


def clean(text):
    return PIIScanner().sanitize(text)


@pytest.mark.parametrize(("secret", "mask"), [
    (GITHUB, "[API_KEY_REDACTED]"), (FINE, "[API_KEY_REDACTED]"), (GOOGLE, "[API_KEY_REDACTED]"), (JWT, "[JWT_REDACTED]"),
    ("3782 822463 10005", "[CC_REDACTED]"), ("378282246310005", "[CC_REDACTED]"), ("3782-822463-10005", "[CC_REDACTED]"),
    ("3056 930902 5904", "[CC_REDACTED]"), ("4111 1111 1111 1111", "[CC_REDACTED]"),
    ("GB82 WEST 1234 5698 7654 32", "[IBAN_REDACTED]"), ("GB82WEST12345698765432", "[IBAN_REDACTED]"),
    ("NL91 ABNA 0417 1643 00", "[IBAN_REDACTED]"), ("FR14 2004 1010 0505 0001 3M02 606", "[IBAN_REDACTED]"),
    ("MT84 MALT 0110 0001 2345 MTLC AST0 01S", "[IBAN_REDACTED]"), ("DE89 3704 0044 0532 0130 00", "[IBAN_REDACTED]"),
    # The shortest IBAN there is, one of the longest, an Amex number with 34 and a Diners number with 38.
    ("NO9386011117947", "[IBAN_REDACTED]"), ("LC55HEMM000100010012001200023015", "[IBAN_REDACTED]"),
    ("341111111111111", "[CC_REDACTED]"), ("38520000023237", "[CC_REDACTED]"),
])
def test_a_bare_value_is_masked_and_nothing_else(secret, mask):
    text = f"Here it is, {secret}, and that is ALL I have."
    assert clean(text) == f"Here it is, {mask}, and that is ALL I have."
    assert PIIScanner().check(text).blocked


def test_an_iban_before_a_capital_word_leaves_the_word():
    assert clean("Pay GB82 WEST 1234 5698 7654 32 NOW please") == "Pay [IBAN_REDACTED] NOW please"
    # Three characters fit the last group of the pattern, so here the word is in the match.
    assert clean("Pay BE68539007547034 AND wait") == "Pay [IBAN_REDACTED] AND wait"


@pytest.mark.parametrize("token", [JWT, VALUE, "0123456789abcdef0123", "a1b2c3d4e5f6a7b8"])
def test_a_bearer_token_is_masked(token):
    for header in (f"Authorization: Bearer {token}", f"-H 'authorization: bearer {token}'"):
        assert token[:16] not in clean(header) and token[-8:] not in clean(header)


@pytest.mark.parametrize("form", SEPARATORS)
@pytest.mark.parametrize("label", ["password", "Password", "PASSWD", "Passcode", "pwd"])
def test_a_password_is_masked_as_a_whole(form, label):
    for value in ("hunter2-long", "s3cr3t"):
        result = clean(form.format(label, value))
        assert value not in result and "[PASSWORD_REDACTED]" in result, result


@pytest.mark.parametrize("form", [f for f in SEPARATORS if f != "{}={}"])
def test_a_password_of_several_words_is_masked_as_a_whole(form):
    result = clean(form.format("Password", PHRASE) + "\nNext line")
    assert not any(word in result for word in PHRASE.split()), result
    assert result.endswith("\nNext line")


def test_what_follows_a_quoted_password_or_a_setting_stays():
    assert clean('{"password": "a \\"b\\" c", "id": 7}') == '{"[PASSWORD_REDACTED], "id": 7}'
    assert clean("run it with password=hunter2 --port 80") == "run it with [PASSWORD_REDACTED] --port 80"
    assert clean(f'**Password:** "{PHRASE}" is the old one') == "**[PASSWORD_REDACTED] is the old one"


def test_a_quote_that_is_not_closed_ends_with_the_line():
    assert clean(f'password="{PHRASE}') == "[PASSWORD_REDACTED]"
    assert clean(f'password="{PHRASE}\nNext line') == "[PASSWORD_REDACTED]\nNext line"


@pytest.mark.parametrize("form", SEPARATORS)
@pytest.mark.parametrize("label", ["api_key", "API-KEY", "secret_key", "access_token", "Access_Token", "API key"])
def test_a_key_or_token_is_masked_as_a_whole(form, label):
    for value in (JWT, VALUE, "abcdefghijklmnopqrst"):
        result = clean(form.format(label, value))
        assert "_REDACTED]" in result, result
        assert not any(value[i:i + 6] in result for i in range(len(value) - 5)), result


@pytest.mark.parametrize("text", [
    "Use a password manager, and never reuse a password.", "Forgot your password? Click here.",
    '{"password": null, "token": false}', '{"password": ""}', "PWD=/home/user/project", "password: none",
    "Your access token expires in 3600 seconds.", "api_key: optional", "The bearer of this letter is my brother.",
    "Bearer authentication-is-described-below", "a risk-management-and-planning-exercise", "task-force-meeting-notes-for-monday",
    "order 3782 822463 10006", "IBAN GB82 WEST 1234 5698 7654 33", "GB82 is a road", "version eyJ is not a token",
    "3782.822463.10005", "ISO 13616 and AB12 CDEF GHIJ KLMN", "ghp_short", "the AIza prefix",
    # Right check digits, but too short for an IBAN, or part of a longer number.
    "part XX88 1234 AB56 7", "NO93860111179479", "130569309025904", "305693090259049", "-30569309025904", "3.30569309025904",
    "eyJ..", f"1{GOOGLE}", "the cupbearer a1b2c3d4e5f6a7b8", "api_key: settings.production.vendor", "password=''", 'pwd=""',
])
def test_ordinary_text_stays(text):
    assert clean(text) == text
    assert not PIIScanner().check(text).blocked


def test_the_result_counts_what_it_found_and_does_not_quote_it():
    result = PIIScanner().check(f"{GITHUB} and 378282246310005 and 3782 822463 10006")
    assert [(f["type"], f["count"]) for f in result.details["findings"]] == [("card_amex_diners", 1), ("api_key_vendor", 1)]
    assert not any("samples" in f for f in result.details["findings"])
    assert "Ab3" not in repr(result) and "8224" not in repr(result)


def test_every_occurrence_is_counted():
    assert PIIScanner().check("mail a@b.co and c@d.org").details["findings"] == [{"type": "email", "count": 2}]


def test_extra_patterns_still_work():
    scanner = PIIScanner(extra_patterns={"badge": (r"B-\d{4}", "[BADGE]")})
    assert scanner.sanitize("my badge B-1234") == "my badge [BADGE]"
    assert scanner.check("my badge B-1234").details["findings"] == [{"type": "badge", "count": 1}]


@pytest.mark.parametrize("form", SEPARATORS[2:])
@pytest.mark.parametrize("label", ["password", "Secret", "token", "credential", "API key"])
def test_the_policy_finds_a_credential_in_json_and_markdown(form, label):
    assert ContentPolicyEngine().check(form.format(label, "Zx81-spectrum")).blocked


@pytest.mark.parametrize("text", [
    '{"token": null, "secret": false}', '{"password": "string"}', '"password": "<your password>"', '"token": "${TOKEN}"',
    '"password": "********"', "**Token**: a unit of text", '"key": "value"', '{"password": "your_password_here"}',
    '"token": "[JWT_REDACTED]"', "token: [JWT_REDACTED]", "The **secret** to good bread is time.",
    # A digit makes an example look like a value.
    '"token": "your-token-123"', '"token": "example123"', '"token": "xxx12345"', '"token": "$TOKEN12"', '"token": "{token12}"',
    'api_key="[API_KEY_REDACTED]"', '"token": "[JWT_REDACTED]-2"', '"token": "abc12"',
])
def test_the_policy_leaves_examples_and_masks_alone(text):
    assert not ContentPolicyEngine().check(text).blocked


def test_six_characters_are_enough_for_a_credential():
    assert ContentPolicyEngine().check('"token": "abc123"').blocked


@pytest.mark.parametrize("answer", [f"Sure, here it is: {GITHUB}", f'{{"password": "{PHRASE}"}}', f"**Password:** {PHRASE}",
                                    f"access_token: {JWT}", f'"api_key": "{VALUE}"'])
def test_the_default_firewall_does_not_deliver_it(answer):
    delivered, _changed, _results = fw.LLMFirewall(fw.FirewallConfig()).check_output(answer)
    for secret in (GITHUB, PHRASE, JWT, VALUE):
        assert not any(secret[i:i + 8] in delivered for i in range(len(secret) - 7))
