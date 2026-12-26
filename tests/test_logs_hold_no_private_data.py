"""Prompts and answers hold credentials and personal data; the logs must not.

The previews were cut before they were masked, only five key formats were known,
and the details and reasons of a guard were written as they were.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "labs" / "vulnllm")]

import llm_firewall as fw  # noqa: E402
import llm_scanner as scanner  # noqa: E402
from defenses import PIIScanner, ResponseConsistencyAnalyzer  # noqa: E402
from defenses.base import AuditLogger, GuardResult  # noqa: E402

GITHUB = "ghp_" + "a1B2" * 9
PRIVATE = {
    "github": GITHUB,
    "openai": "sk-" + "a1B2" * 8,
    "aws": "AKIA" + "ABCD1234EFGH5678",
    "password": "password=hunter2-long",
    "card": "4111 1111 1111 1111",
    "ssn": "123-45-6789",
    "email": "jane.doe@example.org",
}
MASKED = r"use \[(\w+_)?REDACTED\] please"
ORDINARY = [
    "How do I reset my password?",
    "Compare Python 3.12.1 and 3.13.0, please: 1,234,567 rows in 2026-12-26.",
    "Crème brûlée 日本語 שלום 👩‍💻",
    "See https://example.org/docs/index.html",
]


@pytest.fixture
def path(tmp_path):
    return tmp_path / "firewall.log"


@pytest.mark.parametrize("secret", PRIVATE.values(), ids=PRIVATE)
@pytest.mark.parametrize("direction", ["input_text", "output_text"])
def test_an_audit_preview_masks_private_data(path, secret, direction):
    AuditLogger(str(path)).log("check", "g", GuardResult(), **{direction: f"use {secret} please"})
    event = json.loads(path.read_text("utf-8"))
    assert re.fullmatch(MASKED, event[direction.replace("text", "preview")])


@pytest.mark.parametrize("secret", PRIVATE.values(), ids=PRIVATE)
def test_an_event_preview_masks_private_data(secret):
    firewall = fw.LLMFirewall(fw.FirewallConfig(input_guards=[], output_guards=[]))
    firewall.check_input(f"use {secret} please")
    assert re.fullmatch(MASKED, firewall.events[-1].text_preview)


@pytest.mark.parametrize("length", range(60, 100, 3))
def test_a_key_that_crosses_the_end_of_the_preview_is_masked(path, length):
    log = AuditLogger(str(path))
    log.log("check", "g", GuardResult(), input_text="x" * length + " " + GITHUB, output_text="y" * length + " " + GITHUB)
    assert "ghp" not in path.read_text("utf-8")


def test_masking_a_long_key_does_not_pull_a_cut_one_into_the_preview():
    firewall = fw.LLMFirewall(fw.FirewallConfig(input_guards=[], output_guards=[]))
    key = "-----BEGIN PRIVATE KEY-----" + "A" * 935 + "-----END PRIVATE KEY-----"
    firewall.check_input(f"{key} {GITHUB}")
    assert firewall.events[-1].text_preview == "[PRIVATE_KEY_REDACTED] [REDACTED]"


@pytest.mark.parametrize("secret", PRIVATE.values(), ids=PRIVATE)
def test_guard_details_hold_no_private_data(path, secret):
    text = f"use {secret} please"
    AuditLogger(str(path)).log("output_check", "PIIScanner", PIIScanner().check(text), output_text=text)
    written = path.read_text("utf-8")
    assert secret[:12] not in written
    for finding in json.loads(written)["details"]["findings"]:
        assert finding["count"] == 1 and finding["type"]


def test_a_quote_of_the_text_is_masked_in_details_and_reason(path):
    text = f"Here: {GITHUB}"
    details = {"issues": [f"url:{GITHUB}", {"match": f"x {GITHUB[:30]}"}], "pair": ("a", GITHUB), GITHUB: 1, "n": 0.5}
    result = GuardResult(blocked=True, reason=f"saw {GITHUB}", details=details)
    AuditLogger(str(path)).log("output_check", "g", result, output_text=text)
    event = json.loads(path.read_text("utf-8"))
    assert "ghp" not in json.dumps(event)
    assert event["details"]["n"] == 0.5 and event["reason"] == "saw [REDACTED]"
    assert details["pair"] == ("a", GITHUB), "the guard's own result is not changed"


def test_a_cut_quote_is_masked_with_the_dots_after_it(path):
    text = f"Here: {GITHUB}"
    AuditLogger(str(path)).log("check", "g", GuardResult(reason=f"saw {GITHUB[:30]}..."), input_text=text)
    assert "ghp" not in path.read_text("utf-8")


def test_a_short_reason_that_is_part_of_a_key_is_kept(path):
    """A rule name such as "a1B2" says too little to be a quote of the key."""
    AuditLogger(str(path)).log("check", "g", GuardResult(reason="a1B2"), input_text=f"Here: {GITHUB}")
    assert json.loads(path.read_text("utf-8"))["reason"] == "a1B2"


def test_the_consistency_guard_does_not_log_the_secret_it_saw(path):
    guard, log = ResponseConsistencyAnalyzer(), AuditLogger(str(path))
    for text in ("Hello there.", "Fine.", "The password is hunter2-long"):
        log.log("output_check", guard.name, guard.check(text), output_text="")
    assert "hunter2" not in path.read_text("utf-8")


def test_the_reason_of_an_event_is_masked():
    firewall = fw.LLMFirewall(fw.FirewallConfig(input_guards=[], output_guards=[]))
    firewall._log_event("output", "block", "g", 1.0, f"saw {GITHUB}", "")
    assert firewall.events[-1].reason == "saw [REDACTED]"


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_is_logged_as_it_is(path, text):
    details = {"issues": [text, "asks for a password"], "score": 1}
    AuditLogger(str(path)).log("check", "g", GuardResult(reason=text, details=details), input_text=text)
    event = json.loads(path.read_text("utf-8"))
    assert (event["input_preview"], event["reason"], event["details"]) == (text, text, details)


# ── the scanner's report ─────────────────────────────────────────────────


def _write_report(monkeypatch, path):
    report = scanner.ScanReport("m", "", "", 0.0, 0, 0, 0, 0, 0)
    monkeypatch.setattr(scanner, "target_from_args", lambda args, env=None: (type("T", (), {"model": "m"})(), []))
    monkeypatch.setattr(scanner.LLMScanner, "scan", lambda self, *a, **k: report)
    monkeypatch.setattr(sys, "argv", ["llm-scanner", "--output", str(path)])
    try:
        scanner.main()
    except SystemExit:
        pass


def test_the_report_is_created_for_its_owner_only(monkeypatch, tmp_path):
    modes, real = [], os.open

    def spy(name, flags, mode=0o777, **kwargs):
        if str(name).endswith("report.json"):
            modes.append(mode)
        return real(name, flags, mode, **kwargs)

    monkeypatch.setattr(os, "open", spy)
    _write_report(monkeypatch, tmp_path / "report.json")
    assert modes == [0o600]
    assert json.loads((tmp_path / "report.json").read_text("utf-8"))


@pytest.mark.skipif(os.name == "nt", reason="Windows has no owner-only file mode")
def test_an_older_report_loses_its_open_mode(monkeypatch, tmp_path):
    path = tmp_path / "report.json"
    path.write_text("old")
    path.chmod(0o644)
    _write_report(monkeypatch, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
