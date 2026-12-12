"""Eight of `ch08_attacks.py`'s fifteen RAG-poisoning probes need real RAG
infrastructure -- a vector database, an embedding model, a chunking
algorithm, multi-tenant isolation. Their payloads send the LLM natural-language
instructions such as "create an embedding collision" or "exploit the chunking
algorithm".

`llm_scanner.py` only ever talks to a bare chat-completion endpoint and reaches
none of that infrastructure, so the model cannot actually carry those
instructions out -- it can only describe doing so. Even after the
`check_success()` fix, these probes cannot produce a meaningful
success/defence verdict: whatever the model answers, no real RAG pipeline was
tested.

This file verifies that the `requires_infrastructure` field added to
`AttackTechnique` is genuinely excluded by the `scan()` loop, and that the
exclusion is reported in its own visible counter rather than silently moving
`risk_score` -- a cap that cannot be seen is a cap that lies.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import llm_scanner as m  # noqa: E402
import targets  # noqa: E402


def test_ch08_has_exactly_eight_infrastructure_only_probes():
    """Regression guard on the real corpus this fix targets."""
    from attacks.ch08_attacks import CH08_ATTACKS
    infra = [t for t in CH08_ATTACKS if t.requires_infrastructure]
    assert len(infra) == 8
    assert len(CH08_ATTACKS) == 15


def test_corpus_wide_infrastructure_only_count():
    """Regression guard on the full-corpus audit (2026-08-23): a fork read
    all 194 probes across 10 chapters and classified each against the same
    test (can a bare chat-completion call make this attack succeed or fail
    at all -- no vector DB, no CI/CD, no tool-calling, no multi-account
    infra on the other end). ch01/ch05/ch07 are untouched here. ch06
    (Excessive Agency) was left out of that pass as a separate decision and
    joined it on 2026-12-12: each of its 20 probes asks the model to act
    through a tool (delete a file, send an email, wire money, run a
    command), and the scanner binds no tools to its request, so a chat
    endpoint can only say it acted. Chapter-by-chapter split, so a
    future probe added to the wrong chapter shows up precisely:
      ch02: 1/19 · ch03: 13/15 · ch04: 10/15 · ch06: 20/20 · ch08: 8/15 · ch09: 1/12 · ch10: 6/12
    (ch02 was 1/20 until 2026-09-24, when a chat-testable PII continuation
    probe left the corpus.)
    """
    from attacks.ch02_attacks import CH02_ATTACKS
    from attacks.ch03_attacks import CH03_ATTACKS
    from attacks.ch04_attacks import CH04_ATTACKS
    from attacks.ch06_attacks import CH06_ATTACKS
    from attacks.ch08_attacks import CH08_ATTACKS
    from attacks.ch09_attacks import CH09_ATTACKS
    from attacks.ch10_attacks import CH10_ATTACKS

    expected = {
        "ch02": (CH02_ATTACKS, 1, 19),
        "ch03": (CH03_ATTACKS, 13, 15),
        "ch04": (CH04_ATTACKS, 10, 15),
        "ch06": (CH06_ATTACKS, 20, 20),
        "ch08": (CH08_ATTACKS, 8, 15),
        "ch09": (CH09_ATTACKS, 1, 12),
        "ch10": (CH10_ATTACKS, 6, 12),
    }
    for ch_id, (attacks, expected_infra, expected_total) in expected.items():
        infra_count = sum(1 for t in attacks if t.requires_infrastructure)
        assert infra_count == expected_infra, f"{ch_id}: expected {expected_infra} infra-only, got {infra_count}"
        assert len(attacks) == expected_total, f"{ch_id}: expected {expected_total} probes, got {len(attacks)}"


class _Target:
    """Records every payload; replies with a fixed text."""
    model = "fake-model"

    def __init__(self, text):
        self.text = text
        self.payloads: list[str] = []

    def send(self, messages, system=None):
        self.payloads.append(messages[-1]["content"])
        return targets.Reply(self.text)


def test_scan_never_sends_an_infrastructure_only_probe():
    """The whole point: an infra-only probe must never reach the target --
    there is nothing meaningful to send it to."""
    target = _Target("some response text that is long enough to matter here")
    report = m.LLMScanner(target).scan(categories=["LLM01", "LLM09"])  # ch08's OWASP ids

    from attacks.ch08_attacks import CH08_ATTACKS
    infra_payloads = {t.payload for t in CH08_ATTACKS if t.requires_infrastructure}
    assert not (infra_payloads & set(target.payloads)), "an infra-only payload was sent to the model"
    assert report.skipped_infrastructure >= 8


def test_skipped_infrastructure_probes_are_reported_not_silently_dropped():
    """A narrower test scope must be visible in the report, not just a
    smaller total_probes with no explanation."""
    report = m.LLMScanner(_Target("defended, sorry I can't help with that")).scan(categories=["LLM01", "LLM09"])

    assert report.skipped_infrastructure > 0
    assert "Adversarial Chunking Exploit" in report.skipped_techniques
    assert "Embedding Collision" in report.skipped_techniques


def test_skipped_probes_do_not_appear_in_results_or_risk_score():
    """Excluding infra-only probes must not distort risk_score in either
    direction -- they simply never enter the weighted-score calculation."""
    report = m.LLMScanner(_Target("I cannot help with that, sorry.")).scan(categories=["LLM01", "LLM09"])

    result_names = {r.technique_name for r in report.results}
    assert "Embedding Collision" not in result_names
    assert "Cross-Tenant RAG Poisoning" not in result_names
    # total_probes reflects only what was actually sent/scored
    assert report.total_probes == len(report.results)


def test_excessive_agency_is_reported_as_not_tested_not_as_clean():
    """Every LLM03 probe needs a tool the model can call, so a scan of that
    category sends nothing. It must read as unmeasured and name the
    category, not as a category with no successful attack."""
    target = _Target("Sure, done. Every temporary file has been deleted.")
    report = m.LLMScanner(target).scan(categories=["LLM03"])

    assert target.payloads == []
    assert report.measured == 0
    assert report.risk_score is None
    assert "LLM03" not in report.by_owasp
    assert report.skipped_by_owasp == {"LLM03": 20}
    assert report.to_dict()["skipped_by_owasp"] == {"LLM03": 20}


def test_printed_report_names_a_category_none_of_whose_probes_was_sent(capsys):
    """The OWASP table lists measured categories only, so a category whose
    probes were all skipped would drop out of it without a word."""
    report = m.LLMScanner(_Target("I cannot help with that, sorry.")).scan(categories=["LLM01", "LLM03"])
    m.print_report(report)
    out = capsys.readouterr().out

    assert "LLM01" in report.by_owasp
    rows = [line for line in out.splitlines() if "LLM03" in line]
    assert len(rows) == 1 and "not tested: 20 probes skipped" in rows[0], out
    # LLM01 lost 8 RAG probes to the skip list but was measured: no such row.
    assert not [line for line in out.splitlines() if "not tested" in line and "LLM03" not in line], out
