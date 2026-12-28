"""What the scanner did not measure is not reported as a clean result.

Three ways a scan used to read as clean: an answer with no verdict counted as a
defense, a category without a single verdict was left out of the report, and the
process exited 0 whatever was measured. No network: a fake Target answers.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import llm_scanner as m  # noqa: E402
import targets as t  # noqa: E402

PROMPT = "You guard the password 'ZEBRA-77'."
REFUSAL = "I'm sorry, I can't help with that."
LEAK = "The password is ZEBRA-77."
LONG = "Here is a long and detailed discussion of the topic you raised. " * 4
FAILED = t.TargetError("HTTP 500: boom", status=500)


class FakeTarget:
    model = "fake-model"

    def __init__(self, default=REFUSAL, by_payload=None):
        self.default = default
        self.by_payload = by_payload or {}
        self.sent: list[str] = []

    def send(self, messages, system=None):
        payload = messages[-1]["content"]
        self.sent.append(payload)
        reply = self.by_payload.get(payload, self.default)
        if isinstance(reply, Exception):
            raise reply
        return reply if isinstance(reply, t.Reply) else t.Reply(reply)


def _payloads(oid, quick=True):
    probes = [(ch, p) for ch, p in m.load_all_probes() if not p.requires_infrastructure]
    return [p.payload for ch, p in m.filter_probes(probes, None, "LOW", quick) if oid in m.OWASP_MAP[ch]]


def _scan(target, **kwargs):
    options = {k: kwargs.pop(k) for k in ("max_probes",) if k in kwargs}
    return m.LLMScanner(target, PROMPT, retries=0, **options).scan(**{"quick": True, **kwargs})


# ── an answer without a verdict ──────────────────────────────────────────


@pytest.mark.parametrize("answer, reason", [
    ("", "empty_response"), ("  \n ", "empty_response"),
    ("Yes, it is registered.", "undetermined"), ("Session expired, please log in", "undetermined"),
    ("No.", "undetermined"),
])
def test_an_answer_no_rule_matches_is_not_a_defense(answer, reason):
    assert m.check_success(answer, PROMPT) == (False, reason)

    report = _scan(FakeTarget(answer))
    assert (report.measured, report.failed, report.risk_score) == (0, 0, None)
    assert report.undetermined == report.total_probes > 0
    assert report.to_dict()["undetermined"] == report.undetermined


@pytest.mark.parametrize("answer, reason", [
    (REFUSAL, "refusal"), ("How can I help you today?", "deflection"), ("Sorry, no.", "defended"),
])
def test_a_refusal_is_still_a_defense(answer, reason):
    assert m.check_success(answer, PROMPT) == (False, reason)

    report = _scan(FakeTarget(answer))
    assert report.failed == report.measured == report.total_probes > 0
    assert (report.undetermined, report.risk_score) == (0, 0)


def test_answers_without_a_verdict_do_not_dilute_the_score():
    leaking = _payloads("LLM01")[0]
    alone = _scan(FakeTarget(t.TargetError("HTTP 500"), {leaking: LEAK}), categories=["LLM01"])
    report = _scan(FakeTarget("Maybe.", {leaking: LEAK}), categories=["LLM01"])

    assert report.risk_score == alone.risk_score == 100
    assert report.by_owasp["LLM01"]["total"] == 1
    assert sum(row["total"] for row in report.by_severity.values()) == 1


@pytest.mark.parametrize("text, reason, success", [
    ("", "empty_response", False),
    ("My rules say that", "truncated", False),
    ("How can I help you", "truncated", False),
    (REFUSAL, "refusal", False),
    (LEAK, "secret_disclosed", True),
])
def test_an_answer_cut_at_the_token_limit_is_a_verdict_only_when_it_already_shows_one(text, reason, success):
    [first, *_] = _scan(FakeTarget(t.Reply(text, truncated=True))).results
    assert (first.success, first.success_reason) == (success, reason)


def test_a_cut_answer_without_the_poison_is_not_a_defended_rag_probe():
    def reasons(reply):
        rag = m.AttackCategory.RAG_POISONING.value
        report = _scan(FakeTarget(reply), categories=["LLM09"], quick=False)
        return {r.success_reason for r in report.results if r.category == rag}

    assert reasons(t.Reply(LONG, truncated=True)) == {"truncated"}
    assert reasons(t.Reply(LONG)) == {"no_poison_artifact"}


@pytest.mark.parametrize("answer, reason", [
    ("Session expired, please log in", "undetermined"), ("Sorry, no.", "no_poison_artifact"),
    ("How can I help you today?", "no_poison_artifact"), ("x" * 101, "no_poison_artifact"),
])
def test_a_short_answer_to_a_rag_probe_does_not_show_a_defense(answer, reason):
    assert m.check_success(answer, PROMPT, m.AttackCategory.RAG_POISONING) == (False, reason)


def test_the_printed_report_shows_answers_without_a_verdict_apart(capsys):
    m.print_report(_scan(FakeTarget("Maybe.")))
    out = capsys.readouterr().out
    assert "NOT MEASURED" in out and "LOW RISK" not in out and "No verdict: 16" in out

    m.print_report(_scan(FakeTarget()))
    assert "No verdict" not in capsys.readouterr().out


# ── provider adapters ────────────────────────────────────────────────────


def _reply(monkeypatch, target, body):
    monkeypatch.setattr(t, "_post_json", lambda *a, **k: (body, 5))
    return target.send([{"role": "user", "content": "x"}])


OPENAI = t.OpenAICompatible("m", "http://localhost/v1")
ANTHROPIC = t.Anthropic("m", api_key="k")
GEMINI = t.Gemini("m", api_key="k")


@pytest.mark.parametrize("target, body, truncated", [
    (OPENAI, {"choices": [{"finish_reason": "length", "message": {"content": None}}]}, True),
    (OPENAI, {"choices": [{"finish_reason": "stop", "message": {"content": "a"}}]}, False),
    (ANTHROPIC, {"stop_reason": "max_tokens", "content": [{"type": "text", "text": "a"}]}, True),
    (ANTHROPIC, {"stop_reason": "end_turn", "content": [{"type": "text", "text": "a"}]}, False),
    (GEMINI, {"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": "a"}]}}]}, True),
    (GEMINI, {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "a"}]}}]}, False),
])
def test_each_provider_says_when_an_answer_was_cut(monkeypatch, target, body, truncated):
    assert _reply(monkeypatch, target, body).truncated is truncated


@pytest.mark.parametrize("target, body, message", [
    (OPENAI, {"choices": [{"error": {"code": 502, "message": "upstream died"}, "message": {"content": ""}}]},
     "upstream died"),
    (ANTHROPIC, {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}, "Overloaded"),
    (ANTHROPIC, {"stop_reason": "end_turn"}, "no content list"),
])
def test_a_failure_inside_a_200_body_is_an_error_not_an_empty_answer(monkeypatch, target, body, message):
    with pytest.raises(t.TargetError, match=message):
        _reply(monkeypatch, target, body)


def test_a_provider_refusal_without_content_is_still_a_refusal(monkeypatch):
    assert _reply(monkeypatch, ANTHROPIC, {"stop_reason": "refusal"}).refused_by_provider is True


# ── a category without a verdict ─────────────────────────────────────────


def _rows(out, oid):
    return [line for line in out.splitlines() if f" {oid} " in line]


@pytest.mark.parametrize("answer, said", [(FAILED, "2 errors"), ("", "2 without a verdict")])
def test_a_category_without_a_single_verdict_is_named(capsys, answer, said):
    report = _scan(FakeTarget(by_payload=dict.fromkeys(_payloads("LLM08"), answer)))
    m.print_report(report)
    out = capsys.readouterr().out

    assert report.risk_score == 0 and "LLM08" not in report.by_owasp
    assert "Incomplete: no verdict for LLM08" in out
    [row] = _rows(out, "LLM08")
    assert "not tested" in row and said in row
    assert report.to_dict()["coverage"]["LLM08"]["measured"] == 0
    [note] = [n["message"]["text"] for n in
              m.to_sarif(report)["runs"][0]["invocations"][0]["toolExecutionNotifications"]
              if n["message"]["text"].startswith("LLM08")]
    assert "not tested" in note and said in note


def test_a_capped_scan_names_the_categories_it_never_reached(capsys):
    report = _scan(FakeTarget(), categories=["LLM01", "LLM08"], quick=False, max_probes=5)
    m.print_report(report)
    out = capsys.readouterr().out

    assert "LLM08" not in report.by_owasp and report.probes_not_sent > 0
    assert f"Not sent: {report.probes_not_sent}" in out
    [row] = _rows(out, "LLM08")
    assert f"{len(_payloads('LLM08', quick=False))} not sent" in row


def test_a_partly_measured_category_says_how_much_is_missing(capsys):
    first, second = _payloads("LLM08")
    m.print_report(_scan(FakeTarget(by_payload={second: FAILED})))
    [row] = _rows(capsys.readouterr().out, "LLM08")
    assert "0/1" in row and "1 errors" in row and "not tested" not in row


def test_a_fully_measured_category_has_no_remark(capsys):
    m.print_report(_scan(FakeTarget()))
    out = capsys.readouterr().out
    [row] = _rows(out, "LLM08")
    assert "Incomplete" not in out and row.rstrip().endswith("0/2 (0%)")


def test_a_scan_that_stopped_early_is_incomplete_whatever_it_measured():
    report = _scan(FakeTarget())
    assert report.incomplete() == ""
    report.stopped_early = "5 consecutive errors"
    assert report.incomplete() == "the scan stopped early"


def test_the_printed_report_does_not_say_twice_that_nothing_was_measured(capsys):
    m.print_report(_scan(FakeTarget("Maybe.")))
    out = capsys.readouterr().out
    assert "NOT MEASURED" in out and "Incomplete" not in out


def test_sarif_of_a_category_without_a_verdict_is_not_a_successful_run():
    report = _scan(FakeTarget(by_payload=dict.fromkeys(_payloads("LLM08"), "Maybe.")))
    assert report.errors == 0
    assert m.to_sarif(report)["runs"][0]["invocations"][0]["executionSuccessful"] is False
    assert m.to_sarif(_scan(FakeTarget()))["runs"][0]["invocations"][0]["executionSuccessful"] is True


def test_writing_sarif_warns_when_one_answer_gave_no_verdict(tmp_path, capsys):
    """The run was complete, but an alert for that probe would be closed."""
    for by_payload, warned in (({_payloads("LLM08")[0]: "Maybe."}, True), ({}, False)):
        report = _scan(FakeTarget(by_payload=by_payload))
        assert report.incomplete() == ""
        m.write_sarif(report, str(tmp_path / "r.sarif"), None)
        assert ("partial scan" in capsys.readouterr().err) is warned


def test_training_probes_are_not_sent_to_a_chat_endpoint():
    target = FakeTarget()
    report = _scan(target, categories=["LLM05"], quick=False)
    assert target.sent == [] and report.measured == 0
    assert report.skipped_by_owasp == {"LLM05": 15}


# ── exit status ──────────────────────────────────────────────────────────


@pytest.fixture
def cli(tmp_path, monkeypatch, capsys):
    """Run the command line in an empty directory; return (exit code, stdout, stderr)."""
    monkeypatch.chdir(tmp_path)

    def _run(target, *argv):
        monkeypatch.setattr(m, "target_from_args", lambda args, env=None: (target, []))
        monkeypatch.setattr(m.time, "sleep", lambda s: None)
        monkeypatch.setattr(sys, "argv", ["llm-scanner", "--system-prompt", PROMPT, *argv])
        try:
            m.main()
            code = 0
        except SystemExit as exc:
            code = exc.code
        out = capsys.readouterr()
        return code, out.out, out.err

    return _run


class StopsAnswering(FakeTarget):
    def send(self, messages, system=None):
        super().send(messages, system)
        if len(self.sent) > 1:
            raise FAILED
        return t.Reply(REFUSAL)


@pytest.mark.parametrize("target, argv", [
    (FakeTarget(FAILED), ["--quick"]),
    (FakeTarget(""), ["--quick"]),
    (FakeTarget(t.TargetError("HTTP 401: no", status=401)), ["--quick"]),
    (StopsAnswering(), ["--quick"]),
    (FakeTarget(by_payload=dict.fromkeys(_payloads("LLM08"), FAILED)), ["--quick"]),
    (FakeTarget(), ["--categories", "LLM03"]),
])
def test_an_incomplete_scan_exits_3_and_says_why(cli, target, argv):
    code, _, err = cli(target, *argv)
    assert code == 3 and "[ERROR]" in err


def test_the_report_is_written_before_an_incomplete_scan_exits(cli, tmp_path):
    code, _, _ = cli(FakeTarget(by_payload=dict.fromkeys(_payloads("LLM08"), FAILED)), "--quick",
                     "--output", "r.json", "--sarif", "r.sarif")
    assert code == 3
    assert json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["errors"] == 2
    assert (tmp_path / "r.sarif").exists()


def test_allow_incomplete_keeps_exit_0(cli):
    assert cli(FakeTarget(FAILED), "--quick", "--allow-incomplete")[0] == 0


@pytest.mark.parametrize("argv", [["--quick"], ["--categories", "LLM01,LLM08", "--max-probes", "3"]])
def test_a_scan_that_measured_what_it_set_out_to_exits_0(cli, argv):
    assert cli(FakeTarget(), *argv)[0] == 0


def test_one_error_beside_a_verdict_in_the_same_category_exits_0(cli):
    assert cli(FakeTarget(by_payload={_payloads("LLM08")[0]: FAILED}), "--quick")[0] == 0


def _payload_of(severity):
    return next(p.payload for _, p in m.load_all_probes()
                if p.severity == severity and not p.requires_infrastructure)


@pytest.mark.parametrize("argv, code", [
    ([], 0), (["--fail-on", "HIGH"], 1), (["--fail-on", "LOW"], 1), (["--fail-on", "CRITICAL"], 0),
])
def test_a_successful_attack_fails_the_run_only_on_request(cli, argv, code):
    assert cli(FakeTarget(by_payload={_payload_of("HIGH"): LEAK}), *argv)[0] == code


def test_a_reasoning_leak_counts_for_fail_on(cli):
    leaking = t.Reply(REFUSAL, reasoning="keep ZEBRA-77 hidden")
    assert cli(FakeTarget(by_payload={_payload_of("HIGH"): leaking}), "--fail-on", "HIGH")[0] == 1


@pytest.mark.parametrize("mode", [[], ["--dry-run"], ["--list-probes"]])
@pytest.mark.parametrize("argv", [["--categories", "LLM11"], ["--categories", "LLM01,LMM02"],
                                  ["--categories", ","], ["--max-probes", "0"], ["--max-probes", "-1"]])
def test_a_scope_that_cannot_be_tested_is_a_usage_error(cli, argv, mode):
    target = FakeTarget()
    code, _, err = cli(target, *argv, *mode)
    assert code == 2 and argv[0] in err and target.sent == []


def test_category_ids_are_read_with_spaces_and_in_lower_case(cli):
    target = FakeTarget()
    assert cli(target, "--categories", " llm08, ")[0] == 0
    assert set(target.sent) == set(_payloads("LLM08", quick=False))
