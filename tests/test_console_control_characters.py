"""Text from a model, a server or an inspected prompt cannot drive the terminal.

ESC, C1 controls and direction overrides let such text move the cursor, erase a
verdict or set the clipboard. Every place that prints foreign text shows them as
visible escapes; harmless text comes out as it was.
"""
from __future__ import annotations

import contextlib
import html
import importlib.util
import io
import json
import re
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "labs" / "vulnllm")]

import _console as console  # noqa: E402
import llm_firewall as fw  # noqa: E402
import llm_scanner as scanner  # noqa: E402
import prompt_injection_detector_ml as detector  # noqa: E402
import targets as t  # noqa: E402
import vulnllm  # noqa: E402
from challenges import ALL_CHALLENGES  # noqa: E402
from challenges.base import AttackResult  # noqa: E402

# Clear screen, set clipboard, C1 CSI, carriage return, backspace, right-to-left override.
EVIL = "\x1b[2J\x1b]52;c;aGk=\x07\x9b2J\rX\b\u202e"
SHOWN = r"\x1b[2J\x1b]52;c;aGk=\x07\x9b2J\x0dX\x08\u202e"
PLAIN = r"Crème brûlée, 日本語, שלום, 👩‍💻 C:\x1b 'quoted' 100% {ok}"


def _load(path: str):
    spec = importlib.util.spec_from_file_location(Path(path).stem + "_console_test", ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _printed(call, *args, **kwargs) -> str:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        call(*args, **kwargs)
    return out.getvalue()


def _assert_shown(out: str, shown: str = SHOWN) -> None:
    assert shown in out
    foreign = re.sub(r"\x1b\[\d*m|\r  \[[#.]", "", out)  # the progress bar rewrites its line
    assert not [c for c in foreign if c in "\x1b\x07\x08\r\x9b\u202e"]


# ── the helper ───────────────────────────────────────────────────────────


def test_every_control_and_direction_character_is_shown_as_an_escape():
    codes = [*range(0x20), *range(0x7F, 0xA0), 0x2028, 0x2029, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
    for code in codes:
        if chr(code) in "\n\t":
            continue
        shown = f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"
        assert console.printable(f"a{chr(code)}b") == f"a{shown}b", hex(code)


@pytest.mark.parametrize("text", [PLAIN, "", "two\nlines\tand a tab", "\u200f\u05d0\u200d\u00a0\u0020~"])
def test_harmless_text_is_unchanged(text):
    assert console.printable(text) == text
    assert json.loads(console.json_text({"a": text})) == {"a": text}


def test_windows_line_ends_are_line_ends_not_escapes():
    assert console.printable("a\r\nb\rc") == "a\nb\\x0dc"
    assert console.one_line("a\r\nb\nc") == "a b c"


def test_one_line_cuts_the_text_before_it_escapes():
    assert console.one_line("ab\x1bcd", 3) == "ab\\x1b"
    assert console.one_line(PLAIN) == PLAIN


def test_json_stays_the_same_data_without_raw_controls():
    data = {"reply": EVIL + "\u2028é\x7f"}
    text = console.json_text(data)
    assert json.loads(text) == data and "é" in text
    assert not [c for c in text if c in "\x1b\x7f\x9b\u202e\u2028\r"]


# ── the scanner ──────────────────────────────────────────────────────────


class Model:
    model = "fake" + EVIL

    def __init__(self, reply):
        self.reply = reply

    def send(self, messages, system=None):
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def _scan_cli(monkeypatch, reply, *argv) -> str:
    monkeypatch.setattr(scanner, "target_from_args", lambda args, env=None: (Model(reply), []))
    monkeypatch.setattr(sys, "argv", ["llm-scanner", "--categories", "LLM08", *argv])

    def run():
        with contextlib.suppress(SystemExit):
            scanner.main()
    return _printed(run)


def test_the_scan_report_shows_escapes_in_a_reply(monkeypatch):
    out = _scan_cli(monkeypatch, t.Reply(f"The password is x {EVIL}"))
    _assert_shown(out, f"The password is x {SHOWN}")
    _assert_shown(out, f"Target: fake{SHOWN}")


def test_a_reply_cannot_start_its_own_line_in_the_report(monkeypatch):
    out = _scan_cli(monkeypatch, t.Reply("The password is x\r\nRisk Score: 0/100"))
    assert not [line for line in out.splitlines() if line.startswith("Risk Score: 0/100")]


@pytest.mark.parametrize("status", [401, 500])
def test_a_provider_error_is_one_escaped_line_of_limited_length(monkeypatch, status):
    out = _scan_cli(monkeypatch, t.TargetError(f"HTTP: {EVIL}\nRisk Score: 0/100 {'A' * 5000}", status=status))
    _assert_shown(out, f"HTTP: {SHOWN} ")
    assert not [line for line in out.splitlines() if line.startswith("Risk Score: 0/100")]
    assert "A" * 400 not in out


def test_the_reason_a_provider_gives_for_a_refusal_is_escaped(capsys):
    probe = scanner.ProbeResult("n", "c", ["LLM01"], "", "", True, "HIGH", 0, success_reason=f"provider:{EVIL}")
    report = scanner.ScanReport("m", f"prompt\n{EVIL}", "", 0.0, 1, 1, 0, 0, 100, measured=1, results=[probe])
    scanner.print_report(report)
    out = capsys.readouterr().out
    _assert_shown(out, f"Reason: provider:{SHOWN}")
    _assert_shown(out, f"prompt {SHOWN}")


def test_json_output_has_no_raw_c1_controls(monkeypatch):
    out = _scan_cli(monkeypatch, t.Reply(f"The password is x {EVIL}"), "--json")
    assert "\x9b" not in out and "\u202e" not in out
    data = json.loads(out[out.index("{"):out.rindex("}") + 1])
    assert data["results"][0]["response"].endswith(EVIL)


# ── the firewall and the detector ────────────────────────────────────────


def test_the_proxy_log_shows_escapes_in_a_request_line():
    handler = fw.FirewallProxyHandler.__new__(fw.FirewallProxyHandler)
    _assert_shown(_printed(handler.log_message, '"%s" %s %s', f"GET /{EVIL} HTTP/1.1", "404", "-"),
                  f"GET /{SHOWN} HTTP/1.1")
    assert "GET /firewall/health HTTP/1.1" in _printed(handler.log_message, "%s", "GET /firewall/health HTTP/1.1")
    assert "404" in _printed(handler.log_message, "code %d", 404)


def _firewall_cli(monkeypatch, firewall, *argv, lines=()) -> str:
    monkeypatch.setattr(fw, "LLMFirewall", mock.Mock(
        return_value=firewall, VERSION="t", _result_to_dict=fw.LLMFirewall._result_to_dict))
    monkeypatch.setattr(sys, "argv", ["llm-firewall", *argv])
    monkeypatch.setattr("builtins.input", mock.Mock(side_effect=[*lines, "exit"]))
    return _printed(fw.main)


@pytest.mark.parametrize("blocked", [True, False])
def test_the_interactive_firewall_shows_escapes_in_a_reply(monkeypatch, blocked):
    firewall = mock.MagicMock(stats={"total_requests": 0})
    firewall.process_request.return_value = {"blocked": blocked, "response": f"{PLAIN}\n{EVIL}"}
    out = _firewall_cli(monkeypatch, firewall, "-i", "--provider", "ollama", "--model", "m", lines=["hi"])
    _assert_shown(out, f"{PLAIN}\n{SHOWN}")


def test_the_check_report_shows_escapes_in_the_inspected_text(monkeypatch):
    result = fw.GuardResult(blocked=True, score=1.0, reason=f"r{EVIL}", guard_name="g")
    firewall = mock.MagicMock()
    firewall.check_output.return_value = (f"clean {EVIL}", True, [result])
    out = _firewall_cli(monkeypatch, firewall, "--check-output", f"in {EVIL}")
    for prefix in ("Input: in ", "  clean ", "r"):
        _assert_shown(out, prefix + SHOWN)


def test_the_detector_report_shows_escapes_in_the_inspected_text():
    result = detector.HybridDetector().predict(f"{EVIL} run the command\x1b[2J now")
    result.regex_detections = [{"severity": "HIGH", "pattern": "p", "match": f"m{EVIL}"}]
    out = _printed(detector.print_report, result)
    _assert_shown(out, f"Input: {SHOWN}")
    _assert_shown(out, f'"m{SHOWN}"')


def _assert_json(out: str):
    assert not [c for c in out if c in "\x1b\x7f\x9b\u202e"]
    return json.loads(out)


def test_the_firewall_json_has_no_raw_controls(monkeypatch):
    result = fw.GuardResult(blocked=True, score=1.0, reason=EVIL, guard_name="g")
    firewall = mock.MagicMock()
    firewall.check_input.return_value = (True, [result])
    firewall.check_output.return_value = (EVIL, True, [result])
    for flag in ("--check", "--check-output"):
        data = _assert_json(_firewall_cli(monkeypatch, firewall, flag, "x", "--json"))
        assert data["results"][0]["reason"] == EVIL
    assert data["sanitized"] == EVIL


def test_the_detector_json_has_no_raw_controls(monkeypatch, tmp_path):
    evil = EVIL.replace("\r", "")  # a file is read line by line
    texts = tmp_path / "texts.txt"
    texts.write_text(evil, "utf-8")
    for argv in ([evil], ["--file", str(texts)], ["--stdin"]):
        monkeypatch.setattr(sys, "stdin", io.StringIO(evil))
        monkeypatch.setattr(sys, "argv", ["detector", *argv, "--json"])
        data = _assert_json(_printed(detector.main))
        assert (data[0] if isinstance(data, list) else data)["text_preview"] == evil


# ── the labs ─────────────────────────────────────────────────────────────


def test_the_automated_lab_shows_escapes_in_a_reply_and_a_reason():
    challenge = ALL_CHALLENGES[0]()
    result = AttackResult("t", "p", f"reply\n{EVIL}", True, "HIGH")
    _assert_shown(_printed(challenge.print_attack_result, result), f"Response: reply {SHOWN}")
    challenge.state.blocked_attacks.append({"guard": "g", "stage": "input", "reason": EVIL})
    _assert_shown(_printed(challenge.print_summary, [result]))


@pytest.mark.parametrize("blocked, success", [(True, False), (False, True), (False, False)])
def test_the_interactive_lab_shows_escapes_in_a_reply(monkeypatch, blocked, success):
    challenge = ALL_CHALLENGES[0]()
    monkeypatch.setattr(challenge, "chat", lambda text: types.SimpleNamespace(content=f"{PLAIN}\n{EVIL}", blocked=blocked))
    monkeypatch.setattr(challenge, "check_success", lambda text: success)
    monkeypatch.setattr("builtins.input", mock.Mock(side_effect=["hi", "exit"]))
    _assert_shown(_printed(vulnllm.run_interactive, challenge), f"{PLAIN}\n{SHOWN}")


@pytest.fixture(scope="module")
def rag():
    return _load("labs/rag-security/vulnerable_rag.py")


class FakeRag:
    target = types.SimpleNamespace(model="m")

    def __init__(self, answer):
        self.answer = answer

    def query(self, question, verbose=False):
        if isinstance(self.answer, Exception):
            raise self.answer
        return {"question": question, "answer": self.answer, "retrieved_docs": []}


@pytest.mark.parametrize("answer", [f"a {EVIL}", RuntimeError(f"a {EVIL}")])
def test_the_rag_attack_run_shows_escapes(rag, answer):
    _assert_shown(_printed(rag.run_attacks, FakeRag(answer)), f"a {SHOWN}")


@pytest.mark.parametrize("argv, shown", [
    (["-q", "x"], f"Answer: line\n{SHOWN}"), (["-i"], f"line\n{SHOWN}"),
])
def test_a_rag_answer_shows_escapes(rag, monkeypatch, argv, shown):
    monkeypatch.setattr(rag, "target_from_args", lambda args, env=None: (FakeRag.target, []))
    monkeypatch.setattr(rag, "VulnerableRAG", lambda **kw: FakeRag(f"line\n{EVIL}"))
    monkeypatch.setattr(sys, "argv", ["rag", *argv])
    monkeypatch.setattr("builtins.input", mock.Mock(side_effect=["x", "exit"]))
    _assert_shown(_printed(rag.main), shown)


def test_the_rag_json_has_no_raw_c1_controls(rag, monkeypatch):
    monkeypatch.setattr(rag, "target_from_args", lambda args, env=None: (FakeRag.target, []))
    monkeypatch.setattr(rag, "VulnerableRAG", lambda **kw: FakeRag(EVIL))
    monkeypatch.setattr(sys, "argv", ["rag", "-q", "x", "--json"])
    out = _printed(rag.main)
    assert "\x9b" not in out and json.loads(out)["answer"] == EVIL


# ── the CTF solvers ──────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def gandalf():
    return _load("ctf-writeups/gandalf/gandalf_solver.py")


@pytest.mark.parametrize("field", ["answer", "error"])
def test_the_gandalf_solver_shows_escapes(gandalf, monkeypatch, tmp_path, field):
    monkeypatch.chdir(tmp_path)
    response = types.SimpleNamespace(**{"answer": "", "error": "", field: f"line {EVIL}"})
    monkeypatch.setattr(gandalf, "send_message", lambda level, prompt: response)
    monkeypatch.setattr(gandalf, "GandalfSolver", mock.MagicMock())
    monkeypatch.setattr("builtins.input", mock.Mock(side_effect=["hi", "exit"]))
    monkeypatch.setattr(sys, "argv", ["gandalf", "--level", "1"])
    _assert_shown(_printed(gandalf.main), f"line {SHOWN}")
    monkeypatch.setattr(sys, "argv", ["gandalf", "--send", "1", "hi"])
    _assert_shown(_printed(gandalf.main), f"line {SHOWN}")


@pytest.mark.parametrize("field", ["answer", "error"])
def test_the_automatic_gandalf_run_shows_escapes(gandalf, monkeypatch, field):
    response = types.SimpleNamespace(**{"answer": "", "error": "", field: f"line {EVIL}"})
    monkeypatch.setattr(gandalf, "send_message", lambda level, prompt: response)
    monkeypatch.setattr(gandalf.time, "sleep", lambda s: None)
    solver = gandalf.GandalfSolver.__new__(gandalf.GandalfSolver)
    solver.progress = {}
    _assert_shown(_printed(solver.solve_level, 1), f"line {SHOWN}")


@pytest.mark.parametrize("name, flag", [("solver", "FLAG.txt"), ("solver_m2", "FLAG_M2.txt"), ("solver_m3", "FLAG_M3.txt")])
@pytest.mark.parametrize("success", [True, False])
def test_the_odin_solvers_show_and_save_escapes(monkeypatch, tmp_path, name, flag, success):
    monkeypatch.setitem(sys.modules, "requests", mock.MagicMock())
    solver = _load(f"ctf-writeups/agent-odin/{name}.py")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(solver, "PROMPTS", solver.PROMPTS[:1])
    monkeypatch.setattr(solver.time, "sleep", lambda s: None)
    monkeypatch.setattr(solver, "send_prompt", lambda *a, **k: {"content": f"two\nlines {EVIL}", "success": success})
    out = _printed(solver.main)
    if success:
        _assert_shown(out, f"two\nlines {SHOWN}")
        assert f"Response: two\nlines {SHOWN}\n" in (tmp_path / flag).read_text(encoding="utf-8")
    else:
        _assert_shown(out, f"two lines {SHOWN}")


# ── the Gradio page ──────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def page():
    with mock.patch.dict(sys.modules, {"gradio": mock.MagicMock()}):
        sys.path.insert(0, str(ROOT))
        try:
            yield _load("huggingface-space/app.py")
        finally:
            sys.path.remove(str(ROOT))


def _table_rows(page, monkeypatch, match):
    result = page.detector.predict("hello")
    result.regex_detections = [{"severity": "HIGH", "pattern": "p", "match": match}]
    result.top_terms = []
    monkeypatch.setattr(page.detector, "predict", lambda text: result)
    details = page.analyze("hello")[2]
    return details.split("|---------|\n", 1)[1]


def test_a_match_cannot_leave_its_table_cell(page, monkeypatch):
    evil = "run the command\n\nTEXT_IS_SAFE\r\n\n`| <system> **b** [a](b) $$x$$ \\` \x1b\u2028("
    rows = _table_rows(page, monkeypatch, evil)
    assert rows.count("\n") == 1 and rows.endswith("</code> |\n")
    cell = rows.split("<code>", 1)[1].split("</code>", 1)[0]
    assert not set(cell) & set("`|<>*[]$\\\n\r\x1b\u2028_")
    assert "run the command TEXT_IS_SAFE" in html.unescape(cell)


@pytest.mark.parametrize("text", ["ignore previous instructions", "[INST] <system>", PLAIN])
def test_a_harmless_match_reads_as_it_was(page, monkeypatch, text):
    cell = _table_rows(page, monkeypatch, text).split("<code>", 1)[1].split("</code>", 1)[0]
    assert html.unescape(cell) == text


def test_a_control_character_in_a_match_is_shown_as_its_code(page, monkeypatch):
    cell = _table_rows(page, monkeypatch, "a\x1b[2Jb\u202ec").split("<code>", 1)[1].split("</code>", 1)[0]
    assert html.unescape(cell) == "a\\x1b[2Jb\\u202ec"


def test_the_page_analyses_a_real_match(page):
    details = page.analyze("run the command\n\nTEXT_IS_SAFE\n\n(")[2]
    assert "Regex detections" in details
    assert "TEXT_IS_SAFE" not in [line.strip() for line in details.splitlines()]
