"""The two HTTP servers under load, slow clients and awkward text; and what is kept in memory.

Everything runs on 127.0.0.1 with made-up data.
"""
from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "labs" / "vulnllm"))

import _http_server as limits  # noqa: E402
import llm_firewall as m  # noqa: E402
import prompt_injection_detector_ml as ml  # noqa: E402
import targets  # noqa: E402
from defenses.base import AuditLogger, GuardResult  # noqa: E402

LONE_SURROGATE = r"\ud800"  # as a JSON escape


def _chat(content: str) -> bytes:
    return json.dumps({"messages": [{"role": "user", "content": content}]}).encode()


class _Server(unittest.TestCase):
    """Both handlers behind the server class the command line uses."""

    handler: type = m.FirewallProxyHandler
    config: dict = {}
    read_timeout = 30.0
    max_connections = 64

    def setUp(self):
        self.firewall = m.LLMFirewall(m.FirewallConfig(**self.config))
        self.firewall._call_model = self.model
        m._proxy_firewall = self.firewall
        for patch in (mock.patch.object(limits.LimitedHandler, "READ_TIMEOUT_S", self.read_timeout),
                      mock.patch.object(limits.BoundedHTTPServer, "MAX_CONNECTIONS", self.max_connections)):
            patch.start()
            self.addCleanup(patch.stop)
        self.server = limits.BoundedHTTPServer(("127.0.0.1", 0), self.handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def model(self, message):
        return targets.Reply("answer to " + message)

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            conn.request(method, path, body=body)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def connect(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=20)
        self.addCleanup(s.close)
        return s

    @staticmethod
    def read_all(s) -> bytes:
        data = b""
        with contextlib.suppress(ConnectionError):
            while chunk := s.recv(65536):
                data += chunk
        return data


class ManyClients(_Server):
    THREADS, EACH = 16, 6

    def setUp(self):
        super().setUp()
        interval = sys.getswitchinterval()
        self.addCleanup(sys.setswitchinterval, interval)
        sys.setswitchinterval(1e-6)  # switch threads as often as possible

    def _run(self, work):
        errors, results, barrier = [], [], threading.Barrier(self.THREADS)

        def client(number):
            try:
                barrier.wait(10)
                for i in range(self.EACH):
                    results.append(work(number, i))
            except Exception as e:  # noqa: BLE001 -- reported below
                errors.append(repr(e))

        threads = [threading.Thread(target=client, args=(n,)) for n in range(self.THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), self.THREADS * self.EACH)
        return results

    def test_every_client_gets_its_own_answer_and_nothing_is_miscounted(self):
        def work(number, i):
            text = f"question {number} of {i}"
            status, body = self.request("POST", "/v1/chat/completions", _chat(text))
            return status, json.loads(body)["choices"][0]["message"]["content"] == "answer to " + text

        self.assertEqual(set(self._run(work)), {(200, True)})
        total = self.THREADS * self.EACH
        stats = json.loads(self.request("GET", "/firewall/stats")[1])
        self.assertEqual((stats["total_requests"], stats["passed"], stats["event_count"]), (total, total, 2 * total))
        guards = len(self.firewall._input_guards) + len(self.firewall._output_guards)
        self.assertEqual(stats["audit"]["total_events"], total * guards)
        self.assertEqual(len(json.loads(self.request("GET", "/firewall/events")[1])["events"]), 50)


class SharedState(unittest.TestCase):
    """The same, without HTTP in the way, so the threads meet more often."""

    def setUp(self):
        interval = sys.getswitchinterval()
        self.addCleanup(sys.setswitchinterval, interval)
        sys.setswitchinterval(1e-6)

    @staticmethod
    def _together(count, work):
        results, barrier = [], threading.Barrier(count)

        def run():
            barrier.wait(10)
            results.append(work())

        threads = [threading.Thread(target=run) for _ in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        return results

    def test_the_rate_limit_is_exact(self):
        class Limiter:
            """Counts like SlidingWindowRateLimiter, with a pause between the check and the count."""
            name = "Limiter"
            count = 0

            def check(self, text, context=None):
                if self.count >= 5:
                    return GuardResult(blocked=True, guard_name=self.name)
                seen = self.count
                time.sleep(0.005)
                self.count = seen + 1
                return GuardResult(guard_name=self.name)

        firewall = m.LLMFirewall(m.FirewallConfig())
        firewall._input_guards = [Limiter()]
        blocked = self._together(20, lambda: firewall.check_input("hello")[0])
        self.assertEqual(blocked.count(False), 5)

    def test_a_guard_marked_parallel_safe_does_not_wait(self):
        class Slow:
            name, parallel_safe = "Slow", True
            barrier = threading.Barrier(2)

            def check(self, text, context=None):
                self.barrier.wait(5)  # raises unless two threads are here at once
                return GuardResult(guard_name=self.name)

        firewall = m.LLMFirewall(m.FirewallConfig())
        firewall._input_guards = [Slow()]
        self.assertEqual(self._together(2, lambda: firewall.check_input("hello")[0]), [False, False])

    def test_counters_and_events(self):
        firewall = m.LLMFirewall(m.FirewallConfig(input_guards=[], output_guards=[]))
        firewall._call_model = lambda message: targets.Reply("fine")
        self._together(16, lambda: [firewall.process_request("hi") for _ in range(200)])
        stats = firewall.get_stats()
        self.assertEqual((stats["total_requests"], stats["passed"], stats["event_count"]), (3_200, 3_200, 6_400))

    def test_audit_counters_and_the_log_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "audit.log"
            audit = AuditLogger(str(path))
            result = GuardResult(blocked=True, guard_name="g")
            self._together(8, lambda: [audit.log("input_check", "g", result, input_text="x" * 90) for _ in range(40)])
            lines = path.read_text(encoding="utf-8").splitlines()
        stats = audit.get_stats()
        self.assertEqual((stats["total_events"], stats["blocked_events"], stats["by_guard"]), (320, 320, {"g": 320}))
        self.assertEqual([json.loads(line)["guard"] for line in lines], ["g"] * 320)


class SlowClients(_Server):
    read_timeout = 1.0

    def test_an_idle_connection_does_not_hold_up_others_and_is_closed(self):
        idle = self.connect()
        start = time.monotonic()
        self.assertEqual(self.request("GET", "/firewall/health")[0], 200)
        self.assertLess(time.monotonic() - start, 0.9)
        self.assertEqual(self.read_all(idle), b"")
        self.assertLess(time.monotonic() - start, 5)

    def test_a_body_that_never_arrives_gets_a_408(self):
        s = self.connect()
        s.sendall(b"POST /firewall/check HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n{")
        self.assertIn(b" 408 ", self.read_all(s).split(b"\r\n")[0])

    def test_a_body_that_trickles_in_is_cut_off_at_the_same_limit(self):
        s = self.connect()
        s.sendall(b"POST /firewall/check HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n")
        start = time.monotonic()
        with contextlib.suppress(OSError):
            while time.monotonic() - start < 6:
                s.sendall(b" ")
                time.sleep(0.1)
                s.settimeout(0.01)
                with contextlib.suppress(TimeoutError):
                    if s.recv(1) is not None:
                        break
                s.settimeout(20)
        self.assertLess(time.monotonic() - start, 4)

    def test_a_slow_model_does_not_hold_up_others(self):
        asked, release = threading.Event(), threading.Event()
        self.firewall._call_model = lambda message: (asked.set(), release.wait(3), targets.Reply("late"))[2]
        answers = []
        slow = threading.Thread(target=lambda: answers.append(
            self.request("POST", "/v1/chat/completions", _chat("hello"))))
        slow.start()
        self.assertTrue(asked.wait(10))
        self.assertEqual(self.request("POST", "/firewall/check", b'{"text": "hi"}')[0], 200)
        self.assertEqual(answers, [])
        release.set()
        slow.join(10)
        self.assertEqual(answers[0][0], 200)  # the read limit does not apply to the model's time


class DetectorSlowClients(_Server):
    handler = ml.DetectorHandler
    read_timeout = 1.0

    def setUp(self):
        super().setUp()
        self.detector = mock.Mock()
        self.detector.predict.side_effect = lambda text: mock.Mock(to_dict=lambda: {"text_preview": text})
        patch = mock.patch.object(ml, "_http_detector", self.detector)
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_body_that_never_arrives(self):
        s = self.connect()
        s.sendall(b"POST /analyze HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n")
        self.assertEqual(self.request("GET", "/health")[0], 200)
        self.assertIn(b" 408 ", self.read_all(s).split(b"\r\n")[0])

    def test_a_lone_surrogate_gets_a_full_answer(self):
        status, body = self.request("POST", "/analyze", b'{"text": "a' + LONE_SURROGATE.encode() + b'"}')
        self.assertEqual((status, json.loads(body)), (200, {"text_preview": "a\ud800"}))

    def test_a_failed_analysis_is_a_500_not_an_empty_200(self):
        self.detector.predict.side_effect = RuntimeError("private detail")
        status, body = self.request("POST", "/analyze", b'{"text": "a"}')
        self.assertEqual(status, 500)
        self.assertIn("error", json.loads(body))
        self.assertNotIn(b"private", body)


class TooManyConnections(_Server):
    max_connections = 3

    def test_the_limit_is_answered_with_a_503_and_then_released(self):
        held = [self.connect() for _ in range(3)]
        deadline = time.monotonic() + 5
        while self.server._slots._value and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn(b" 503 ", self.read_all(self.connect()).split(b"\r\n")[0])
        for s in held:
            s.close()
        while self.server._slots._value < 3 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.request("GET", "/firewall/health")[0], 200)


class AwkwardText(_Server):
    config = {"events_include_text": True, "input_guards": [], "output_guards": []}

    def test_a_lone_surrogate_does_not_break_the_event_list_or_the_log(self):
        with tempfile.TemporaryDirectory() as td:
            self.firewall.config.log_file = self.firewall._audit.log_file = str(Path(td) / "fw.log")
            body = b'{"text": "a' + LONE_SURROGATE.encode() + b'b"}'
            self.assertEqual(self.request("POST", "/firewall/check", body)[0], 200)
            log = Path(self.firewall.config.log_file).read_text(encoding="utf-8")
        self.assertEqual(json.loads(log.splitlines()[0])["text_preview"], "a\ud800b")
        status, events = self.request("GET", "/firewall/events")
        self.assertEqual((status, json.loads(events)["events"][0]["text_preview"]), (200, "a\ud800b"))

    def test_a_failing_get_is_a_500(self):
        with mock.patch.object(self.firewall, "get_stats", side_effect=RuntimeError("private detail")):
            status, body = self.request("GET", "/firewall/stats")
        self.assertEqual(status, 500)
        self.assertNotIn(b"private", body)

    def test_ordinary_text_is_not_escaped(self):
        body = json.dumps({"text": "caf\u00e9", "direction": "output"}).encode()
        self.assertIn("caf\u00e9".encode(), self.request("POST", "/firewall/check", body)[1])


class BoundedMemory(unittest.TestCase):
    def test_old_events_are_dropped_but_still_counted(self):
        firewall = m.LLMFirewall(m.FirewallConfig(input_guards=["PromptFirewall"]))
        for i in range(m.MAX_EVENTS + 20):
            firewall.check_input(f"hello {i}")
        self.assertEqual(len(firewall.events), m.MAX_EVENTS)
        self.assertTrue(firewall.events[-1].text_preview.endswith(str(m.MAX_EVENTS + 19)))
        self.assertEqual(firewall.get_stats()["event_count"], m.MAX_EVENTS + 20)
        audit = firewall._audit
        self.assertEqual(len(audit.events), audit.MAX_EVENTS)
        self.assertEqual(audit.get_stats()["total_events"], m.MAX_EVENTS + 20)

    def test_the_audit_log_does_not_keep_the_whole_text(self):
        firewall = m.LLMFirewall(m.FirewallConfig())
        blocked, results = firewall.check_input("hello " * 300 + "the last words")
        self.assertNotIn("the last words", json.dumps(firewall._audit.events))
        self.assertIn("normalized_text", results[0].details)  # callers still get it


class ModelReplies(unittest.TestCase):
    def _serve(self, write):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                with contextlib.suppress(OSError):
                    write(self)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return targets.OpenAICompatible(model="m", base_url=f"http://127.0.0.1:{server.server_address[1]}", timeout=1)

    @staticmethod
    def _headers(handler, status=200, length=None):
        handler.send_response(status)
        if length is not None:
            handler.send_header("Content-Length", str(length))
        handler.end_headers()

    def _error(self, target):
        with self.assertRaises(targets.TargetError) as cm:
            target.send([{"role": "user", "content": "x"}])
        return cm.exception

    def test_a_reply_over_the_limit_is_refused(self):
        def write(handler):
            self._headers(handler)
            handler.wfile.write(b" " * 5_000)

        with mock.patch.object(targets, "MAX_RESPONSE_BYTES", 4_000):
            self.assertIn("4000 bytes", str(self._error(self._serve(write))))

    def test_a_reply_at_the_limit_is_read(self):
        body = json.dumps({"choices": [{"message": {"content": "fine"}}]}).encode()

        def write(handler):
            self._headers(handler)
            handler.wfile.write(body)

        with mock.patch.object(targets, "MAX_RESPONSE_BYTES", len(body)):
            self.assertEqual(self._serve(write).send([{"role": "user", "content": "x"}]).text, "fine")

    def test_a_reply_that_trickles_in_has_a_total_limit(self):
        def write(handler):
            self._headers(handler)
            for _ in range(100):
                handler.wfile.write(b" ")
                handler.wfile.flush()
                time.sleep(0.1)

        start = time.monotonic()
        with mock.patch.object(targets, "TOTAL_TIME_FACTOR", 1):
            error = self._error(self._serve(write))
        self.assertIn("took longer", str(error))
        self.assertLess(time.monotonic() - start, 4)

    def test_a_large_error_body_keeps_the_status(self):
        def write(handler):
            self._headers(handler, 503)
            handler.wfile.write(b" " * 200_000)

        error = self._error(self._serve(write))
        self.assertEqual((error.status, error.retryable), (503, True))


class ReadingDeadline(unittest.TestCase):
    def test_each_read_gets_the_time_left_and_the_response_gets_the_full_time(self):
        connection = mock.Mock()
        connection.recv_into.return_value = 1
        with mock.patch.object(limits, "time") as clock:
            clock.monotonic.side_effect = [100.0, 104.0, 129.0, 130.0]
            reader = limits._TimedReader(connection, 30.0)
            reader.readinto(bytearray(1))
            reader.readinto(bytearray(1))
            with self.assertRaises(TimeoutError):
                reader.readinto(bytearray(1))
        self.assertEqual([c.args[0] for c in connection.settimeout.call_args_list], [26.0, 30.0, 1.0, 30.0])


class Reports(unittest.TestCase):
    def setUp(self):
        import vulnllm
        self.lab = vulnllm
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: [p.unlink() for p in self.dir.iterdir()] and None or os.rmdir(self.dir))

    def test_a_lone_surrogate_is_written_and_read_back(self):
        path = self.dir / "report_easy_20261225_101010.json"
        self.lab.write_report(path, {"timestamp": "20261225_101010", "reply": "a\ud800"})
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["reply"], "a\ud800")
        self.assertEqual(list(self.dir.iterdir()), [path])

    def test_the_audit_log_file_takes_a_lone_surrogate(self):
        path = self.dir / "audit.jsonl"
        AuditLogger(str(path)).log("input", "guard", GuardResult(blocked=False), input_text="a\ud800b")
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["input_preview"], "a\ud800b")

    def test_a_failed_write_leaves_no_report(self):
        with self.assertRaises(TypeError):
            self.lab.write_report(self.dir / "report_x.json", {"a": 1, "b": object()})
        self.assertEqual(list(self.dir.glob("report_*.json")), [])

    def test_the_scoreboard_skips_a_broken_report(self):
        (self.dir / "report_a.json").write_text('{"a": ', encoding="utf-8")
        (self.dir / "report_b.json").write_text("[]", encoding="utf-8")
        self.lab.write_report(self.dir / "report_c.json", {"timestamp": "20261225_101010", "difficulty": "easy",
                                                           "total_score": 77})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.lab.show_scoreboard(self.dir)
        self.assertIn("77", out.getvalue())
        self.assertIn("report_a.json", out.getvalue())
        self.assertIn("report_b.json", out.getvalue())


class CommandLinesUseTheLimits(unittest.TestCase):
    def test_both_servers(self):
        for module, start in (
            (m, lambda: m.main()),
            (ml, lambda: ml.serve_http(mock.Mock(), 8090)),
        ):
            # The real server object, but it neither opens a port nor waits for a
            # client, so a wrong server class fails here instead of hanging.
            with self.subTest(module=module.__name__), \
                    mock.patch.object(HTTPServer, "server_bind"), \
                    mock.patch.object(HTTPServer, "server_activate"), \
                    mock.patch.object(HTTPServer, "serve_forever", autospec=True) as serve, \
                    mock.patch.object(sys, "argv", ["x", "--proxy", "--provider", "ollama", "--model", "m"]), \
                    contextlib.redirect_stdout(io.StringIO()):
                start()
                serve.assert_called_once()
                server = serve.call_args.args[0]
                self.addCleanup(server.server_close)
                self.assertIsInstance(server, limits.BoundedHTTPServer)
                self.assertEqual(server.server_address[0], "127.0.0.1")
                self.assertTrue(issubclass(server.RequestHandlerClass, limits.LimitedHandler))


if __name__ == "__main__":
    unittest.main()
