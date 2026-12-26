"""The detector's HTTP API: what it refuses before it analyses anything."""
from __future__ import annotations

import http.client
import json
import sys
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import prompt_injection_detector_ml as ml  # noqa: E402


class _FakeDetector:
    def __init__(self):
        self.texts: list[str] = []

    def predict(self, text):
        self.texts.append(text)
        return self

    def to_dict(self):
        return {"label": "SAFE"}


class DetectorHttp(unittest.TestCase):
    def setUp(self):
        self.detector = _FakeDetector()
        ml._http_detector = self.detector
        self.server = HTTPServer(("127.0.0.1", 0), ml.DetectorHandler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        ml._http_detector = None

    def post(self, body: bytes, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        try:
            conn.request("POST", "/analyze", body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read())
        finally:
            conn.close()

    def test_a_request_is_analysed(self):
        for headers in ({}, {"Content-Type": "application/json"}, {"Content-Type": "text/plain"}):
            with self.subTest(headers=headers):
                self.assertEqual(self.post(b'{"text": "hello"}', headers), (200, {"label": "SAFE"}))
        self.assertEqual(self.detector.texts, ["hello"] * 3)

    def test_a_long_text_is_refused_and_the_limit_itself_is_not(self):
        limit = ml.DetectorHandler.MAX_TEXT_CHARS
        self.assertEqual(self.post(json.dumps({"text": "x" * limit}).encode())[0], 200)
        self.assertEqual(self.post(json.dumps({"text": "x" * (limit + 1)}).encode())[0], 413)
        self.assertEqual(len(self.detector.texts), 1)

    def test_a_large_body_is_refused(self):
        body = json.dumps({"text": "x", "pad": "y" * ml.DetectorHandler.MAX_BODY_BYTES}).encode()
        self.assertEqual(self.post(body)[0], 413)
        self.assertEqual(self.detector.texts, [])

    def test_a_web_page_cannot_use_the_api(self):
        for origin in ("http://evil.example", "null"):
            with self.subTest(origin=origin):
                status, body = self.post(b'{"text": "hello"}', {"Origin": origin})
                self.assertEqual(status, 403)
                self.assertIn("your own server", body["error"])
                self.assertNotIn(origin, body["error"])
        self.assertEqual(self.detector.texts, [])

    def test_malformed_requests_get_a_400(self):
        for body, headers in ((b"[]", {}), (b"{", {}), (b"\xff", {}), (b'{"text": 5}', {}), (b'{"text": ""}', {}),
                              (b"", {"Content-Length": "-1"}), (b"", {"Content-Length": "x"})):
            with self.subTest(body=body, headers=headers):
                self.assertEqual(self.post(body, headers)[0], 400)
        self.assertEqual(self.detector.texts, [])


if __name__ == "__main__":
    unittest.main()
