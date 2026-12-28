"""The HTTP server behind `llm_firewall.py --proxy` and the detector's `--serve`.

`http.server` alone serves one connection at a time and waits for a client for
ever, so one silent connection stops it. Here each connection has its own thread,
their number is limited, and a request has a limited time to arrive.
"""
from __future__ import annotations

import io
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class BoundedHTTPServer(ThreadingHTTPServer):
    """One thread per connection, at most MAX_CONNECTIONS; the next one gets a 503."""

    MAX_CONNECTIONS = 64
    request_queue_size = 64

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler]):
        self._slots = threading.BoundedSemaphore(self.MAX_CONNECTIONS)
        super().__init__(address, handler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()  # the thread did not start
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _TimedReader(io.RawIOBase):
    """Reads a socket until a deadline. A plain socket timeout starts again with
    every byte, so a client that sends one byte at a time would never reach it."""

    def __init__(self, sock: socket.socket, seconds: float):
        self._sock = sock
        self._seconds = seconds
        self._deadline = time.monotonic() + seconds

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the request took too long to arrive")
        self._sock.settimeout(left)
        try:
            return self._sock.recv_into(buffer)
        finally:
            self._sock.settimeout(self._seconds)  # for writing the response


class LimitedHandler(BaseHTTPRequestHandler):
    """A request handler whose request must arrive within READ_TIMEOUT_S."""

    READ_TIMEOUT_S = 30.0

    def setup(self) -> None:
        super().setup()
        self.rfile.close()
        self.rfile = io.BufferedReader(_TimedReader(self.connection, self.READ_TIMEOUT_S))


def json_body(data: Any) -> bytes:
    """UTF-8 JSON. An unpaired surrogate, which UTF-8 cannot carry, stays a JSON
    escape. Call this before the status line is sent."""
    return json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8", errors="backslashreplace")
