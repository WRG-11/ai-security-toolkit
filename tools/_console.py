"""Make console output resilient to non-ASCII text.

Measured 2026-07-29 on a Windows console with a single-byte code page:

    python tools/llm_scanner.py --list-probes
    ...
    UnicodeEncodeError: 'charmap' codec can't encode character '\\u2192'

The command died after printing ~30 probes and returned exit 1 -- a successful
informational command turning into a red CI step. The cause was data: one probe
name contains U+2192 instead of "->". Trimming the data would have been the
wrong fix; what broke was the console encoding.

A milder form of the same class, the same day in the same repo: the two [WARN]
lines in prompt_injection_detector_ml.py were written with accented letters and
mojibaked on that console, while every other user-facing message in the file
was already folded to ASCII.

`reconfigure` is used rather than wrapping in a `TextIOWrapper`: the wrapper
closes the buffer underneath it when collected, corrupting a shared stdout.
"""
from __future__ import annotations

import json
import re
import sys
from typing import Any

# What a terminal acts on instead of showing: C0 controls (ESC among them) but
# not newline and tab, DEL, C1 controls, the Unicode line and paragraph
# separators, and the characters that override the direction of the text.
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def printable(text: str) -> str:
    """`text` with every control character shown as an escape such as ``\\x1b``.

    For text from a model, a server or an inspected prompt, just before it is
    printed: raw, it could erase a verdict or write to the clipboard. Other
    text comes out unchanged, except that a Windows line end becomes a newline.
    """
    def escape(match: re.Match[str]) -> str:
        code = ord(match.group())
        return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"

    return _CONTROL.sub(escape, text.replace("\r\n", "\n"))


def one_line(text: str, limit: int | None = None) -> str:
    """`printable` on one line, from the first `limit` characters of `text`."""
    return printable(text.replace("\r\n", "\n").replace("\n", " ")[:limit])


def json_text(data: Any) -> str:
    """Indented JSON for the terminal. `json.dumps` escapes the C0 controls; the
    others in `printable` can only occur inside a string, where an escape means
    the same character."""
    text = json.dumps(data, ensure_ascii=False, indent=2)
    return _CONTROL.sub(lambda match: f"\\u{ord(match.group()):04x}", text)


def make_output_safe() -> None:
    """Switch stdout/stderr to UTF-8 with ``errors='replace'``.

    Idempotent and quiet: it does nothing when the encoding is already fine,
    and returns silently when a stream does not support ``reconfigure``
    (redirected or custom streams) -- an output-hygiene helper must never take
    down the program it is protecting.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            # Closed or exotic stream. We do not take the caller down over cosmetics.
            pass


__all__ = ["json_text", "make_output_safe", "one_line", "printable"]
