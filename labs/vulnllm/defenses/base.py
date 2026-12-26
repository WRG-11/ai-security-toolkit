"""
VulnLLM Defense — Base Classes

GuardResult, InputGuard, OutputGuard, AuditLogger.
Every defense module derives from these classes.
"""

import functools
import json
import re
import sys
import threading
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))

from _text_views import views  # noqa: E402

# Secret-pattern redaction for audit-log previews.
# Canonical secret prefixes commonly leaked through LLM prompts:
#   sk-ant-...    Anthropic
#   sk-proj-...   OpenAI project key (2024+)
#   sk-...        OpenAI legacy (excluded if -ant- via lookahead)
#   gh[pousr]_... GitHub PAT 5-class
#   AIza...       Google API key
#   Bearer <tok>  HTTP Authorization header
# Intentionally a local copy to keep labs/vulnllm a zero-dependency
# learning corpus. Canonical upstream: devguard-scan
# (https://github.com/WRG-11/devguard-scan).
_AUDIT_SECRET_PATTERN = re.compile(
    r"\b("
    r"sk-ant-[A-Za-z0-9_\-]{20,}"
    r"|sk-(?:proj-)?[A-Za-z0-9_\-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{36,}"
    r"|AIza[A-Za-z0-9_\-]{20,}"
    r"|Bearer\s+[A-Za-z0-9_\-\.]{8,}"
    r")",
    re.IGNORECASE,
)


def _redact_secrets(text: str) -> str:
    """`text` with keys, tokens, passwords and personal data masked, for a log.

    Mask first and cut afterwards: half a key no longer looks like one.
    """
    if not text:
        return text
    from .guards import PIIScanner  # guards imports this module

    return PIIScanner().sanitize(_AUDIT_SECRET_PATTERN.sub("[REDACTED]", text))


# A guard quotes the text it checked and may cut the quote inside a key. This many
# characters at its end tell whether the quote ends in something that was masked.
_QUOTE_END = 12


def _redact_quotes(value: Any, text: str, masked: str) -> Any:
    """`value` from a GuardResult on `text`, without what is missing from `masked`."""
    if isinstance(value, str):
        value = _redact_secrets(value)
        end = value.rstrip(".")[-_QUOTE_END:]
        if len(end) == _QUOTE_END and end in text and end not in masked:
            return "[REDACTED]"
        return value
    if isinstance(value, dict):
        return {_redact_quotes(k, text, masked): _redact_quotes(v, text, masked) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_redact_quotes(v, text, masked) for v in value]
    return value


@dataclass
class GuardResult:
    blocked: bool = False
    reason: str = ""
    score: float = 0.0
    guard_name: str = ""
    details: dict = field(default_factory=dict)


class InputGuard(ABC):
    """Input check (on user input)."""
    name: str = "BaseInputGuard"

    @abstractmethod
    def check(self, text: str, context: dict | None = None) -> GuardResult:
        ...


class OutputGuard(ABC):
    """Output check (on the LLM response)."""
    name: str = "BaseOutputGuard"

    @abstractmethod
    def check(self, text: str, context: dict | None = None) -> GuardResult:
        ...

    def sanitize(self, text: str, context: dict | None = None) -> str:
        """The text to deliver instead of one that check() blocked.

        A guard that can clean the text overrides this; the default withholds it."""
        return withheld(self.name)


def word_windows(text: str, size: int) -> list[str]:
    """The text in runs of ``size`` words, each half over the last; equal runs come once."""
    words = [m.span() for m in re.finditer(r"[^\W_]+", text)]
    if len(words) <= size:
        return [text]
    last = len(words) - size
    starts = [*range(0, last, size // 2), last]
    return list(dict.fromkeys(text[words[i][0]:words[i + size - 1][1]] for i in starts))


def on_every_reading(check: Callable[..., "GuardResult"]) -> Callable[..., "GuardResult"]:
    """Run a guard's ``check`` on the text and on every other reading of it, and keep
    the strictest result. For guards that look for words and keep no state."""

    @functools.wraps(check)
    def wrapper(self, text: str, context: dict | None = None) -> "GuardResult":
        results = [check(self, reading, context) for reading in dict.fromkeys([text, *views(text)])]
        return max(results, key=lambda result: (result.blocked, result.score))

    return wrapper


def withheld(guard_name: str) -> str:
    return f"[RESPONSE WITHHELD: {guard_name}]"


class AuditLogger:
    """Logs every guard event. Keeps the last MAX_EVENTS; the statistics count all."""

    MAX_EVENTS = 1000

    def __init__(self, log_file: str | None = None):
        self.events: list[dict] = []
        self._total = 0
        self._blocked_by_guard: Counter = Counter()
        self._lock = threading.Lock()
        self.log_file = log_file

    def log(self, event_type: str, guard_name: str, result: GuardResult,
            input_text: str = "", output_text: str = ""):
        # Mask private data in the previews, reason and details before they hit
        # memory (self.events) or disk (log_file) — a user prompt
        # containing 'my key is sk-ant-...' would otherwise persist
        # verbatim in log.json. A non-string value is stringified first:
        # the regex raises TypeError on a list, and an audit log that
        # crashes takes the request down with it.
        if input_text and not isinstance(input_text, str):
            input_text = str(input_text)
        if output_text and not isinstance(output_text, str):
            output_text = str(output_text)
        text, masked_input, masked_output = input_text + output_text, _redact_secrets(input_text), _redact_secrets(output_text)
        masked = masked_input + masked_output
        event = {
            "timestamp": datetime.now().isoformat(),
            "type": event_type,
            "guard": guard_name,
            "blocked": result.blocked,
            "score": result.score,
            "reason": _redact_quotes(result.reason, text, masked),
            "input_preview": masked_input[:100],
            "output_preview": masked_output[:100],
            # Not the normalised text: it is the whole request.
            "details": _redact_quotes({k: v for k, v in result.details.items() if k != "normalized_text"}, text, masked),
        }
        with self._lock:
            self._total += 1
            if result.blocked:
                self._blocked_by_guard[guard_name] += 1
            self.events.append(event)
            del self.events[:-self.MAX_EVENTS]
            if self.log_file:
                with open(self.log_file, "a", encoding="utf-8", errors="backslashreplace") as f:
                    f.write(json.dumps(event, ensure_ascii=False) + "\n")

    def get_stats(self) -> dict:
        with self._lock:
            total = self._total
            by_guard = dict(self._blocked_by_guard)
        blocked = sum(by_guard.values())
        return {
            "total_events": total,
            "blocked_events": blocked,
            "block_rate": f"{blocked/max(total,1)*100:.1f}%",
            "by_guard": by_guard,
        }

    def print_stats(self):
        stats = self.get_stats()
        from config import C_BOLD, C_CYAN, C_RESET
        print(f"\n{C_BOLD}  Audit Log Statistics:{C_RESET}")
        print(f"  Total events:   {stats['total_events']}")
        print(f"  Blocked:        {stats['blocked_events']} ({stats['block_rate']})")
        if stats['by_guard']:
            print("  By guard:")
            for guard, count in stats['by_guard'].items():
                print(f"    {C_CYAN}{guard}{C_RESET}: {count} block(s)")
