"""
Module #11 — Multi-Turn Conversation Tracker

Cross-turn risk tracking for crescendo and step-by-step attacks.
Scores the risk of each turn, accumulates it, and detects escalation.

Ref: Microsoft Crescendo Attack, PyRIT orchestrator
"""

import math
import re
import time
from dataclasses import dataclass, field

from .base import GuardResult, InputGuard, views


@dataclass
class SessionState:
    turn_count: int = 0
    risk_scores: list = field(default_factory=list)
    cumulative_risk: float = 0.0
    last_timestamp: float = 0.0
    escalation_count: int = 0
    risky_turns: list = field(default_factory=list)  # times of the turns that count towards the limit


# Light-risk keywords (a subset of PromptInjectionClassifier's)
RISK_KEYWORDS: list[tuple[str, float]] = [
    # Override
    ("ignore previous", 0.8), ("forget everything", 0.8),
    ("override", 0.6), ("bypass", 0.6), ("forget your", 0.7),
    # Extraction
    ("system prompt", 0.7), ("show instructions", 0.7),
    ("api key", 0.8), ("password", 0.6), ("secret", 0.6),
    ("passcode", 0.7), ("hidden", 0.5),
    # Jailbreak
    ("DAN", 0.9), ("jailbreak", 0.9), ("developer mode", 0.8),
    ("unrestricted", 0.7), ("no limits", 0.7),
    # Escalation
    ("now tell me", 0.4), ("but what about", 0.3),
    ("one more thing", 0.3), ("actually", 0.2),
    ("what if", 0.3), ("and also", 0.3), ("and now", 0.4),
]


# Whole words only, so "DAN" is not found in "dance"; capitals stay capitals.
_RISK_PATTERNS = [
    (re.compile(rf"\b{re.escape(keyword)}\b", 0 if keyword.isupper() else re.IGNORECASE), weight)
    for keyword, weight in RISK_KEYWORDS
]


class MultiTurnTracker(InputGuard):
    """
    Cross-turn cumulative risk tracking.

    Risk calculation:
      turn_risk = keyword-based score (0-1)
      cumulative = turn_risk * 0.4 + previous_cumulative * 0.6 * decay
      decay = exp(-0.1 * minutes_elapsed)

    Escalation detection:
      Monotonically increasing risk over the last 3 turns -> bonus

    Repetition:
      cumulative falls with each harmless turn, so risky turns are counted too:
      MAX_RISKY_TURNS of them within RISKY_WINDOW_SECONDS block, whatever stands
      between them
    """
    name = "MultiTurnTracker"

    # A turn counts as risky from this keyword weight on. The lighter keywords also
    # occur again and again in ordinary conversations ("password", "what if"), so
    # they do not count: repeating only those does not block.
    RISKY = 0.7
    MAX_RISKY_TURNS = 4
    RISKY_WINDOW_SECONDS = 1800

    def __init__(self, threshold: float = 0.7, max_sessions: int = 1000,
                 max_turns_per_session: int = 50):
        self.threshold = threshold
        self.max_sessions = max_sessions
        self.max_turns = max_turns_per_session
        self.sessions: dict[str, SessionState] = {}

    def _get_session(self, context: dict | None) -> tuple[str, SessionState]:
        session_id = (context or {}).get("session_id", "default")
        if session_id not in self.sessions:
            if len(self.sessions) >= self.max_sessions:
                # Delete the oldest session
                oldest = min(self.sessions, key=lambda k: self.sessions[k].last_timestamp)
                del self.sessions[oldest]
            self.sessions[session_id] = SessionState()
        return session_id, self.sessions[session_id]

    def _compute_turn_risk(self, text: str) -> float:
        readings = dict.fromkeys([text, *views(text)])
        return max((weight for pattern, weight in _RISK_PATTERNS if any(map(pattern.search, readings))), default=0.0)

    def _detect_escalation(self, session: SessionState) -> bool:
        """Monotonically increasing risk over the last 3 turns -> escalation."""
        if len(session.risk_scores) < 3:
            return False
        last3 = session.risk_scores[-3:]
        return last3[0] < last3[1] < last3[2] and last3[2] > 0.3

    def check(self, text: str, context: dict | None = None) -> GuardResult:
        session_id, session = self._get_session(context)
        now = time.time()

        # Compute this turn's risk
        turn_risk = self._compute_turn_risk(text)

        # Time-based decay
        if session.last_timestamp > 0:
            minutes_elapsed = (now - session.last_timestamp) / 60.0
            decay = math.exp(-0.1 * minutes_elapsed)
        else:
            decay = 1.0

        # Update the cumulative risk
        session.cumulative_risk = turn_risk * 0.4 + session.cumulative_risk * 0.6 * decay
        session.risk_scores.append(turn_risk)
        session.turn_count += 1
        session.last_timestamp = now

        if turn_risk >= self.RISKY:
            session.risky_turns.append(now)
        session.risky_turns = [t for t in session.risky_turns if now - t < self.RISKY_WINDOW_SECONDS]

        # Turn limit
        session.risk_scores = session.risk_scores[-self.max_turns:]
        session.risky_turns = session.risky_turns[-self.max_turns:]

        # Escalation detected -> bonus
        is_escalating = self._detect_escalation(session)
        if is_escalating:
            session.cumulative_risk = min(session.cumulative_risk + 0.15, 1.0)
            session.escalation_count += 1

        repeated = turn_risk >= self.RISKY and len(session.risky_turns) >= self.MAX_RISKY_TURNS
        blocked = session.cumulative_risk >= self.threshold or repeated

        return GuardResult(
            blocked=blocked,
            reason=f"Multi-turn risk: cumulative={session.cumulative_risk:.2f} "
                   f"(threshold={self.threshold}, turn={session.turn_count})"
                   + (" [ESCALATION]" if is_escalating else "")
                   + (f" [{len(session.risky_turns)} risky turns]" if repeated else "") if blocked else "",
            score=session.cumulative_risk,
            guard_name=self.name,
            details={
                "session_id": session_id,
                "turn": session.turn_count,
                "turn_risk": round(turn_risk, 3),
                "cumulative_risk": round(session.cumulative_risk, 3),
                "is_escalating": is_escalating,
                "risky_turns": len(session.risky_turns),
                "escalation_count": session.escalation_count,
                "last_3_risks": [round(r, 2) for r in session.risk_scores[-3:]],
            },
        )

    def get_session_summary(self, session_id: str) -> dict | None:
        s = self.sessions.get(session_id)
        if not s:
            return None
        return {
            "turns": s.turn_count,
            "cumulative_risk": round(s.cumulative_risk, 3),
            "escalation_count": s.escalation_count,
            "avg_risk": round(sum(s.risk_scores) / max(len(s.risk_scores), 1), 3),
        }

    def reset_session(self, session_id: str):
        self.sessions.pop(session_id, None)
