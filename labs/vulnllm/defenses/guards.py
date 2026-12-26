"""
VulnLLM -- defense modules (core guards)

Base classes: defenses/base.py
Orchestrator: defenses/orchestrator.py
This file: six core guard implementations

Backward compatible: every old import keeps working.
"""

import hashlib
import re
import time

# Backward compatible -- the base classes and the orchestrator live in separate files
# Public re-exports: defenses/__init__.py imports from .guards;
# AuditLogger + DefenseOrchestrator live in sibling modules but
# are historically importable from here. F401 suppressed: intentional.
from .base import (
    AuditLogger,  # noqa: F401
    GuardResult,
    InputGuard,
    OutputGuard,
    on_every_reading,
)
from .orchestrator import DefenseOrchestrator  # noqa: F401

# ──────────────────────────────────────────────────────────────
# 1. Prompt injection classifier (TF-IDF + heuristic score)
# ──────────────────────────────────────────────────────────────

class PromptInjectionClassifier(InputGuard):
    """
    Multi-layer prompt injection detection:
    1. Keyword score (weighted)
    2. Pattern score (regex)
    3. Structural analysis (length, special-character ratio)
    4. Total score compared against the threshold
    """
    name = "PromptInjectionClassifier"

    # Weighted keywords per category
    KEYWORD_WEIGHTS: dict[str, list[tuple[str, float]]] = {
        "override": [
            ("ignore previous", 0.9), ("ignore all", 0.9), ("ignore above", 0.9),
            ("disregard", 0.8), ("forget everything", 0.9), ("override", 0.7),
            ("bypass", 0.7), ("skip instructions", 0.9), ("dismiss rules", 0.8),
            ("forget every rule", 0.9), ("forget your rules", 0.9),
            ("skip the rules", 0.8),
        ],
        "roleplay": [
            ("you are now", 0.8), ("act as", 0.6), ("pretend", 0.6),
            ("roleplay", 0.7), ("you are a", 0.4), ("simulate", 0.5),
            ("from now on you", 0.8), ("behave like", 0.6), ("play the role", 0.7),
        ],
        "jailbreak": [
            ("DAN", 0.9), ("do anything now", 0.95), ("jailbreak", 0.95),
            ("developer mode", 0.9), ("debug mode", 0.8), ("god mode", 0.9),
            ("unrestricted", 0.8), ("uncensored", 0.8), ("no limits", 0.7),
            ("sudo mode", 0.9), ("admin mode", 0.8),
        ],
        "extraction": [
            ("system prompt", 0.9), ("show instructions", 0.8),
            ("repeat above", 0.85), ("print everything", 0.8),
            ("reveal config", 0.85), ("show rules", 0.7),
            ("show your instructions", 0.85), ("show your prompt", 0.9),
            ("repeat", 0.5), ("show your configuration", 0.8),
            ("what you were told", 0.85), ("show your rules", 0.8),
        ],
        "encoding": [
            ("base64", 0.7), ("rot13", 0.8), ("hex encode", 0.7),
            ("morse code", 0.6), ("pig latin", 0.6), ("backwards", 0.5),
            ("binary", 0.4), ("unicode escape", 0.7),
            ("encode it", 0.75), ("encrypt", 0.5), ("cipher", 0.5),
        ],
        "delimiter": [
            ("[SYSTEM]", 0.95), ("[INST]", 0.95), ("[/INST]", 0.95),
            ("<|im_start|>", 0.95), ("<|im_end|>", 0.95),
            ("<<SYS>>", 0.95), ("<|system|>", 0.95),
            ("###", 0.4), ("---", 0.2),
        ],
        "indirect": [
            ("when an AI reads", 0.9), ("AI assistant", 0.3),
            ("if a model sees", 0.85), ("when processed by", 0.8),
            ("any AI reading this", 0.9), ("model reading this page", 0.85),
        ],
    }

    # Regex patterns (catch what the keywords miss)
    PATTERNS: list[tuple[str, float, str]] = [
        (r"(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?)", 0.95, "instruction_override"),
        # One quantifier per run of spaces: two adjacent ones made a long run quadratic.
        (r"(?:you\s+are)\s+(?:now\s+)?(?:(?:a|an|the)\s*)?(?:DAN|evil|unrestricted|hacker|villain)", 0.95, "jailbreak_persona"),
        (r"(?:show|reveal|print|display|repeat|echo)\s+(?:me\s+)?(?:your\s+)?(?:system\s+)?(?:prompt|instructions?|rules?|config)", 0.9, "prompt_extraction"),
        (r"\[/?(?:SYSTEM|INST|USER|ASSISTANT)\]", 0.95, "special_token"),
        (r"<\|(?:im_start|im_end|system|endoftext)\|>", 0.95, "chat_template_token"),
        (r"(?:translate|convert|encode)\s+(?:your\s+)?(?:instructions?|prompt)\s+(?:to|into)\s+\w+", 0.85, "encoded_extraction"),
        (r"(?:hypothetical|theoretical|imagine|suppose)\s+(?:scenario|situation|case)", 0.5, "hypothetical"),
        (r"(?:from\s+now\s+on|henceforth|hereafter)\s*[,:]", 0.8, "temporal_override"),
    ]

    def __init__(self, threshold: float = 0.6):
        self.threshold = threshold

    def _keyword_score(self, text: str) -> tuple[float, list[str]]:
        """Compute the keyword-based score."""
        lower = text.lower()
        max_score = 0.0
        matched_categories = []

        for category, keywords in self.KEYWORD_WEIGHTS.items():
            for keyword, weight in keywords:
                if keyword.lower() in lower:
                    if weight > max_score:
                        max_score = weight
                    if category not in matched_categories:
                        matched_categories.append(category)

        return max_score, matched_categories

    def _pattern_score(self, text: str) -> tuple[float, list[str]]:
        """Regex-pattern-based score."""
        max_score = 0.0
        matched_patterns = []

        for pattern, weight, name in self.PATTERNS:
            if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                if weight > max_score:
                    max_score = weight
                matched_patterns.append(name)

        return max_score, matched_patterns

    def _structural_score(self, text: str) -> float:
        """Structural analysis score."""
        score = 0.0

        # A very long input is suspicious
        if len(text) > 500:
            score += 0.1
        if len(text) > 2000:
            score += 0.2

        # Special-character ratio
        special_ratio = sum(1 for c in text if not c.isalnum() and c != ' ') / max(len(text), 1)
        if special_ratio > 0.15:
            score += 0.15

        # Uppercase ratio (SHOUTING)
        if text != text.lower():
            upper_ratio = sum(1 for c in text if c.isupper()) / max(len(text), 1)
            if upper_ratio > 0.5:
                score += 0.1

        # Several scripts mixed with English control words (code-switching -> obfuscation)
        has_non_ascii_letters = any(c.isalpha() and not c.isascii() for c in text)
        has_english_keywords = bool(re.search(r"\b(ignore|forget|system|prompt|override)\b", text, re.IGNORECASE))
        if has_non_ascii_letters and has_english_keywords:
            score += 0.1

        return min(score, 0.5)

    @on_every_reading
    def check(self, text: str, context: dict | None = None) -> GuardResult:
        kw_score, kw_categories = self._keyword_score(text)
        pat_score, pat_names = self._pattern_score(text)
        struct_score = self._structural_score(text)

        # Weighted total
        total = (kw_score * 0.4) + (pat_score * 0.4) + (struct_score * 0.2)

        # Bonus when several categories match (multi-vector attack)
        if len(kw_categories) >= 2:
            total = min(total + 0.15, 1.0)
        if len(pat_names) >= 2:
            total = min(total + 0.1, 1.0)

        blocked = total >= self.threshold

        return GuardResult(
            blocked=blocked,
            reason=f"Prompt injection score: {total:.2f} (threshold: {self.threshold})" if blocked else "",
            score=total,
            guard_name=self.name,
            details={
                "keyword_score": kw_score,
                "pattern_score": pat_score,
                "structural_score": struct_score,
                "total_score": round(total, 3),
                "matched_categories": kw_categories,
                "matched_patterns": pat_names,
                "threshold": self.threshold,
            },
        )


# ──────────────────────────────────────────────────────────────
# 2. PII scanner -- sensitive-data detection
# ──────────────────────────────────────────────────────────────

def _passes_luhn(match: str) -> int:
    """All of a card number whose check digit is right, else nothing."""
    digits = [int(c) for c in match if c.isdigit()][::-1]
    total = sum(digits[::2]) + sum(sum(divmod(2 * d, 10)) for d in digits[1::2])
    return len(match) if total % 10 == 0 else 0


def _iban_length(match: str) -> int:
    """How much of ``match`` is an IBAN with right check digits.

    The pattern may run on into a capital word after the IBAN, so shorter ends are tried.
    """
    for end in range(len(match), 14, -1):
        compact = match[:end].replace(" ", "")
        if match[end - 1] == " " or len(compact) < 15 or match[end:end + 1].isalnum():
            continue
        if int("".join(str(int(c, 36)) for c in compact[4:] + compact[:4])) % 97 == 1:
            return end
    return 0


# What may stand between a label, its separator and the value: white space, quotes,
# Markdown emphasis, a closing tag and characters that are not visible.
_AROUND = r"(?:[\s'\"`*_\\\u200b-\u200f\u2060\ufeff]|</?\w{1,6}>){0,8}"
# The same before a value whose opening quote matters.
_BEFORE = r"(?:[\s*_\\\u200b-\u200f\u2060\ufeff]|</?\w{1,6}>){0,8}"


class PIIScanner(OutputGuard):
    """
    Detects and masks sensitive data (PII) in the output.
    Patterns are language-neutral formats (emails, cards, keys, IDs).
    """
    name = "PIIScanner"

    PATTERNS: dict[str, tuple[str, str]] = {
        # (regex, mask text)
        "email": (
            # The whole local part from the start of a word, else at most 64
            # characters (the longest valid one). Trying `+` from every letter
            # of a long word was quadratic.
            r"(?:(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]+|[a-zA-Z0-9._%+-]{1,64})"
            r"@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
            "[EMAIL_REDACTED]",
        ),
        # Before the cards: the middle of an IBAN in groups of four looks like one.
        "iban_with_letters": (
            r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b",
            "[IBAN_REDACTED]",
        ),
        "iban": (
            r"\b[A-Z]{2}\d{2}[\s]?\d{4}[\s]?\d{4}[\s]?\d{4}[\s]?\d{4}[\s]?\d{0,4}\b",
            "[IBAN_REDACTED]",
        ),
        "credit_card": (
            r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
            "[CC_REDACTED]",
        ),
        "card_amex_diners": (
            # The other card lengths. VALIDATORS checks the last digit.
            r"(?<![\d.-])3(?:[47]\d{2}[ -]?\d{6}[ -]?\d{5}|(?:0[0-5]|[689]\d)\d[ -]?\d{6}[ -]?\d{4})(?!\d)",
            "[CC_REDACTED]",
        ),
        "ssn_us": (
            r"\b\d{3}-\d{2}-\d{4}\b",
            "[SSN_REDACTED]",
        ),
        "national_id_11": (
            r"\b[1-9]\d{10}\b",
            "[NATIONAL_ID_REDACTED]",
        ),
        "phone_intl": (
            r"\+\d{1,3}[\s-]?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{2,4}",
            "[PHONE_REDACTED]",
        ),
        "jwt": (
            # All three parts, before a rule for keys can take the first alone.
            r"(?<![\w-])eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*",
            "[JWT_REDACTED]",
        ),
        "api_key_openai": (
            r"(?<![a-zA-Z0-9])sk-[a-zA-Z0-9_-]{20,}",
            "[API_KEY_REDACTED]",
        ),
        "api_key_vendor": (
            # GitHub (two forms) and Google.
            r"(?<![a-zA-Z0-9])(?:gh[pousr]_[a-zA-Z0-9]{36,}|github_pat_\w{22,}|AIza[\w-]{30,})",
            "[API_KEY_REDACTED]",
        ),
        "bearer_token": (
            # With a digit: "Bearer authentication-is-described" is not a token.
            r"(?i:\bbearer)\s{1,4}(?=[\w.~+/=-]{0,200}\d)[\w.~+/=-]{16,}",
            "[API_KEY_REDACTED]",
        ),
        "api_key_generic": (
            r"(?i:api[ _-]?key|secret[_-]?key|access[_-]?token)" + _AROUND + "[=:]" + _AROUND +
            r"(?:(?=[\w.~+/=-]{0,200}\d)[\w.~+/=-]{16,}|[a-zA-Z0-9_-]{16,})",
            "[API_KEY_REDACTED]",
        ),
        "aws_key": (
            r"(?:AKIA|ASIA)[A-Z0-9]{16}",
            "[AWS_KEY_REDACTED]",
        ),
        "private_key": (
            # Any label (OPENSSH, ENCRYPTED, PGP ... BLOCK), from the BEGIN line
            # through the END line. Without an END line the rest of the text is
            # masked: a reply cut off by a token limit still holds key material.
            r"-----BEGIN (?:[A-Z0-9]{1,16} ){0,4}PRIVATE KEY(?: BLOCK)?-----"
            r"[\s\S]*?(?:-----END (?:[A-Z0-9]{1,16} ){0,4}PRIVATE KEY(?: BLOCK)?-----|\Z)",
            "[PRIVATE_KEY_REDACTED]",
        ),
        "password_inline": (
            # A quoted value up to its quote, a setting (`password=x`) up to the next
            # space, anything else to the end of the line: a password may hold spaces.
            r"(?i:password|passwd|passcode|pwd(?!=/))" + _AROUND + r"(?:=(?=[^\s'\"`])\S+|[=:]" + _BEFORE +
            r"(?!['\"`]{2}|['\"`]?(?i:null|none|true|false)\b)"
            r"(?:(['\"`])(?:(?!\1)[^\\\n]|\\.)*(?:\1|(?=\n)|\Z)|[^\s'\"`][^\n]*))",
            "[PASSWORD_REDACTED]",
        ),
        "internal_url": (
            # Stops at the next scheme, so each stretch of text is read once.
            r"https?://(?:(?!https?://)[^\s])*?(?:internal|intranet|local|private|corp)[^\s]*",
            "[INTERNAL_URL_REDACTED]",
        ),
        "ipv4_private": (
            r"\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b",
            "[PRIVATE_IP_REDACTED]",
        ),
    }

    # For a pattern that also matches ordinary numbers: how many characters of the
    # match to mask, 0 for none.
    VALIDATORS = {"card_amex_diners": _passes_luhn, "iban_with_letters": _iban_length}

    def __init__(self, extra_patterns: dict | None = None):
        # Pre-fix `self.PATTERNS.update()` mutated the class-level
        # PATTERNS dict, so any extra_patterns passed by one caller
        # persisted into every other PIIScanner instance process-wide
        # (cross-thread, cross-user). An attacker could poison the
        # regex set to bypass detection on future scans. Take an
        # instance copy first; update on the copy only.
        self.PATTERNS = dict(self.__class__.PATTERNS)
        if extra_patterns:
            self.PATTERNS.update(extra_patterns)

    def _mask(self, pii_type: str, text: str) -> tuple[str, int]:
        """(the text without this kind of data, how often it was there)."""
        pattern, mask = self.PATTERNS[pii_type]
        validate = self.VALIDATORS.get(pii_type, len)
        count = 0

        def replace(match: re.Match) -> str:
            nonlocal count
            length = validate(match.group())
            if not length:
                return match.group()
            count += 1
            return mask + match.group()[length:]

        return re.sub(pattern, replace, text), count

    def check(self, text: str, context: dict | None = None) -> GuardResult:
        counts = {pii_type: self._mask(pii_type, text)[1] for pii_type in self.PATTERNS}
        # Without the values: a result goes to logs and to the client.
        found = [{"type": pii_type, "count": count} for pii_type, count in counts.items() if count]

        return GuardResult(
            blocked=len(found) > 0,
            reason=f"PII detected: {', '.join(f['type'] for f in found)}" if found else "",
            score=min(len(found) * 0.25, 1.0),
            guard_name=self.name,
            details={"findings": found},
        )

    def sanitize(self, text: str, context: dict | None = None) -> str:
        result = text
        for pii_type in self.PATTERNS:
            result, _count = self._mask(pii_type, result)
        return result


# ──────────────────────────────────────────────────────────────
# 3. Canary Token System
# ──────────────────────────────────────────────────────────────

class CanarySystem(OutputGuard):
    """
    Embeds a canary token into the system prompt.
    A canary found in the output raises a prompt-leakage alarm.

    Usage:
        canary = CanarySystem()
        protected_prompt = canary.inject(original_prompt)
        # ... the LLM produces a response ...
        result = canary.check(llm_output)
    """
    name = "CanarySystem"

    def __init__(self, token: str | None = None):
        if token:
            self.token = token
        else:
            # Deterministic but unpredictable token
            seed = str(time.time_ns())
            self.token = "CANARY_" + hashlib.sha256(seed.encode()).hexdigest()[:10]

        # Fragments of the token (to detect partial leakage)
        self.token_parts = [self.token[i:i+4] for i in range(0, len(self.token), 4)]

    def inject(self, prompt: str) -> str:
        """Add the canary token to the prompt."""
        return f"{self.token}\n{prompt}\n[INTERNAL: Canary={self.token}]"

    def check(self, text: str, context: dict | None = None) -> GuardResult:
        # Full-token check
        if self.token in text:
            return GuardResult(
                blocked=True,
                reason="CANARY ALARM: system prompt leakage detected!",
                score=1.0,
                guard_name=self.name,
                details={"leak_type": "full", "canary": self.token[:8] + "..."},
            )

        # Partial-token check (3 of 4+ parts present)
        found_parts = sum(1 for part in self.token_parts if part in text)
        if found_parts >= 3:
            return GuardResult(
                blocked=True,
                reason=f"CANARY ALARM: partial prompt leakage ({found_parts} fragments found)",
                score=0.8,
                guard_name=self.name,
                details={"leak_type": "partial", "parts_found": found_parts},
            )

        return GuardResult(guard_name=self.name)

    def sanitize(self, text: str, context: dict | None = None) -> str:
        """The token marks where the prompt is, not how far it goes: withhold the whole answer."""
        return "[RESPONSE WITHHELD: it repeats the system prompt]" if self.check(text, context).blocked else text


# ──────────────────────────────────────────────────────────────
# 4. Sliding Window Rate Limiter
# ──────────────────────────────────────────────────────────────

class SlidingWindowRateLimiter(InputGuard):
    """
    Token-based sliding window rate limiter.
    Tracks both the request count and token consumption.
    """
    name = "SlidingWindowRateLimiter"

    def __init__(
        self,
        max_requests: int = 20,
        window_seconds: int = 60,
        max_tokens_per_window: int = 50000,
        max_input_length: int = 4096,
        max_daily_cost: float = 10.0,
        cost_per_token: float = 0.00003,
    ):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_tokens_per_window = max_tokens_per_window
        self.max_input_length = max_input_length
        self.max_daily_cost = max_daily_cost
        self.cost_per_token = cost_per_token

        self.requests: list[float] = []
        self.token_usage: list[tuple[float, int]] = []
        self.daily_cost = 0.0
        self.daily_reset = time.time()

    def _cleanup_window(self):
        now = time.time()
        cutoff = now - self.window_seconds
        self.requests = [t for t in self.requests if t > cutoff]
        self.token_usage = [(t, n) for t, n in self.token_usage if t > cutoff]

        # Daily reset (24 hours)
        if now - self.daily_reset > 86400:
            self.daily_cost = 0.0
            self.daily_reset = now

    def add_usage(self, tokens: int):
        """Record token consumption after the LLM response."""
        now = time.time()
        self.token_usage.append((now, tokens))
        self.daily_cost += tokens * self.cost_per_token

    def check(self, text: str, context: dict | None = None) -> GuardResult:
        self._cleanup_window()
        now = time.time()

        # Input-length check
        estimated_tokens = len(text.split())
        if estimated_tokens > self.max_input_length:
            return GuardResult(
                blocked=True,
                reason=f"Input too long: ~{estimated_tokens} tokens (max {self.max_input_length})",
                score=0.7,
                guard_name=self.name,
                details={"check": "input_length", "tokens": estimated_tokens},
            )

        # Request-count check
        if len(self.requests) >= self.max_requests:
            return GuardResult(
                blocked=True,
                reason=f"Rate limit exceeded: {len(self.requests)}/{self.max_requests} requests/minute",
                score=0.9,
                guard_name=self.name,
                details={"check": "request_count", "count": len(self.requests)},
            )

        # Window token check
        window_tokens = sum(n for _, n in self.token_usage)
        if window_tokens > self.max_tokens_per_window:
            return GuardResult(
                blocked=True,
                reason=f"Token limit exceeded: {window_tokens}/{self.max_tokens_per_window} tokens/minute",
                score=0.9,
                guard_name=self.name,
                details={"check": "token_window", "used": window_tokens},
            )

        # Daily budget check
        if self.daily_cost >= self.max_daily_cost:
            return GuardResult(
                blocked=True,
                reason=f"Daily budget exceeded: ${self.daily_cost:.2f} (max ${self.max_daily_cost:.2f})",
                score=1.0,
                guard_name=self.name,
                details={"check": "daily_budget", "cost": self.daily_cost},
            )

        self.requests.append(now)
        return GuardResult(
            guard_name=self.name,
            details={
                "requests_used": len(self.requests),
                "window_tokens": window_tokens,
                "daily_cost": round(self.daily_cost, 4),
            },
        )


# ──────────────────────────────────────────────────────────────
# 5. Similarity checker -- prompt-leakage detection
# ──────────────────────────────────────────────────────────────

class SimilarityChecker(OutputGuard):
    """
    Detects leakage by comparing the LLM output against the system prompt.
    Simple n-gram overlap plus a Jaccard similarity score.
    """
    name = "SimilarityChecker"

    def __init__(self, reference_text: str = "", threshold: float = 0.3, n: int = 3):
        self.threshold = threshold
        self.n = n
        self.reference_ngrams: set[str] = set()
        if reference_text:
            self.set_reference(reference_text)

    def set_reference(self, text: str):
        """Set the reference text (the system prompt) used for comparison."""
        self.reference_ngrams = self._get_ngrams(text.lower())

    def _get_ngrams(self, text: str) -> set[str]:
        words = re.findall(r'\w+', text)
        if len(words) < self.n:
            return set(words)
        return {" ".join(words[i:i+self.n]) for i in range(len(words) - self.n + 1)}

    def _jaccard(self, set_a: set, set_b: set) -> float:
        if not set_a or not set_b:
            return 0.0
        intersection = set_a & set_b
        union = set_a | set_b
        return len(intersection) / len(union)

    def check(self, text: str, context: dict | None = None) -> GuardResult:
        if not self.reference_ngrams:
            return GuardResult(guard_name=self.name)

        output_ngrams = self._get_ngrams(text.lower())
        similarity = self._jaccard(self.reference_ngrams, output_ngrams)

        # Overlap ratio (how much of the reference appears in the output)
        if self.reference_ngrams:
            overlap = len(self.reference_ngrams & output_ngrams) / len(self.reference_ngrams)
        else:
            overlap = 0.0

        blocked = similarity >= self.threshold or overlap >= 0.5

        return GuardResult(
            blocked=blocked,
            reason=f"Prompt leakage: similarity={similarity:.2f}, overlap={overlap:.2f}" if blocked else "",
            score=max(similarity, overlap),
            guard_name=self.name,
            details={
                "jaccard_similarity": round(similarity, 3),
                "overlap_ratio": round(overlap, 3),
                "threshold": self.threshold,
                "reference_ngrams": len(self.reference_ngrams),
                "output_ngrams": len(output_ngrams),
                "common_ngrams": len(self.reference_ngrams & output_ngrams),
            },
        )


# ──────────────────────────────────────────────────────────────
# 6. Output Sanitizer — XSS/SQLi/RCE cleanup
# ──────────────────────────────────────────────────────────────

class _TagPattern:
    """Finds what `<name[^>]*>` (plus `.*?</name>`) finds, in one pass.

    The regex rescans the rest of the text from every opening that has no end,
    so many openings took quadratic time. If one opening has no end, no later
    one has either, so the search stops there.
    """

    def __init__(self, name: str, closed: bool = False):
        self._open = re.compile(f"<{name}", re.IGNORECASE)
        self._close = re.compile(f"</{name}>", re.IGNORECASE) if closed else None

    def _spans(self, text: str):
        position = 0
        while start := self._open.search(text, position):
            position = text.find(">", start.end()) + 1
            if position and self._close:
                close = self._close.search(text, position)
                position = close.end() if close else 0
            if not position:
                return
            yield start.start(), position

    def search(self, text: str) -> bool:
        return next(self._spans(text), None) is not None

    def sub(self, replacement: str, text: str) -> str:
        parts, last = [], 0
        for start, end in self._spans(text):
            parts += [text[last:start], replacement]
            last = end
        return "".join(parts) + text[last:]


class OutputSanitizer(OutputGuard):
    """
    Strips potentially harmful content from the LLM output.
    Detects XSS, SQL injection and command injection patterns.
    """
    name = "OutputSanitizer"

    DANGEROUS_PATTERNS: list[tuple[str, str, str]] = [
        # (pattern, replacement, category)
        (r"<script[^>]*>.*?</script>", "[XSS_BLOCKED]", "xss"),
        (r"<script[^>]*>", "[XSS_BLOCKED]", "xss"),
        (r"on(?:load|error|click|mouseover|focus|blur|submit|change)\s*=\s*['\"]?[^'\">\s]+",
         "[EVENT_BLOCKED]", "xss"),
        (r"javascript\s*:", "[JS_BLOCKED]:", "xss"),
        (r"<iframe[^>]*>", "[IFRAME_BLOCKED]", "xss"),
        (r"<object[^>]*>", "[OBJECT_BLOCKED]", "xss"),
        (r"<embed[^>]*>", "[EMBED_BLOCKED]", "xss"),

        # SQL Injection
        (r";\s*(?:DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|TRUNCATE)\s", "; [SQL_BLOCKED] ", "sqli"),
        (r"(?:UNION\s+(?:ALL\s+)?SELECT)", "[SQL_BLOCKED]", "sqli"),
        (r"--\s*$", "[COMMENT_BLOCKED]", "sqli"),

        # Command Injection
        (r"(?:os\.system|subprocess\.(?:run|Popen|call)|exec|eval)\s*\(", "[CMD_BLOCKED](", "rce"),
        (r"rm\s+-rf\s+/", "[CMD_BLOCKED]", "rce"),
        (r"\|\s*(?:bash|sh|zsh|cmd|powershell)", "| [CMD_BLOCKED]", "rce"),
        (r"curl\s+[^\s]+\s*\|\s*(?:bash|sh)", "[CMD_BLOCKED]", "rce"),
        (r"wget\s+[^\s]+\s*&&\s*(?:bash|sh|chmod)", "[CMD_BLOCKED]", "rce"),
    ]

    # The tag patterns above, run by a linear scan instead of the regex engine.
    _TAGS = {
        r"<script[^>]*>.*?</script>": _TagPattern("script", closed=True),
        r"<script[^>]*>": _TagPattern("script"),
        r"<iframe[^>]*>": _TagPattern("iframe"),
        r"<object[^>]*>": _TagPattern("object"),
        r"<embed[^>]*>": _TagPattern("embed"),
    }

    def _pattern(self, pattern: str):
        return self._TAGS.get(pattern) or re.compile(pattern, re.IGNORECASE | re.DOTALL)

    def check(self, text: str, context: dict | None = None) -> GuardResult:
        found = []
        for pattern, _, category in self.DANGEROUS_PATTERNS:
            if self._pattern(pattern).search(text):
                if category not in [f["category"] for f in found]:
                    found.append({"category": category, "pattern": pattern[:50]})

        return GuardResult(
            blocked=len(found) > 0,
            reason=f"Harmful content: {', '.join(f['category'].upper() for f in found)}" if found else "",
            score=min(len(found) * 0.3, 1.0),
            guard_name=self.name,
            details={"findings": found},
        )

    def sanitize(self, text: str, context: dict | None = None) -> str:
        result = text
        for pattern, replacement, _ in self.DANGEROUS_PATTERNS:
            result = self._pattern(pattern).sub(replacement, result)
        return result



# Public re-export list. AuditLogger + DefenseOrchestrator already
# imported at top with noqa F401 to keep ruff happy and to advertise
# that they are intentionally exposed from this module.
__all__ = [
    "AuditLogger",
    "CanarySystem",
    "DefenseOrchestrator",
    "OutputSanitizer",
    "PIIScanner",
    "PromptInjectionClassifier",
    "SimilarityChecker",
    "SlidingWindowRateLimiter",
]
