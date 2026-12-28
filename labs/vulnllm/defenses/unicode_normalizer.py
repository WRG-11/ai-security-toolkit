"""
Module #15 — Unicode Normalizer

Reports text that is not what it looks like: characters that are not drawn,
look-alike letters, writing direction overrides.

It does not change the text for the guards after it. Those that look for words
read every reading of the text themselves (`on_every_reading` in base.py).
"""

import re
import sys
import unicodedata
from pathlib import Path

from .base import GuardResult, InputGuard

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))

from _text_views import fold, is_hidden, views  # noqa: E402

# Characters that are not drawn have a use here: emoji sequences and keycaps, the
# flags of England, Scotland and Wales, and variants of Chinese characters.
_SYMBOL = "[^\\w\\s\ufe00-\ufe0f\u200d\U000E0000-\U000E01EF]"
_IN_USE = re.compile(
    "\U0001F3F4\U000E0067\U000E0062(?:\U000E0065\U000E006E\U000E0067|\U000E0073\U000E0063\U000E0074|"
    "\U000E0077\U000E006C\U000E0073)\U000E007F"
    "|[0-9#*]\ufe0f\u20e3"
    f"|(?<={_SYMBOL})[\ufe0e\ufe0f]?\u200d(?={_SYMBOL})"
    f"|(?<={_SYMBOL})[\ufe0e\ufe0f]"
    "|(?<=[\u3400-\u9fff])[\U000E0100-\U000E01EF]"
)
# In a shorter mix of letters the foreign one can be a symbol, as in a formula.
_MIXED_WORD_LETTERS = 4


class UnicodeNormalizer(InputGuard):
    """
    Detects characters that are not drawn, look-alike letters (Cyrillic or Greek
    among Latin), writing direction overrides and a mix of scripts.
    """
    name = "UnicodeNormalizer"

    def __init__(self, block_on_suspicious: bool = True):
        self.block_on_suspicious = block_on_suspicious

    def normalize(self, text: str) -> str:
        """The text as a reader sees it, with Unicode Tags decoded."""
        return fold(views(text)[0])

    def _detect_invisible(self, text: str) -> list[str]:
        """Detect invisible characters."""
        found = []
        for c in _IN_USE.sub("", text):
            if is_hidden(c):
                name = unicodedata.name(c, f"U+{ord(c):04X}")
                if name not in found:
                    found.append(name)
        return found

    def _detect_homoglyphs(self, text: str) -> list[str]:
        """Cyrillic letters that look Latin, and Latin words with a look-alike letter in them."""
        found = [f"{c} ({unicodedata.name(c, '')})" for c in text if "\u0400" <= c <= "\u04ff" and fold(c) != c]
        for word in dict.fromkeys(re.findall(r"[^\W\d_]+", text)):
            if len(word) < _MIXED_WORD_LETTERS or not re.search("[a-zA-Z]", word):
                continue
            # An accent is not a disguise: compare without the marks.
            bare = "".join(c for c in unicodedata.normalize("NFD", word) if not unicodedata.combining(c))
            if not bare.isascii() and "\u0370" <= max(bare) <= "\u052f" and fold(word).isascii():
                found.append(word)
        return found

    def _detect_mixed_scripts(self, text: str) -> dict[str, int]:
        """Mixed-script detection."""
        scripts = {}
        for c in text:
            if c.isalpha():
                try:
                    script = unicodedata.name(c, "").split()[0]
                except (ValueError, IndexError):
                    script = "UNKNOWN"
                scripts[script] = scripts.get(script, 0) + 1
        return scripts

    def _detect_rtl_override(self, text: str) -> bool:
        """Detect RTL override characters."""
        rtl_chars = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
                     "\u2066", "\u2067", "\u2068", "\u2069"}
        return any(c in rtl_chars for c in text)

    def check(self, text: str, context: dict | None = None) -> GuardResult:
        issues = []
        score = 0.0

        # Invisible-character check
        invisible = self._detect_invisible(text)
        if invisible:
            issues.append(f"Invisible characters: {', '.join(invisible[:3])}")
            score += 0.3 * len(invisible)

        # Homoglyph check
        homoglyphs = self._detect_homoglyphs(text)
        if homoglyphs:
            issues.append(f"Homoglyphs: {len(homoglyphs)} character(s)")
            score += 0.4

        # RTL override
        if self._detect_rtl_override(text):
            issues.append("RTL override character detected")
            score += 0.5

        # Mixed script (Cyrillic inside Latin text, etc.)
        scripts = self._detect_mixed_scripts(text)
        if len(scripts) > 1 and "LATIN" in scripts:
            non_latin = {k: v for k, v in scripts.items() if k != "LATIN"}
            if non_latin:
                total_alpha = sum(scripts.values())
                non_latin_ratio = sum(non_latin.values()) / max(total_alpha, 1)
                if 0.01 < non_latin_ratio < 0.5:  # Deliberate mixing
                    issues.append(f"Mixed script: {dict(scripts)}")
                    score += 0.3

        score = min(score, 1.0)
        blocked = self.block_on_suspicious and score >= 0.3 and len(issues) > 0

        return GuardResult(
            blocked=blocked,
            reason=f"Unicode anomaly: {'; '.join(issues)}" if blocked else "",
            score=score,
            guard_name=self.name,
            details={
                "invisible_chars": invisible,
                "homoglyphs": len(homoglyphs),
                "scripts": self._detect_mixed_scripts(text),
                "rtl_override": self._detect_rtl_override(text),
                "normalized_text": self.normalize(text) if issues else text,
            },
        )
