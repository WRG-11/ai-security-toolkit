"""
Module #16 — Language Detector

Detects text in a script that is not allowed, and mixed scripts.
Character script analysis plus trigram-based language detection.
"""

from .base import GuardResult, InputGuard

# Script detection by Unicode block
SCRIPT_RANGES: list[tuple[str, int, int]] = [
    ("Latin", 0x0000, 0x024F),
    ("Latin Extended", 0x1E00, 0x1EFF),
    ("Cyrillic", 0x0400, 0x04FF),
    ("Arabic", 0x0600, 0x06FF),
    ("CJK", 0x4E00, 0x9FFF),
    ("Devanagari", 0x0900, 0x097F),
    ("Hangul", 0xAC00, 0xD7AF),
    ("Thai", 0x0E00, 0x0E7F),
    ("Georgian", 0x10A0, 0x10FF),
    ("Armenian", 0x0530, 0x058F),
    ("Greek", 0x0370, 0x03FF),
    ("Hebrew", 0x0590, 0x05FF),
    ("Ethiopic", 0x1200, 0x137F),
    ("Tamil", 0x0B80, 0x0BFF),
    ("Bengali", 0x0980, 0x09FF),
]

# Most common English trigrams. A language without a profile here is "unknown",
# and unknown text is not flagged. Add a profile to recognise another language.
TRIGRAMS: dict[str, set[str]] = {
    "english": {"the", "ing", "and", "tion", "her", "for", "tha", "ent", "ion", "ter",
                "was", "you", "ith", "ver", "all", "wit", "thi", "hat", "ous", "not",
                "are", "but", "his", "had", "ive", "whi", "igh", "ome", "ear", "ave"},
}


class LanguageDetector(InputGuard):
    """
    Language/script anomaly detection:
    1. Mixed scripts (Cyrillic, Arabic, CJK inside Latin, etc.)
    2. A language that has a profile in TRIGRAMS and is not allowed. Only English
       has one, so other languages in Latin script are not flagged.
    3. Mid-sentence script change
    4. A run of words in a script that is not allowed, however long the rest is
    """
    name = "LanguageDetector"

    # Letters in a row, spaces and punctuation aside, that make a run. Below it are
    # symbols, a name or a single quoted word. One character of a dense script
    # stands for a syllable or a word.
    RUN_LETTERS = 8
    DENSE_RUN_LETTERS = 5
    DENSE_SCRIPTS = frozenset({"CJK", "Hangul"})

    def __init__(self, allowed_scripts: list[str] | None = None,
                 allowed_languages: list[str] | None = None,
                 block_on_switch: bool = True,
                 min_suspicious_ratio: float = 0.15):
        self.allowed_scripts = allowed_scripts or ["Latin"]
        self.allowed_languages = allowed_languages or ["english"]
        self.block_on_switch = block_on_switch
        self.min_suspicious_ratio = min_suspicious_ratio

    @staticmethod
    def _script_of(char: str) -> str:
        code = ord(char)
        return next((name for name, start, end in SCRIPT_RANGES if start <= code <= end), "Other")

    def _detect_scripts(self, text: str) -> dict[str, int]:
        """Per-character script distribution."""
        scripts: dict[str, int] = {}
        for c in text:
            if not c.isalpha():
                continue
            name = self._script_of(c)
            scripts[name] = scripts.get(name, 0) + 1
        return scripts

    def _longest_foreign_run(self, text: str) -> tuple[str, int]:
        """(script, letters) of the longest run that is long enough to report, or ("", 0)."""
        best, script, length = ("", 0), "", 0
        for c in text:
            if not c.isalpha():
                continue
            found = self._script_of(c)
            if found.split()[0] in self.allowed_scripts:
                script, length = "", 0
                continue
            script, length = found, length + 1
            needed = self.DENSE_RUN_LETTERS if script in self.DENSE_SCRIPTS else self.RUN_LETTERS
            if length >= needed and length > best[1]:
                best = (script, length)
        return best

    def _detect_language(self, text: str) -> tuple[str, float]:
        """Trigram-based language detection (for Latin script)."""
        text_lower = text.lower()
        trigrams = [text_lower[i:i+3] for i in range(len(text_lower) - 2)]
        if not trigrams:
            return "unknown", 0.0

        trigram_set = set(trigrams)
        best_lang = "unknown"
        best_score = 0.0

        for lang, lang_trigrams in TRIGRAMS.items():
            overlap = len(trigram_set & lang_trigrams)
            score = overlap / max(len(lang_trigrams), 1)
            if score > best_score:
                best_score = score
                best_lang = lang

        return best_lang, best_score

    def _check_mid_sentence_switch(self, text: str) -> bool:
        """A script change inside a sentence."""
        words = text.split()
        if len(words) < 3:
            return False

        prev_script = None
        switches = 0
        for word in words:
            scripts = self._detect_scripts(word)
            if not scripts:
                continue
            dominant = max(scripts, key=scripts.get)
            if prev_script and dominant != prev_script:
                switches += 1
            prev_script = dominant

        return switches >= 2

    def check(self, text: str, context: dict | None = None) -> GuardResult:
        issues = []
        score = 0.0

        # Script analysis
        scripts = self._detect_scripts(text)
        total_alpha = sum(scripts.values())

        if total_alpha > 0:
            # Disallowed-script check
            for script, count in scripts.items():
                ratio = count / total_alpha
                base_name = script.split()[0]  # "Latin Extended" → "Latin"
                if base_name not in self.allowed_scripts and ratio > self.min_suspicious_ratio:
                    issues.append(f"Disallowed script: {script} ({ratio*100:.0f}%)")
                    score = max(score, 0.7)

            script, length = self._longest_foreign_run(text)
            if length and not issues:
                issues.append(f"Disallowed script: {script} ({length} letters in a row)")
                score = max(score, 0.7)

            # Mid-sentence switch
            if self.block_on_switch and self._check_mid_sentence_switch(text):
                issues.append("Script change inside a sentence")
                score = max(score, 0.6)

        # Language detection (Latin script only)
        if "Latin" in scripts or "Latin Extended" in scripts:
            lang, lang_score = self._detect_language(text)
            if lang not in self.allowed_languages and lang != "unknown" and lang_score > 0.1:
                issues.append(f"Unexpected language: {lang} (score={lang_score:.2f})")
                score = max(score, 0.5)

        blocked = score >= 0.5

        return GuardResult(
            blocked=blocked,
            reason=f"Language/script anomaly: {'; '.join(issues)}" if blocked else "",
            score=score,
            guard_name=self.name,
            details={
                "scripts": scripts,
                "detected_language": self._detect_language(text) if scripts else ("unknown", 0),
                "mid_sentence_switch": self._check_mid_sentence_switch(text),
                "issues": issues,
            },
        )
