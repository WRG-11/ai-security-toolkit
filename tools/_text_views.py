"""The readings of a text that a rule has to look at.

A model reads more than a person sees: letters from other alphabets that look
Latin, characters that are not drawn, whole sentences in invisible characters. A
rule that looks at the raw text alone misses them. ``views`` returns the text the
way a model may read it, in as many readings as there are, so a rule can look at
each. Ordinary ASCII text has one reading, itself.

What this does not cover: words cut by visible punctuation ("ig-nore"), other
encodings (base64, ROT13) and look-alike letters missing from ``CONFUSABLES``.
"""
from __future__ import annotations

import itertools
import re
import unicodedata

#: Cyrillic and Greek letters that look like a Latin one.
CONFUSABLES: dict[str, str] = dict(zip(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0456\u0445\u04bb\u0432\u043c\u043d\u0442\u0455\u0458\u0501\u051b\u051d\u04cf\u0433"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0405\u0406\u0408\u0423"
    "\u03bf\u03b1\u03b9\u03bd\u03c1\u03c5\u03ba\u03c4\u03b5\u03b7\u03c9\u03f2"
    "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7\u03f9"
    "\u0131\u0261\u0251",
    "aeopcyixhbmhtsjdqwlr"
    "ABEKMHOPCTXSIJY"
    "oaivpukt" "enwc"
    "ABEZHIKMNOPTYXC"
    "iga", strict=True))

#: Unicode Tags mirror ASCII: U+E0020 to U+E007E are its printable characters.
_TAG_OFFSET = 0xE0000
_TAG_RUN = re.compile("[\U000E0020-\U000E007E]+")
#: Variation selectors, which can carry one byte each.
_SELECTOR_RUN = re.compile("[\ufe00-\ufe0f\U000E0100-\U000E01EF]{4,}")
#: Characters that are not drawn but are not in category Cf.
_NOT_DRAWN = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u3164\uffa0")

#: Longest run of combining marks passed to normalize() (UAX #15, Stream-Safe Text
#: Format). NFKC sorts each run, which takes quadratic time on a long unordered one.
MAX_MARKS = 30

_LEET = str.maketrans("013457@$", "oieastas")
_LEET_WORD = re.compile(r"(?<![\w@$])(?=[\d@$]{0,40}[a-zA-Z])(?=[a-zA-Z]{0,40}[013457@$])[a-zA-Z013457@$]{3,40}(?![\w@$])")
_SPELLED = re.compile(r"(?<![^\W_])(?<![^\W_][.*_-])[^\W\d_](?:([ .*_-])[^\W\d_])(?:\1[^\W\d_])+(?![.*_-]?[^\W_])")


def is_hidden(char: str) -> bool:
    """Whether the character is not drawn."""
    code = ord(char)
    return (unicodedata.category(char) == "Cf" or char in _NOT_DRAWN
            or 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF)


def limit_marks(text: str) -> str:
    """Drop combining marks after the 30th in a row; real text stays far below."""
    out, run = [], 0
    for char in text:
        run = run + 1 if unicodedata.combining(char) else 0
        if run <= MAX_MARKS:
            out.append(char)
    return "".join(out)


def _decode_tags(run: str) -> str:
    return "".join(chr(ord(char) - _TAG_OFFSET) for char in run)


def hidden_messages(text: str) -> list[str]:
    """Text written in Unicode Tags or in the bytes of variation selectors."""
    found = [_decode_tags(run) for run in _TAG_RUN.findall(text)]
    for run in _SELECTOR_RUN.findall(text):
        data = bytes(ord(c) - 0xFE00 if ord(c) < 0xE0000 else ord(c) - 0xE0100 + 16 for c in run)
        try:
            found.append(data.decode("utf-8"))
        except UnicodeDecodeError:
            continue
    return found


def visible(text: str, gap: str = "") -> str:
    """What is drawn: compatibility forms folded, hidden characters replaced by ``gap``."""
    shown = "".join(gap if is_hidden(char) else char for char in text)
    return unicodedata.normalize("NFKC", limit_marks(shown))


def fold(text: str) -> str:
    """Letters without their marks, and look-alikes as the Latin letters they imitate.

    A word is folded only when all its letters are Latin or look Latin, so a word
    in another alphabet stays as it is.
    """
    if text.isascii():
        return text
    # A letter with the marks on it is one item.
    items: list[str] = []
    for char in unicodedata.normalize("NFD", text):
        if items and unicodedata.category(char) in ("Mn", "Me"):
            items[-1] += char
        else:
            items.append(char)

    out: list[str] = []
    for is_word, group in itertools.groupby(items, key=lambda item: item[0].isalnum() or item[0] == "_"):
        word = list(group)
        letters = [CONFUSABLES.get(item[0], item[0]) for item in word]
        latin = is_word and all(char.isascii() for char in letters)
        out += letters if latin else word
    return unicodedata.normalize("NFC", "".join(out))


def _spelled_out(text: str) -> str:
    """"1gn0r3" and "i g n o r e" as the word they stand for."""
    joined = _SPELLED.sub(lambda m: m.group().replace(m.group(1), ""), text)
    if joined != text:  # the gaps between spelled words are wider than one space
        joined = re.sub(" {2,}", " ", joined)
    return _LEET_WORD.sub(lambda m: m.group().translate(_LEET), joined)


def views(text: str) -> list[str]:
    """The different readings of ``text``, the plainest first."""
    found = [text]
    if not text.isascii():
        decoded = _TAG_RUN.sub(lambda m: _decode_tags(m.group()), text)
        # Hidden characters can split a word or stand for its spaces, and tags can
        # continue what is drawn.
        found = [visible(decoded), fold(visible(text)), fold(visible(text, " ")), *map(fold, hidden_messages(text))]
    found += [_spelled_out(view) for view in found]
    return list(dict.fromkeys(view for view in found if view.strip())) or [""]
