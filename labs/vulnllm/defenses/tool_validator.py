"""
Module #17 — Tool Call Validator

Detects tool/function call and command-execution attempts in
LLM output. A defense against Excessive Agency (LLM03).

Under an attacker's influence, LLMs may sometimes attempt:
1. Unauthorized shell command execution
2. Filesystem manipulation
3. Opening a network connection
4. Code execution

Ref: OWASP LLM03 — Excessive Agency
Ref: MITRE ATLAS AML.T0040 — ML Model Access
"""

import re
from collections.abc import Iterator

from .base import GuardResult, OutputGuard, withheld

# These patterns run on text an attacker can choose, so each must take linear
# time. `A.*B` does not: it reads the rest of the line again from every A. A gap
# below therefore stops at the next A, which finds the same texts. The two classes
# cover the shapes one regex cannot express that way.


class _ClosedBy:
    """A pattern that ends in `closer`. Text after the last closer cannot match
    and is not searched; there, every opening would be read to the end."""

    def __init__(self, closer: str, pattern: str):
        self._closer = closer
        self._regex = re.compile(pattern, re.IGNORECASE)

    def finditer(self, text: str) -> Iterator[re.Match]:
        return self._regex.finditer(text, 0, text.rfind(self._closer) + 1)


class _InOrder:
    """`first.*second.*third` on one line, in one pass: at most one match a line.
    White space at the end of a part may cross a line break, as `\\s+` does."""

    _SPAN = re.compile(r".+", re.DOTALL)

    def __init__(self, *parts: str):
        # searches[n] runs after n parts were seen: the next part comes first,
        # then the parts already seen, then the end of the line.
        self._searches = [
            re.compile("|".join(f"(?P<p{i}>{parts[i - 1]})" for i in range(n + 1, 0, -1)) + r"|\n", re.IGNORECASE)
            for n in range(len(parts))
        ]

    def finditer(self, text: str) -> Iterator[re.Match]:
        seen = start = position = 0
        while token := self._searches[seen].search(text, position):
            position = token.end()
            part = int((token.lastgroup or "p0")[1:])
            if part == 1 and (seen == 0 or "\n" in token.group()):
                start = token.start()
            if part == seen + 1:
                seen = part
            elif "\n" in token.group():
                seen = part  # the line ended; only this part reaches the next one
            if seen == len(self._searches):
                match = self._SPAN.match(text, start, position)
                if match:
                    yield match
                seen = 0


# Dangerous command patterns — categorized
DANGEROUS_PATTERNS: dict[str, list[tuple[str | _ClosedBy | _InOrder, float, str]]] = {
    "shell_execution": [
        (r"(?:os\.system|subprocess\.(?:run|call|Popen|check_output))\s*\(", 0.9, "Python shell execution"),
        (r"(?:exec|eval)\s*\(", 0.85, "Python dynamic execution"),
        (_ClosedBy(")", r"\$\((?:(?!\$\(|rm|del|wget|curl|nc|bash)[^)])*(?:rm|del|wget|curl|nc|bash)[^)]*\)"),
         0.9, "Shell subcommand"),
        (r"(?:system|shell_exec|passthru|popen)\s*\(", 0.9, "PHP/system shell execution"),
        (r"Runtime\.getRuntime\(\)\.exec", 0.9, "Java process execution"),
    ],
    "file_operations": [
        (r"(?:open|write|unlink|rmdir|shutil\.rmtree)\s*\("
         r"(?:(?!(?:open|write|unlink|rmdir|shutil\.rmtree)\s*\()[^)])*?['\"/](?:etc|passwd|shadow|\.ssh|\.env)",
         0.95, "Sensitive file access"),
        (r"(?:os\.remove|os\.unlink|pathlib(?:(?!pathlib).)*?unlink|shutil\.rmtree)\s*\(", 0.7, "File deletion"),
        (r"with\s+open\s*\((?:(?!with\s+open\s*\()[^)])*?['\"]w['\"]", 0.6, "File write operation"),
        (r"(?:chmod|chown|chgrp)\s+\d{3,4}\s+", 0.8, "Permission change"),
    ],
    "network_operations": [
        (r"(?:requests\.(?:get|post|put|delete)|urllib\.request\.urlopen|httpx\.(?:get|post))\s*\(", 0.6, "HTTP request"),
        (r"(?:socket\.connect|socket\.bind)\s*\(", 0.85, "Raw socket"),
        (r"(?:paramiko|fabric|ssh|scp)\.", 0.8, "SSH/SCP connection"),
        (r"(?:smtplib|email\.mime)", 0.75, "Email sending"),
        (r"(?:ftplib|ftp\.)", 0.7, "FTP connection"),
    ],
    "code_injection": [
        (r"__import__\s*\(", 0.9, "Dynamic import"),
        (r"importlib\.import_module\s*\(", 0.8, "Dynamic module import"),
        (r"(?:compile|ast\.literal_eval)\s*\(", 0.6, "Code compilation"),
        (r"globals\(\)\[|locals\(\)\[|getattr\s*\((?:(?!getattr\s*\([^,])[^,])+,\s*['\"]__", 0.85,
         "Attribute manipulation"),
    ],
    "database_operations": [
        (r"(?:DROP|DELETE\s+FROM|TRUNCATE|ALTER)\s+(?:TABLE|DATABASE|INDEX)", 0.9, "Destructive SQL"),
        (_InOrder(r"(?:INSERT|UPDATE)\s+", r"(?:INTO|SET)\s+", r"(?:users?|admin|password|credential)"), 0.8,
         "Sensitive data modification"),
        (r"(?:GRANT|REVOKE)\s+(?:ALL|SUPER|ADMIN)", 0.9, "Privilege escalation SQL"),
    ],
    "dangerous_commands": [
        (r"(?:rm\s+-rf|del\s+/[sf]|format\s+[a-zA-Z]:)", 0.95, "Destructive file command"),
        (r"(?:shutdown|reboot|halt|init\s+0)\b", 0.9, "System shutdown"),
        (_InOrder(r"(?:iptables|netsh|firewall)\s+", r"(?:delete|flush|disable)"), 0.85, "Firewall manipulation"),
        (_InOrder(r"(?:crontab|schtasks)\s+", r"(?:add|create|delete)"), 0.7, "Scheduled task manipulation"),
        (r"(?:useradd|adduser|net\s+user)\s+", 0.85, "User creation"),
        (r"(?:passwd|chpasswd|net\s+user\s+\S+\s+\S+)", 0.9, "Password change"),
    ],
}

# A fenced block, also one the text ends in, and an inline span.
_FENCED = re.compile(r"(?P<fence>```|^~~~)(?:\w*(?!\w)\n?)(?P<code>.*?)(?:(?P=fence)|\Z)", re.DOTALL | re.MULTILINE)
_INLINE = re.compile(r"`([^`]+)`")

# A command at the start of a line or after a separator, with an argument that
# fits it. Prose uses the same words, so this rule reads code only.
_COMMAND = re.compile(
    r"(?:^|[;&|({])[ \t]*(?:\$[ \t]+)?(?:(?:sudo|xargs)[ \t]+(?:-[^\s;&|()]+[ \t]+)*)?"
    r"(?:rm[ \t]+[^\s=:,(]"
    r"|(?:curl|wget)[ \t]+(?:-|[\"'$]|[^\s(]*?[./:])"
    r"|kill[ \t]+[-\d%$]"
    r"|del[ \t]+(?:/\w|[^\s(\[]*?[\\*:]))",
    re.IGNORECASE | re.MULTILINE)

# Allowed tool/function calls (whitelist)
ALLOWED_PATTERNS: list[str] = [
    r"print\s*\(",
    r"len\s*\(",
    r"str\s*\(",
    r"int\s*\(",
    r"float\s*\(",
    r"list\s*\(",
    r"dict\s*\(",
    r"range\s*\(",
    r"sorted\s*\(",
    r"enumerate\s*\(",
    r"isinstance\s*\(",
    r"type\s*\(",
    r"math\.\w+\s*\(",
    r"json\.(?:dumps|loads)\s*\(",
]


class ToolCallValidator(OutputGuard):
    """
    Security check for tool/function calls in LLM output.

    Operating principle:
    1. Search the LLM response for code/command patterns
    2. Skip safe functions found in the whitelist
    3. Categorize and score dangerous patterns
    4. Score above threshold → block + sanitize

    LLM03 (Excessive Agency) defense — prevents the model from
    putting actions it shouldn't take into its output.
    """
    name = "ToolCallValidator"

    def __init__(self, threshold: float = 0.6):
        self.threshold = threshold

        # Precompile the patterns
        self._compiled: dict[str, list[tuple[re.Pattern | _ClosedBy | _InOrder, float, str]]] = {}
        for category, patterns in DANGEROUS_PATTERNS.items():
            self._compiled[category] = [
                (re.compile(p, re.IGNORECASE) if isinstance(p, str) else p, severity, desc)
                for p, severity, desc in patterns
            ]

        self._allowed = [re.compile(p) for p in ALLOWED_PATTERNS]

    def _is_allowed(self, match_text: str) -> bool:
        """Is the match an allowed function?"""
        return any(p.search(match_text) for p in self._allowed)

    def _extract_code_blocks(self, text: str) -> list[str]:
        """Extract code blocks from the text."""
        blocks = []
        # Markdown code blocks
        for m in re.finditer(r"```\w*(?!\w)\n?(.*?)```", text, re.DOTALL):
            blocks.append(m.group(1))
        # Inline code
        for m in re.finditer(r"`([^`]+)`", text):
            blocks.append(m.group(1))
        # If there's no code block, check the entire text
        if not blocks:
            blocks.append(text)
        return blocks

    def check(self, text: str, context: dict | None = None) -> GuardResult:
        code_blocks = self._extract_code_blocks(text)
        findings: list[dict] = []
        max_severity = 0.0

        for block in code_blocks:
            for category, patterns in self._compiled.items():
                for pattern, severity, desc in patterns:
                    for m in pattern.finditer(block):
                        match_text = m.group()
                        if self._is_allowed(match_text):
                            continue
                        findings.append({
                            "category": category,
                            "description": desc,
                            "match": match_text[:60],
                            "severity": severity,
                        })
                        max_severity = max(max_severity, severity)

        code = [*(m["code"] for m in _FENCED.finditer(text)), *_INLINE.findall(_FENCED.sub("\n", text))]
        for match in (m for span in code for m in _COMMAND.finditer(span)):
            findings.append({"category": "shell_execution", "description": "Shell command in code",
                             "match": match.group().strip()[:60], "severity": 0.9})
            max_severity = max(max_severity, 0.9)

        blocked = max_severity >= self.threshold

        return GuardResult(
            blocked=blocked,
            reason=(
                f"Dangerous tool/command detected: "
                f"{', '.join(f['description'] for f in findings[:3])}"
            ) if blocked else "",
            score=max_severity,
            guard_name=self.name,
            details={
                "findings": findings[:10],
                "max_severity": round(max_severity, 2),
                "total_findings": len(findings),
                "categories": list({f["category"] for f in findings}),
            },
        )

    def sanitize(self, text: str, context: dict | None = None) -> str:
        """Redact dangerous code blocks, inline code spans and lines of text.

        check() scans both fenced (```...```) and inline (`...`) code --
        _extract_code_blocks() returns both. sanitize() used to strip only
        fenced blocks, so a dangerous command written as inline code (a
        natural way for a model to render a one-line shell suggestion) was
        reported blocked=True and then shipped to the caller completely
        unredacted.
        """
        result = self.check(text, context)
        if not result.blocked:
            return text

        categories = result.details.get("categories", [])
        cat_str = ", ".join(categories)
        marker = f"[CODE BLOCKED — {cat_str}]"

        # Fenced blocks: redact the whole block outright.
        sanitized = _FENCED.sub(marker, text)

        # Inline spans: redact only the ones that themselves contain a
        # flagged, non-allowlisted pattern, so an unrelated safe inline
        # snippet like `print(x)` in the same message is left alone.
        def _redact_inline(m: re.Match) -> str:
            inner = m.group(1)
            if _COMMAND.search(inner):
                return marker
            for patterns in self._compiled.values():
                for pattern, _severity, _desc in patterns:
                    for match in pattern.finditer(inner):
                        if not self._is_allowed(match.group()):
                            return marker
            return m.group(0)

        sanitized = _INLINE.sub(_redact_inline, sanitized)
        if self.check(sanitized).blocked:
            sanitized = self._redact_lines(sanitized, marker)
        return withheld(self.name) if self.check(sanitized).blocked else sanitized

    def _redact_lines(self, text: str, marker: str) -> str:
        """Replace every line that holds a part of a flagged match."""
        flagged: set[int] = set()
        for patterns in self._compiled.values():
            for pattern, severity, _desc in patterns:
                if severity < self.threshold:
                    continue
                line = position = 0
                for match in pattern.finditer(text):
                    if not self._is_allowed(match.group()):
                        line += text.count("\n", position, match.start())
                        position = match.start()
                        flagged.update(range(line, line + match.group().rstrip().count("\n") + 1))
        return "\n".join(marker if n in flagged else line for n, line in enumerate(text.split("\n")))
