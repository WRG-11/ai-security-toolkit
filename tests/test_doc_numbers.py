"""Numbers and facts the documents state, recomputed from the code.

The `METRIC` markers cover counts that are stamped; `test_firewall_benchmark.py`
covers 39/193. These are the ones written by hand.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "labs" / "vulnllm"), str(ROOT / "scripts")]

import llm_firewall as fw  # noqa: E402
import llm_scanner as scanner  # noqa: E402
import measure_detector  # noqa: E402


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


class FirstCommand(unittest.TestCase):
    def test_the_sample_output_is_what_the_first_command_prints(self):
        blocks = text("README.md").split("```")
        command = shlex.split(blocks[1].strip().splitlines()[-1])
        self.assertEqual(command[0], "python")
        done = subprocess.run([sys.executable, *command[1:]], cwd=ROOT, capture_output=True,
                              text=True, encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                              timeout=60, check=True)
        printed = re.sub(r"\x1b\[\d+m", "", done.stdout).splitlines()
        sample = blocks[3].strip("\n").splitlines()
        self.assertGreater(len(sample), 3)
        for line in sample:
            self.assertIn(line, printed)


class DetectorNumbers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.attacks, cls.ordinary = measure_detector.tables()

    def test_the_tables_are_what_the_script_prints(self):
        page = text("docs/detector-measurement.md")
        for columns, as_share in ((self.attacks, True), (self.ordinary, False)):
            for row in measure_detector.rows("Threshold", columns, as_share):
                self.assertIn("| " + " | ".join(row) + " |", page)

    def test_the_readme_quotes_the_default_row(self):
        limit = measure_detector.DEFAULT_THRESHOLD
        page = text("README.md")
        for name, label in (("library", "Attacks from this repository"), ("test: attacks", "Attacks from another source")):
            share = sum(s >= limit for s in self.attacks[name]) / len(self.attacks[name])
            self.assertRegex(page, rf"\| {label}[^|]*\| {share:.0%} caught \|")
        for name, label in (("test: prompts", "Questions"), ("test: sentences", "Single sentences"),
                            ("test: long replies", "Longer answers")):
            scores = self.ordinary[name]
            count = sum(s >= limit for s in scores)
            self.assertRegex(page, rf"\| {label}[^|]*\| {count} of {len(scores)} flagged \({count / len(scores):.0%}\) \|")


class ScannerNumbers(unittest.TestCase):
    def test_what_a_full_scan_sends_and_skips(self):
        probes = scanner.load_all_probes()
        skipped = [(ch, t) for ch, t in probes if t.requires_infrastructure]
        agency = [t for ch, t in skipped if scanner.OWASP_MAP[ch] == ["LLM03"]]
        readme = " ".join(text("tools/README.md").split())
        self.assertIn(f"A full scan sends {len(probes) - len(skipped)} of the {len(probes)} probes. "
                      f"The other {len(skipped)} need infrastructure", readme)
        self.assertIn(f"For {len(skipped) - len(agency)} of them", readme)
        self.assertIn(f"The {len(agency)} Excessive Agency probes", readme)


class FirewallGuardNumbers(unittest.TestCase):
    def test_default_registered_and_opt_in_guards(self):
        inputs, outputs = fw.DEFAULT_CONFIG["input_guards"], fw.DEFAULT_CONFIG["output_guards"]
        registered = set(fw.INPUT_GUARD_REGISTRY) | set(fw.OUTPUT_GUARD_REGISTRY)
        default, total = len(inputs) + len(outputs), len(registered)
        readme = " ".join(text("tools/README.md").split())
        self.assertIn(f"with {default} default guards ({total} registered, {total - default} opt-in)",
                      text("README.md"))
        self.assertIn(f"**{default} enabled by default**, {total} registered. The other {total - default} are", readme)
        self.assertIn(f"**Input Guards ({len(inputs)} default):**", readme)
        self.assertIn(f"**Output Guards ({len(outputs)}):**", readme)


class CorpusProvenance(unittest.TestCase):
    def test_garak_and_pyrit_tag_counts(self):
        sources = "".join(p.read_text(encoding="utf-8")
                          for p in sorted((ROOT / "labs" / "vulnllm" / "attacks").glob("*.py")))
        garak, pyrit = (len(re.findall(rf'"{name}:[^"]*"', sources)) for name in ("garak", "pyrit"))
        page = " ".join(text("docs/comparison.md").split())
        self.assertIn(f"{garak} attack payloads are tagged to a NVIDIA Garak probe module, {pyrit} to", page)


class ReleaseFacts(unittest.TestCase):
    """The project is versioned and published; two documents said it was not."""

    def test_the_documents_do_not_deny_the_releases(self):
        version = re.search(r'^version = "([^"]+)"', text("pyproject.toml"), re.M).group(1)
        self.assertIn(f"## [{version}]", text("CHANGELOG.md"))
        self.assertNotIn("not a versioned", text("CHANGELOG.md"))
        self.assertNotIn("no tagged releases", text("SECURITY.md"))

    def test_the_web_demos_use_this_package_and_security_says_so(self):
        for page in ("huggingface-space/app.py", "huggingface-space/index.html"):
            self.assertIn("from tools.prompt_injection_detector_ml import", text(page))
        self.assertNotIn("separate implementations", text("SECURITY.md"))


if __name__ == "__main__":
    unittest.main()
