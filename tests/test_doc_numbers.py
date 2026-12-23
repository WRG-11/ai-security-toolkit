"""Numbers and facts the documents state, recomputed from the code.

The `METRIC` markers cover counts that are stamped; `test_firewall_benchmark.py`
covers 34/193. These are the ones written by hand.
"""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "labs" / "vulnllm"), str(ROOT / "tests")]

import llm_firewall as fw  # noqa: E402
import llm_scanner as scanner  # noqa: E402
from test_detector_generalisation import holdout  # noqa: E402

SEEDS = (1337, 42, 7, 2026)


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def mean(runs, key):
    return sum(run[key] for run in runs) / len(runs)


class DetectorNumbers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = [holdout(seed=seed) for seed in SEEDS]

    def test_readme_holdout_row_is_the_mean_of_the_four_seeds(self):
        row = re.search(r"\| 5-fold holdout[^|]*\| ([\d.]+) \| ([\d.]+) \| ([\d.]+) \|", text("README.md"))
        self.assertEqual(row.groups(), tuple(f"{mean(self.runs, k):.2f}" for k in ("f1_score", "recall", "precision")))

    def test_the_readme_command_averages_the_same_seeds(self):
        command = text("README.md").split("## How the detector is measured", 1)[1].split("```", 2)[1]
        self.assertIn(f"seed=s) for s in {SEEDS}", command)

    def test_default_row_of_the_threshold_table(self):
        cells = [f"{mean(self.runs, k):.3f}" for k in ("f1_score", "recall", "precision")]
        expected = "| 0.30 (default) | {} | {} | {} | {:g} |".format(*cells, mean(self.runs, "false_positive"))
        self.assertIn(expected, text("docs/detector-measurement.md"))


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
