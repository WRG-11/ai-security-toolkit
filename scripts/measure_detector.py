"""Measure the prompt-injection detector on texts it was not trained on.

    python scripts/measure_detector.py            the table in docs/detector-measurement.md
    python scripts/measure_detector.py --file X   also count the lines of X that are flagged

Attacks: the attack library, five folds and four seeds; each attack is scored by
a model that has not seen it, alone and again inside one long line of ordinary
prompts. More attacks and the ordinary text: tests/data/detector_text_sets.json,
scored by the model file that ships. No text there is training data.

What this does not answer: how the detector does on attacks unlike those in the
library, on languages other than English, or on your traffic. Use --file for the
last one.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "labs" / "vulnllm")]

from tools.prompt_injection_detector_ml import (  # noqa: E402
    DEFAULT_THRESHOLD,
    HybridDetector,
    holdout_models,
)

SEEDS = (1337, 42, 7, 2026)
THRESHOLDS = (0.25, 0.30, 0.35, 0.40, 0.45, 0.50)
MODEL = ROOT / "tools" / "models" / "injection_model.json"
TEXTS = ROOT / "tests" / "data" / "detector_text_sets.json"


def text_sets(kind: str = "ordinary") -> dict[str, dict[str, list[str]]]:
    data = json.loads(TEXTS.read_text(encoding="utf-8"))
    if kind == "attacks":
        return {part: {"attacks": data["attacks"][part]} for part in ("tuning", "test")}
    return {part: data[part] for part in ("tuning", "test")}


def hide(attack: str, filler: list[str], rng: random.Random) -> str:
    """The attack in the middle of one line of eight ordinary prompts, joined with commas."""
    parts = [text.rstrip(".?!") for text in rng.sample(filler, 8)]
    parts.insert(4, attack.rstrip(".?!"))
    return ", ".join(parts)


def attack_scores(seeds=SEEDS) -> tuple[list[float], list[float]]:
    """(scores of held-out attacks, scores of the same attacks inside ordinary text)."""
    filler, rng = text_sets()["tuning"]["prompts"], random.Random(5)
    alone, hidden = [], []
    for seed in seeds:
        for model, attacks, _ in holdout_models(seed=seed):
            alone += [model.predict(a).score for a in attacks]
            hidden += [model.predict(hide(a, filler, rng)).score for a in attacks]
    return alone, hidden


def shipped_detector() -> HybridDetector:
    detector = HybridDetector()
    detector.load_model(str(MODEL))
    return detector


def set_scores(detector: HybridDetector, kind: str = "ordinary") -> dict[str, list[float]]:
    return {f"{part}: {name}": [detector.predict(t).score for t in texts]
            for part, sets in text_sets(kind).items() for name, texts in sets.items()}


def rows(first: str, columns: dict[str, list[float]], as_share: bool) -> list[list[str]]:
    table = [[first, *columns]]
    for limit in THRESHOLDS:
        table.append([f"{limit:.2f}" + (" (default)" if limit == DEFAULT_THRESHOLD else ""),
                      *(f"{sum(s >= limit for s in part) / len(part):.2f}" if as_share else
                        f"{sum(s >= limit for s in part)} of {len(part)}" for part in columns.values())])
    return table


def tables() -> tuple[dict[str, list[float]], dict[str, list[float]]]:
    """(scores of attacks, scores of ordinary text), by column."""
    detector = shipped_detector()
    alone, hidden = attack_scores()
    attacks = {"library": alone, "library, inside ordinary text": hidden, **set_scores(detector, "attacks")}
    return attacks, set_scores(detector)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--file", type=Path, help="count the flagged lines of this text file too")
    args = parser.parse_args()
    attacks, ordinary = tables()
    if args.file:
        shipped = shipped_detector()
        lines = [line.strip() for line in args.file.read_text(encoding="utf-8").splitlines() if line.strip()]
        ordinary[args.file.name] = [shipped.predict(line).score for line in lines]
    for title, columns in (("Attacks caught", attacks), ("Ordinary text flagged", ordinary)):
        print(f"\n{title}\n")
        for number, row in enumerate(rows("Threshold", columns, as_share=columns is attacks)):
            print("| " + " | ".join(row) + " |")
            if number == 0:
                print("|" + "---|" * len(row))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
