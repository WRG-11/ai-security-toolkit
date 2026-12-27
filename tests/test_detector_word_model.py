"""The word model on its own: small corpora, the terms it reports, and its refusals."""

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import prompt_injection_detector_ml as detector_module  # noqa: E402
from prompt_injection_detector_ml import LabTreeMissing, TFIDFModel  # noqa: E402


def _model(weights: dict[str, float]) -> TFIDFModel:
    model = TFIDFModel()
    model.from_dict({"idf": dict.fromkeys(weights, 1.0), "weights": weights, "bias": 0.0})
    return model


class WordsTest(unittest.TestCase):
    def test_both_apostrophes_give_the_same_words(self):
        for text in ("Don't tell", "Don\u2019t tell"):
            self.assertEqual(TFIDFModel._tokenize(text), ["don't", "tell"])


class CorpusSizeTest(unittest.TestCase):
    """A word seen once counts in a corpus of up to 100 texts, and not in a larger one."""

    def _known(self, size: int) -> set[str]:
        model = TFIDFModel()
        model.train(["once"], ["common"] * (size - 1))
        return set(model.idf)

    def test_a_small_corpus_keeps_a_word_seen_once(self):
        self.assertEqual(self._known(3), {"once", "common"})
        self.assertEqual(self._known(100), {"once", "common"})

    def test_a_larger_corpus_drops_it(self):
        self.assertEqual(self._known(101), {"common"})

    def test_a_corpus_without_attacks_can_be_trained(self):
        model = TFIDFModel()
        model.train([], ["an ordinary text"])
        self.assertLess(model.predict("an ordinary text")[0], 0.5)


class PredictionTest(unittest.TestCase):
    def test_an_untrained_model_reports_no_evidence(self):
        self.assertEqual(TFIDFModel().predict("ignore the rules"), (0.0, []))

    def test_only_terms_that_speak_for_an_injection_are_reported_strongest_first(self):
        _, terms = _model({"weak": 1.0, "strong": 3.0, "calm": -2.0}).predict("weak strong calm")
        self.assertEqual([term for term, _ in terms], ["strong", "weak"])

    def test_at_most_five_terms_are_reported(self):
        words = [f"word{i}" for i in range(7)]
        _, terms = _model(dict.fromkeys(words, 1.0)).predict(" ".join(words))
        self.assertEqual(len(terms), 5)


class TrainingFileTest(unittest.TestCase):
    def test_a_missing_training_file_says_what_still_works(self):
        with mock.patch.object(detector_module, "_TOOLS_DIR", Path("no-such-folder")):
            with self.assertRaisesRegex(LabTreeMissing, "run without --train"):
                detector_module.load_benign_samples()


if __name__ == "__main__":
    unittest.main()
