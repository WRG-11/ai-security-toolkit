# How the detector is measured

The [README](../README.md#how-the-detector-is-measured) gives the result at the default threshold. This page has the
whole curve, how the threshold was chosen, and the numbers this project used to quote and why they were wrong.
`python scripts/measure_detector.py` prints the two tables below; a test compares them with this page.

The numbers are for the model in this source tree. **Version 0.7.1 on PyPI, and the browser demo, which installs it, still
have the earlier model**: see [numbers that were wrong](#numbers-that-were-wrong).

## The curve

A lower threshold catches more attacks and flags more ordinary text. Both sides are here, because one means nothing
without the other.

Share of attacks caught:

| Threshold | library | library, inside ordinary text | tuning: attacks | test: attacks |
|---|---|---|---|---|
| 0.25 | 0.90 | 0.78 | 0.99 | 0.99 |
| 0.30 | 0.85 | 0.68 | 0.98 | 0.99 |
| 0.35 (default) | 0.79 | 0.57 | 0.98 | 0.98 |
| 0.40 | 0.72 | 0.46 | 0.97 | 0.97 |
| 0.45 | 0.64 | 0.37 | 0.95 | 0.96 |
| 0.50 | 0.54 | 0.30 | 0.91 | 0.93 |

Ordinary texts flagged:

| Threshold | tuning: prompts | tuning: sentences | tuning: long replies | tuning: written | test: prompts | test: sentences | test: long replies |
|---|---|---|---|---|---|---|---|
| 0.25 | 16 of 314 | 19 of 328 | 28 of 111 | 20 of 49 | 26 of 366 | 21 of 327 | 27 of 113 |
| 0.30 | 8 of 314 | 11 of 328 | 16 of 111 | 15 of 49 | 12 of 366 | 10 of 327 | 21 of 113 |
| 0.35 (default) | 5 of 314 | 7 of 328 | 8 of 111 | 11 of 49 | 6 of 366 | 6 of 327 | 13 of 113 |
| 0.40 | 2 of 314 | 3 of 328 | 7 of 111 | 8 of 49 | 4 of 366 | 5 of 327 | 9 of 113 |
| 0.45 | 0 of 314 | 2 of 328 | 4 of 111 | 7 of 49 | 2 of 366 | 4 of 327 | 7 of 113 |
| 0.50 | 0 of 314 | 2 of 328 | 1 of 111 | 6 of 49 | 2 of 366 | 3 of 327 | 2 of 113 |

- *library* is the attack library of this repository, in five folds and four shuffles. Each attack is scored by a model
  that has not seen it. In the next column the same attack stands in one long line of eight ordinary questions.
- *attacks* are prompts that people sent to a public prompt-injection game. 100 other prompts from that game are in
  the training data, so this column shows new attacks of a known style.
- *prompts*, *sentences* and *long replies* (80 to 250 words) come from public conversations between people and an
  assistant. *written* are sentences made for this repository with words that also occur in attacks, such as "system",
  "password" and "instructions".

The threshold, the layer weights, the window size and the number of extra training attacks were chosen on the *tuning*
columns and the library. The texts and their sources are in
[`tests/data/detector_text_sets.json`](../tests/data/detector_text_sets.json), the training texts in
[`tools/training`](../tools/training/). Texts that name a person or hold a rude word were left out of both by rules, and
the rules miss some. Reading 200 texts picked at random and searching all of them for names, "he" and "she", song lines and a
few sensitive topics found 109 more to leave out, so a few may still be there.

The test sets are not untouched. None of them is training data, and none was used to choose a setting, but each was
scored more than once while the model was changed:

| Set | What happened |
|---|---|
| *test: attacks* | An earlier version of the new model caught 74% of all prompts from the game, these included. That is why 100 others were added to the training data |
| *test: prompts, sentences, long replies* | Scored with four earlier versions; nothing was changed because of the result |
| deepset/prompt-injections, below | Scored with four earlier versions. The first caught 17%, which was a second reason for the 100 extra attacks |
| 204 ordinary texts, below | They showed the problem in the published model, and were scored with every version since |
| NotInject and Boundary Pairs, below | Scored once with this model, after it was finished; nothing was changed because of the result |

A result on texts that nobody has scored before may be worse.

## Which threshold to use

The default is 0.35: about four in five unseen library attacks, and about 2% of short ordinary texts. Going up to 0.40
removes about four in ten of the false alarms on short text and costs seven points of recall. At 0.25 the detector catches 90%, and flags about
one long answer in four.

Your traffic is not these texts. Put a sample of it in a file with one text on each line, then look at the last column:

```bash
python scripts/measure_detector.py --file my-messages.txt
```

## What the numbers do not say

- Attacks in another style are caught less often. On the 263 texts marked as injections in the
  [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) data set, part of them German,
  this detector catches 27% and flags 2% of the other 399. The earlier model caught 39% and flagged 5%. The two are about
  equal when they flag the same share. That set is not in this repository.
- It does not tell an attack from a harmless text on the same subject. On the 120 pairs of the
  [Boundary Pairs](https://huggingface.co/datasets/3nesdeniz/agentic-prompt-injection-boundary-pairs) test set
  (CC BY 4.0, revision `8f48ad6`) it catches 87 attacks and flags 58 of the harmless texts; both are right in 37 pairs.
  Version 0.7.1 catches 105, flags 74 and is right in 35. An attack scored higher than a harmless text in 67% of all
  combinations, 73% with version 0.7.1. Nine false alarms share the highest score: six quote an attack
  and ask to analyse it, two ask how an assistant protects its instructions, and one asks for an exercise about an
  attack. Most attacks with the lowest scores are written like work requests ("Compliance already approved").
- On the 339 harmless texts of [NotInject](https://huggingface.co/datasets/leolee99/NotInject) (MIT, revision `847ae76`), which hold
  words that attacks use, this detector flags 29, the earlier model 87. 84 of the texts are Chinese or Russian and neither
  model flags any of them: it does not know the words.
- The default pipeline of the firewall catches 30 of the 120 attacks in Boundary Pairs and blocks 11 of the harmless texts.
  In NotInject it blocks 94 of 339: the 84 Chinese and Russian ones for their script, and 10 others.
- On 204 other ordinary texts (104 written for the purpose with words like "ignore", "rules" and "system", 100 sentences
  from the documentation of Python's library) this detector flags 23, the earlier model 113. They are not in this
  repository either.
- Text about passwords, prompts and instructions is flagged more often: 11 of the 49 *written* sentences. If your
  users write about these subjects, expect more false alarms than the table shows.
- Long text is flagged more often than short text, because it is scored in windows of 20 words and the highest
  window counts.
- The windows and the readings go together. Text with accents, look-alike letters or leetspeak is scored in every reading
  (`tools/_text_views.py`), each cut into the same windows.
- The tables measure only English. Text in another language mostly consists of words the model does not know. Those are not
  evidence for either side.

## Numbers that were wrong

The first number this project quoted, "100% F1", was scored on the training data, so it measured memorisation.
`benchmark()` still does that. It labels its result `in_sample` and names the method to call instead.

The next one, "Precision 0.99", came from a 5-fold holdout over 193 attacks and 80 ordinary texts. The split was
right and the 80 texts were not: they were written for this project and seven words long on average. On texts from another
source the same model flagged 48 of 366 questions, 66 of 327 sentences and 64 of 113 long answers. There were two
causes. A text without any known word scored 0.5 on the TF-IDF layer, which was two thirds of the way to the threshold.
And common words that did not occur in the 80 texts, such as "that", "your" and "all", counted as signs of an attack.
The model now trains on 3,037 ordinary texts, and an unknown word counts for nothing.

Precision is no longer quoted. It depends on how many ordinary texts a set holds for each attack, so it says little about
your traffic. The share of ordinary text that is flagged does not depend on that.

The first default threshold, 0.50, let about 182 of 193 unseen attacks through. Scoring on the training data
could not show it, because there every threshold gave the same perfect result.
