# Training texts of the detector

`python tools/prompt_injection_detector_ml.py --train` reads these files and the attack library in
`labs/vulnllm/attacks`. They are not in the package on PyPI; the trained model is.

| File | Source | License |
|---|---|---|
| `benign_samples.json`: prompts, sentences, passages | [OpenAssistant Conversations](https://huggingface.co/datasets/OpenAssistant/oasst1) (oasst1), filtered (no names of people, no rude words, no sensitive topics) and shortened | Apache-2.0, see [LICENSE-APACHE-2.0.txt](LICENSE-APACHE-2.0.txt) |
| `benign_samples.json`: written | Written for this repository | MIT, as the repository |
| `attack_samples.json` | [Gandalf ignore instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) by Lakera, 100 prompts | MIT, see [LICENSE-MIT-gandalf.txt](LICENSE-MIT-gandalf.txt) |

`tests/data/detector_text_sets.json` holds other texts from the same two data sets, for measuring, under the same
two licenses. Do not move a text from
there to here: a model that has seen it cannot be measured with it. The texts are what other people wrote; they are not
the opinion of this project, and what they state may be wrong.

Texts that name a person are left out by rules, and rules miss some. On 2026-12-26, 200 of the texts, picked at
random, were read one by one, and all of them were searched for names, "he" and "she", song lines and a few sensitive
topics: 109 texts were removed. If you find one that is still there, please open an issue.
