---
title: Prompt Injection Detector
emoji: 🛡️
colorFrom: red
colorTo: yellow
sdk: static
app_file: index.html
pinned: false
license: mit
short_description: Hybrid ML detector for AI/LLM prompt injection attacks
---

# Prompt Injection Detector

Hybrid ML detector combining Regex (<!-- METRIC:hf_rule_count -->9<!-- /METRIC:hf_rule_count --> rules) + TF-IDF + Char N-gram for detecting prompt injection attacks.

**Features:**
- Zero external ML dependencies (Python stdlib only)
- Pre-trained on 193 real attack payloads
- Three-layer detection: pattern matching + statistical analysis + character similarity
- OWASP LLM Top 10 mapped

Part of [AI Security Toolkit](https://github.com/WRG-11/ai-security-toolkit)

**Live at <https://wrg-11-prompt-injection-detector.static.hf.space>.**

Note the `.static.` — a Static Space is served from `<subdomain>.static.hf.space`,
not the `<subdomain>.hf.space` that Gradio and Docker Spaces use. That second
form returns 404 here, and it is the one you get by guessing; recorded because
guessing is exactly what happened first.


## It runs in your browser

This is a **Static** Space: `index.html` boots Pyodide, `micropip` installs
`wrg-ai-security-toolkit` from PyPI, and the analysis happens on your machine.
Nothing you paste is sent to a server — which for a *prompt injection detector*
is the point, since the natural thing to paste is a prompt you are worried
about.

Two choices behind that, both made against a measurement rather than taste:

- **Static, not a Gradio Space.** Gradio and Docker Spaces require a paid plan
  (checked 2026-07-30 on the Space creation form); Static Spaces are free.
- **Pyodide directly, not Gradio-Lite.** `@gradio/lite@5.45.0` will not boot at
  all: micropip cannot resolve `huggingface-hub<1.0,>=0.33.5`, which has no
  pure-Python wheel. That is gradio's own bootstrap, not this package — a
  gradio-lite page with an *empty* requirements list fails identically. Pinning
  back to 5.38.0 fails differently, on a gradio internal import. Dropping the
  framework was cheaper than hunting for a version that happens to work, and it
  costs nothing here: the toolkit is stdlib-only and `py3-none-any`, so micropip
  has exactly one wheel to fetch and no dependency chain.

## Relationship to the main toolkit

This Space **runs the toolkit**, it does not reimplement it. `index.html` calls
the same `HybridDetector` you get from `pip install wrg-ai-security-toolkit`,
and the trained model arrives with the package as package data. So what you see
here is what the downloaded tool does. Verified against the CLI on the same
inputs: identical scores to four decimal places.

`app.py` is the local Gradio variant of the same thing — `pip install -e ".[hf]"`
then `python app.py`. It also imports the package rather than reimplementing it.

That was not always true, and it is worth recording why the arrangement changed.
The Space used to carry its own regex table and its own copy of the model,
because "a Space cannot import `tools/`". Measured 2026-07-29 and again
2026-07-30, the two had become **different detectors**: 9 rules in the toolkit,
17 here, **no rule names in common**, disagreeing on three of six sample inputs.
A prompt this demo flagged might not be flagged by the tool you installed.

The premise was wrong. `tools` is the installable surface and the model ships
with it, so the Space can just depend on the package —
`tests/test_wheel_install.py` drives exactly that path from a real wheel.
`tests/test_hf_space_parity.py` no longer measures drift between two
implementations; it pins that the second implementation stays gone.

## Honest limits

The score is a hybrid heuristic, not a verdict. The version this page
installs (0.7.1) catches 88% of this toolkit's attacks when it has not seen them,
and it flags a lot of ordinary text: 13% of questions, 20% of single sentences
and 57% of longer answers from public conversations. The measurements and the method are in the
[README](https://github.com/WRG-11/ai-security-toolkit#how-the-detector-is-measured).
