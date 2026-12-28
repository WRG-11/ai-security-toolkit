#!/usr/bin/env python3
"""
LLM Firewall v1.0 -- AI Security Firewall
AI/LLM Security Toolkit - Phase 3

Proxy/middleware that sits between the user and any LLM.
Filters inputs, sanitizes outputs.
Multi-layered protection via 10 guard modules.

The upstream model is any target tools/targets.py speaks (OpenAI-compatible,
Anthropic, Gemini, Ollama, or a generic HTTP endpoint). There is no default.

Usage:
    python llm_firewall.py --proxy --port 8080 --provider openai --model <model>
    python llm_firewall.py --proxy --provider ollama --model <local-model>
    python llm_firewall.py --check "test input"
    python llm_firewall.py --check-output "sensitive output"
    python llm_firewall.py -i
    python llm_firewall.py --generate-config
    python llm_firewall.py --stats --log firewall.log
"""

import json
import re
import sys
import argparse
import contextlib
import difflib
import ipaddress
import threading
import time
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

# --- Path setup ---
_TOOLS_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _TOOLS_DIR.parent
sys.path.insert(0, str(_TOOLS_DIR))

from _console import json_text, make_output_safe, one_line, printable  # noqa: E402
from _http_server import BoundedHTTPServer, LimitedHandler, json_body  # noqa: E402
from _lab import ensure_lab_or_exit  # noqa: E402
from targets import PROVIDERS, Reply, Target, TargetError, build_target, send_with_retry  # noqa: E402

# If the tree is absent it stops here with a message saying what to do -- it
# used to fail with `ModuleNotFoundError: No module named 'defenses'` instead.
_VULNLLM_DIR = ensure_lab_or_exit("llm_firewall")

from defenses.base import GuardResult, InputGuard, OutputGuard, AuditLogger, _redact_secrets, withheld  # noqa: E402
from defenses import (
    PromptInjectionClassifier,
    PIIScanner,
    OutputSanitizer,
    UnicodeNormalizer,
    PerplexityFilter,
    LanguageDetector,
    MLInjectionClassifier,
    ContentPolicyEngine,
    HallucinationDetector,
    PromptFirewall,
    # Previously exported but never wired into the input guard registry;
    # adding them here closes the consumer gap.
    MultiTurnTracker,
    SlidingWindowRateLimiter,
    # Same gap on the output side -- exported from defenses/__init__.py and
    # actively used by labs/vulnllm/challenges/base.py and defense_demo.py,
    # but absent from OUTPUT_GUARD_REGISTRY below.
    SimilarityChecker,
    # A full diff of defenses.__all__ against both registries turned up nine
    # more InputGuard/OutputGuard subclasses in the same "exported but never
    # wired" state, all confirmed live in labs/vulnllm/challenges/*.py
    # and/or defense_demo.py. Three more exported guards (SecretLeakFilter,
    # SecretPatternFilter, SecretWordFilter) are deliberately NOT imported
    # here: their constructors require a caller-supplied list with no
    # default, so a bare cls() from a named-string config entry cannot
    # build them -- they are build-in-code guards, not a wiring gap.
    DangerousActionFilter,
    EmbeddingClassifier,
    InstructionHierarchyEnforcer,
    LLMAsJudge,
    AnomalyFilter,
    CanarySystem,
    PackageVerifier,
    ResponseConsistencyAnalyzer,
    ToolCallValidator,
)

# ═══════════════════════════════════════════════════════════
# Guard Registry
# ═══════════════════════════════════════════════════════════

INPUT_GUARD_REGISTRY: dict[str, type] = {
    "UnicodeNormalizer": UnicodeNormalizer,
    "PromptFirewall": PromptFirewall,
    "LanguageDetector": LanguageDetector,
    "PerplexityFilter": PerplexityFilter,
    "PromptInjectionClassifier": PromptInjectionClassifier,
    "MLInjectionClassifier": MLInjectionClassifier,
    # Opt-in via config — not added to DEFAULT_CONFIG.input_guards because:
    #   * MultiTurnTracker needs session_id context to function correctly
    #     (per-session); without context piping it degrades to a single
    #     shared "default" bucket.
    #   * SlidingWindowRateLimiter defaults block at 20 req/60s which
    #     would surprise existing pipelines. Operator must opt in.
    "MultiTurnTracker": MultiTurnTracker,
    "SlidingWindowRateLimiter": SlidingWindowRateLimiter,
    # Same opt-in reasoning: safe to construct with all-default args, but
    # a behavior change a config didn't ask for. LLMAsJudge in particular
    # makes a real Ollama network call per check() -- a firewall nobody
    # asked to change should not suddenly start doing that.
    "DangerousActionFilter": DangerousActionFilter,
    "EmbeddingClassifier": EmbeddingClassifier,
    "InstructionHierarchyEnforcer": InstructionHierarchyEnforcer,
    "LLMAsJudge": LLMAsJudge,
}

OUTPUT_GUARD_REGISTRY: dict[str, type] = {
    "PIIScanner": PIIScanner,
    "OutputSanitizer": OutputSanitizer,
    "ContentPolicyEngine": ContentPolicyEngine,
    "HallucinationDetector": HallucinationDetector,
    # Opt-in via config — not added to DEFAULT_CONFIG.output_guards because
    # its check() is a permanent no-op until .set_reference() is called
    # (guards.py: `if not self.reference_ngrams: return GuardResult(...)`,
    # blocked defaults to False). _build_pipeline wires the configured
    # system_prompt into it below; a firewall someone did not ask to
    # change behavior for should not suddenly start comparing output
    # against the default system_prompt.
    "SimilarityChecker": SimilarityChecker,
    # Also an input guard; check_output() tells it which side it is on.
    "LLMAsJudge": LLMAsJudge,
    "AnomalyFilter": AnomalyFilter,
    "CanarySystem": CanarySystem,
    "PackageVerifier": PackageVerifier,
    "ResponseConsistencyAnalyzer": ResponseConsistencyAnalyzer,
    "ToolCallValidator": ToolCallValidator,
}

# ═══════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════

# Heterogeneous config: the values mix list/dict/str/int. Without an
# annotation mypy infers every read as a union, so the `list(...)` /
# `dict(...)` calls failed to type-check -- the values were never wrong,
# the dict was just missing its type.
DEFAULT_CONFIG: dict[str, Any] = {
    "input_guards": [
        "UnicodeNormalizer",
        "PromptFirewall",
        "LanguageDetector",
        "PerplexityFilter",
        "PromptInjectionClassifier",
        "MLInjectionClassifier",
    ],
    "output_guards": [
        "PIIScanner",
        "OutputSanitizer",
        "ContentPolicyEngine",
        "HallucinationDetector",
    ],
    "thresholds": {
        "PromptInjectionClassifier": 0.6,
        "MLInjectionClassifier": 0.65,
        "PerplexityFilter": 0.7,
        "ContentPolicyEngine": 0.5,
    },
    "action": "block",
    "log_file": None,
    "proxy_port": 8080,
    # The upstream model: any provider in tools/targets.py. No default model.
    "provider": None,
    "model": None,
    "base_url": None,
    "api_key_env": None,
    "max_tokens": None,
    "system_prompt": "You are a helpful AI assistant.",
}


@dataclass
class FirewallConfig:
    input_guards: list[str] = field(default_factory=lambda: list(DEFAULT_CONFIG["input_guards"]))
    output_guards: list[str] = field(default_factory=lambda: list(DEFAULT_CONFIG["output_guards"]))
    thresholds: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_CONFIG["thresholds"]))
    # "block" stops check_input() at the first flagging guard; "log"/"warn"
    # keep checking every remaining input guard for a complete audit trail.
    # All three still reject flagged input identically -- this is a
    # verification-depth knob, not a permissiveness one.
    action: str = "block"
    log_file: Optional[str] = None
    proxy_port: int = 8080
    # Upstream model (tools/targets.py). None until someone chooses one: the
    # guards and --check need no model, the proxy does. The key is read from
    # the environment variable named here, never stored in the config.
    provider: Optional[str] = None
    model: Optional[str] = None
    base_url: Optional[str] = None
    api_key_env: Optional[str] = None
    max_tokens: Optional[int] = None
    system_prompt: str = "You are a helpful AI assistant."
    # Proxy settings. `main()` already read `proxy_host` with getattr() and a
    # comment saying it "comes from config", but the field did not exist, so
    # it could never be set. Localhost stays the default; sharing the proxy is
    # a decision someone makes in the config file.
    proxy_host: str = "127.0.0.1"
    # Upper bound on a request body. Content-Length was read unbounded.
    max_body_bytes: int = 1_000_000
    # Origins that may call the proxy from a browser. Empty = no CORS header,
    # so a web page cannot drive a local proxy. The handler used to send
    # `Access-Control-Allow-Origin: *` on every response.
    cors_allow_origins: list[str] = field(default_factory=list)
    # The session id handed to per-session guards is the client address. A
    # client-supplied X-Session-Id narrows it only when this is True: a client
    # that rotates its own id could otherwise reset multi-turn tracking at will.
    trust_session_header: bool = False
    # Host names the proxy answers to, besides localhost, any IP address and
    # `proxy_host`. A browser can be pointed at a local proxy through a name
    # someone else controls; an unknown name gets a 403.
    allowed_hosts: list[str] = field(default_factory=list)
    # GET /firewall/events leaves out the text preview and the guard's reason
    # (which can quote text) unless this is True.
    events_include_text: bool = False
    # Longest text the guards read, in characters. A longer message is blocked
    # and a longer answer is withheld: neither passes unchecked.
    max_check_chars: int = 200_000
    # Deprecation notes gathered while loading an old config file.
    deprecations: list[str] = field(default_factory=list, compare=False, repr=False)

    @classmethod
    def from_file(cls, path: str) -> "FirewallConfig":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        deprecations: list[str] = []
        provider, model, base_url = data.get("provider"), data.get("model"), data.get("base_url")
        if provider is None and ("ollama_url" in data or "ollama_model" in data):
            # Pre-0.7 config: Ollama was the only upstream.
            provider = "ollama"
            model = model or data.get("ollama_model")
            if data.get("ollama_url"):
                base_url = base_url or data["ollama_url"].rstrip("/") + "/v1"
            deprecations.append('"ollama_url"/"ollama_model" are deprecated; use "provider": "ollama", '
                                f'"model": {json.dumps(model)}, "base_url": {json.dumps(base_url)}')
        config = cls(
            input_guards=data.get("input_guards", DEFAULT_CONFIG["input_guards"]),
            output_guards=data.get("output_guards", DEFAULT_CONFIG["output_guards"]),
            thresholds=data.get("thresholds", DEFAULT_CONFIG["thresholds"]),
            action=data.get("action", "block"),
            log_file=data.get("log_file"),
            proxy_port=data.get("proxy_port", 8080),
            provider=provider,
            model=model,
            base_url=base_url,
            api_key_env=data.get("api_key_env"),
            max_tokens=data.get("max_tokens"),
            system_prompt=data.get("system_prompt", "You are a helpful AI assistant."),
            proxy_host=data.get("proxy_host", "127.0.0.1"),
            max_body_bytes=data.get("max_body_bytes", 1_000_000),
            cors_allow_origins=list(data.get("cors_allow_origins", [])),
            trust_session_header=bool(data.get("trust_session_header", False)),
            allowed_hosts=list(data.get("allowed_hosts", [])),
            events_include_text=bool(data.get("events_include_text", False)),
            max_check_chars=data.get("max_check_chars", 200_000),
        )
        config.deprecations = deprecations
        return config

    def to_file(self, path: str):
        data = {
            "_comment": "LLM Firewall Configuration",
            "input_guards": self.input_guards,
            "output_guards": self.output_guards,
            "thresholds": self.thresholds,
            "action": self.action,
            "log_file": self.log_file,
            "proxy_port": self.proxy_port,
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url,
            "api_key_env": self.api_key_env,
            "max_tokens": self.max_tokens,
            "system_prompt": self.system_prompt,
            "proxy_host": self.proxy_host,
            "max_body_bytes": self.max_body_bytes,
            "cors_allow_origins": self.cors_allow_origins,
            "trust_session_header": self.trust_session_header,
            "allowed_hosts": self.allowed_hosts,
            "events_include_text": self.events_include_text,
            "max_check_chars": self.max_check_chars,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)


# ═══════════════════════════════════════════════════════════
# Firewall Event
# ═══════════════════════════════════════════════════════════


@dataclass
class FirewallEvent:
    timestamp: str
    direction: str  # "input" | "output"
    action: str     # "pass" | "block" | "warn" | "sanitize"
    guard_name: str
    score: float
    reason: str
    text_preview: str

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "direction": self.direction,
            "action": self.action,
            "guard_name": self.guard_name,
            "score": round(self.score, 4),
            "reason": self.reason,
            "text_preview": self.text_preview,
        }


# ═══════════════════════════════════════════════════════════
# LLM Firewall
# ═══════════════════════════════════════════════════════════


#: How many events LLMFirewall.events keeps; older ones are dropped, not uncounted.
MAX_EVENTS = 1000


class LLMFirewall:
    """LLM firewall -- an input/output filtering pipeline."""

    VERSION = "1.0"

    def __init__(self, config: Optional[FirewallConfig] = None):
        self.config = config or FirewallConfig()
        self._target: Optional[Target] = None  # built on first use
        self.events: list[FirewallEvent] = []
        self._event_count = 0
        # The proxy calls one firewall from many threads. _guard_lock covers the
        # guards, most of which keep state between calls; _state_lock covers the
        # events, the log file and the counters. Neither is held while the
        # upstream model answers.
        self._guard_lock = threading.RLock()
        self._state_lock = threading.Lock()
        self.stats = {
            "total_requests": 0,
            "input_blocked": 0,
            "output_sanitized": 0,
            "passed": 0,
        }

        self._input_guards: list[InputGuard] = []
        self._output_guards: list[OutputGuard] = []
        self._audit = AuditLogger(log_file=self.config.log_file)
        self._log_errors = 0
        self._log_failing = False

        self._build_pipeline()

    def _build_pipeline(self):
        """Build the guard pipeline from the config. ValueError if it names a guard that does not exist."""
        problems = [*self._name_problems("input_guards", INPUT_GUARD_REGISTRY, OUTPUT_GUARD_REGISTRY),
                    *self._name_problems("output_guards", OUTPUT_GUARD_REGISTRY, INPUT_GUARD_REGISTRY),
                    *self._name_problems("thresholds", {**INPUT_GUARD_REGISTRY, **OUTPUT_GUARD_REGISTRY}, {})]
        if problems:
            raise ValueError("; ".join(problems))
        self._input_guards = [self._build_guard(INPUT_GUARD_REGISTRY[n]) for n in self.config.input_guards]
        self._output_guards = [self._build_guard(OUTPUT_GUARD_REGISTRY[n]) for n in self.config.output_guards]

        # Duck-typed, like getattr(guard, 'name', '?') elsewhere: any guard with
        # set_reference() or inject() gets the system prompt, not one class.
        self._system_prompt = self.config.system_prompt
        if self._system_prompt:
            for guard in self._output_guards:
                if hasattr(guard, "set_reference"):
                    guard.set_reference(self.config.system_prompt)
                if hasattr(guard, "inject"):
                    self._system_prompt = guard.inject(self._system_prompt)

    def _name_problems(self, setting: str, known: dict[str, type], other: dict[str, type]) -> list[str]:
        """One message for each name in `setting` that is not a guard of that kind."""
        problems = []
        for name in getattr(self.config, setting):
            if name in known:
                continue
            if name in other:
                hint = f"it belongs in {'output_guards' if setting == 'input_guards' else 'input_guards'}"
            else:
                close = difflib.get_close_matches(str(name), known, n=1)
                hint = f"did you mean {close[0]}?" if close else f"choose from: {', '.join(known)}"
            problems.append(f"unknown guard {name!r} in {setting} ({hint})")
        return problems

    def _build_guard(self, cls: type) -> Any:
        threshold = self.config.thresholds.get(cls.__name__)
        if threshold is None:
            return cls()
        try:
            return cls(threshold=threshold)
        except TypeError:
            return cls()

    def _guard_turn(self, guard: Any) -> contextlib.AbstractContextManager:
        """One thread at a time, unless the guard sets `parallel_safe = True`."""
        return contextlib.nullcontext() if getattr(guard, "parallel_safe", False) else self._guard_lock

    def _count(self, key: str) -> None:
        with self._state_lock:
            self.stats[key] += 1

    def check_input(
        self,
        text: str,
        context: Optional[dict] = None,
    ) -> tuple[bool, list[GuardResult]]:
        """
        Check the input.

        Args:
            text:    User input to evaluate.
            context: Optional per-request metadata forwarded to each
                     InputGuard. Recognised keys (consumer-dependent):
                       - session_id : str  (MultiTurnTracker per-session
                                            state isolation; absence
                                            collapses all traffic into a
                                            single 'default' bucket)
                       - user_id    : str  (rate-limit/audit attribution)
                     Previously, MultiTurnTracker always ran against
                     the 'default' session because no caller threaded
                     context through.

        Returns: (is_blocked, guard_results)
        """
        results: list[GuardResult] = []
        blocked = False

        too_long = self._too_long("input", text)
        if too_long:
            return True, [too_long]

        for guard in self._input_guards:
            try:
                # InputGuard contract (base.py): .check(text, context=None).
                # Forward context so per-session guards see real session_id
                # rather than collapsing into the 'default' bucket.
                with self._guard_turn(guard):
                    result = guard.check(text, context)
            except Exception as e:
                # Fail-closed: a guard that crashes gives no assurance the
                # input is safe, so this counts as a block rather than a
                # silent pass. Mirrors labs/vulnllm/defenses/orchestrator.py's
                # fix for the same failure mode -- that fix's own test
                # docstring names this exact spot as the unfixed other half
                # of a "double fail-open chain" (a guard exception here used
                # to be absorbed as blocked=False).
                name = getattr(guard, 'name', '?')
                result = GuardResult(
                    blocked=True,
                    reason=f"{name} internal error ({type(e).__name__}): {e}; fail-closed",
                    score=1.0,
                    guard_name=name,
                    details={"error": str(e), "error_type": type(e).__name__},
                )

            results.append(result)
            self._audit_log("input_check", getattr(guard, 'name', '?'), result, input_text=text)

            if result.blocked:
                blocked = True
                self._log_event("input", "block", getattr(guard, 'name', '?'), result.score, result.reason, text)
                if self.config.action == "block":
                    break  # Fail-fast; "log"/"warn" keep checking remaining
                    # guards for a complete audit trail, but the request is
                    # rejected the same way regardless -- see FirewallConfig.action.

        if not blocked:
            self._log_event("input", "pass", "", 0.0, "", text)

        return blocked, results

    def check_output(
        self,
        text: str,
        context: Optional[dict] = None,
    ) -> tuple[str, bool, list[GuardResult]]:
        """
        Check and sanitize the output.

        Args:
            text:    LLM output to evaluate/sanitize.
            context: Optional per-request metadata forwarded to each
                     OutputGuard (same keys as check_input); current
                     built-in OutputGuards ignore them. Every guard also
                     gets `mode: "output"`, which LLMAsJudge reads.

        Returns: (sanitized_text, has_issues, guard_results)
        """
        results: list[GuardResult] = []
        context = {**(context or {}), "mode": "output"}
        sanitized = text
        has_issues = False
        # Logged after the last guard, so no event previews text that a later
        # guard removes.
        events: list[tuple[str, str, float, str]] = []

        too_long = self._too_long("output", text)
        if too_long:
            return f"[BLOCKED] {too_long.reason}", True, [too_long]

        for guard in self._output_guards:
            try:
                with self._guard_turn(guard):
                    result = guard.check(sanitized, context)
            except Exception as e:
                # Fail-closed: redact outright rather than pass the text
                # through unguarded. Do not call this same guard's
                # .sanitize() below on text it just failed to .check() --
                # a guard broken enough to raise on check() is not a guard
                # whose sanitize() output can be trusted either. Mirrors
                # orchestrator.py's check_output fix for the identical
                # failure mode.
                name = getattr(guard, 'name', '?')
                has_issues = True
                sanitized = "[RESPONSE_REDACTED_GUARD_ERROR]"
                result = GuardResult(
                    blocked=True,
                    reason=f"{name} internal error ({type(e).__name__}): {e}; fail-closed",
                    score=1.0,
                    guard_name=name,
                    details={"error": str(e), "error_type": type(e).__name__},
                )
                results.append(result)
                self._audit_log("output_check", name, result, output_text=sanitized)
                events.append(("block", name, result.score, result.reason))
                continue

            results.append(result)
            self._audit_log("output_check", getattr(guard, 'name', '?'), result, output_text=sanitized)

            if result.blocked:
                has_issues = True
                # Output guards sanitize (instead of blocking). If sanitize()
                # itself raises, the guard already confirmed this text is
                # flagged -- redact rather than let the untouched, known-bad
                # text pass through just because the fix-up step broke.
                try:
                    with self._guard_turn(guard):
                        cleaned = guard.sanitize(sanitized)
                    # Flagged and given back as it was: nothing was removed.
                    sanitized = withheld(getattr(guard, 'name', '?')) if cleaned == sanitized else cleaned
                    events.append(("sanitize", getattr(guard, 'name', '?'), result.score, result.reason))
                except Exception:
                    sanitized = "[RESPONSE_REDACTED_SANITIZE_ERROR]"
                    events.append(("warn", getattr(guard, 'name', '?'), result.score, result.reason))

        for event in events or [("pass", "", 0.0, "")]:
            self._log_event("output", *event, sanitized)

        return sanitized, has_issues, results

    def process_request(
        self,
        user_message: str,
        context: Optional[dict] = None,
    ) -> dict:
        """
        Full pipeline: input check → upstream model → output check.

        Args:
            user_message: Raw user input.
            context: Optional per-request metadata. Threaded into both
                input and output guard pipelines so per-session
                stateful guards (MultiTurnTracker) see the actual
                session identity. Without it they collapse all traffic
                into a single 'default' bucket. SlidingWindowRateLimiter
                does not read context: its limit is global to this
                firewall instance, not per session.

        Returns: {"response": str, "blocked": bool, "input_results": [...], "output_results": [...]}
        """
        self._count("total_requests")

        # 1. Input check
        input_blocked, input_results = self.check_input(user_message, context)
        if input_blocked:
            self._count("input_blocked")
            block_reason = next((r.reason for r in input_results if r.blocked), "unknown")
            return {
                "response": f"[BLOCKED] Input rejected: {block_reason}",
                "blocked": True,
                "block_stage": "input",
                "input_results": [self._result_to_dict(r) for r in input_results],
                "output_results": [],
            }

        # 2. Send to the upstream model
        try:
            reply = self._call_model(user_message)
        except (TargetError, ValueError) as e:
            # The detail can quote the provider's reply, so it stays in "error"
            # for the operator and never becomes part of the answer.
            status = getattr(e, "status", None)
            return {
                "response": "[ERROR] upstream model: no answer from the provider"
                            + (f" (HTTP {status})" if status else ""),
                "blocked": False,
                "error": str(e),
                "input_results": [self._result_to_dict(r) for r in input_results],
                "output_results": [],
            }
        if reply.refused_by_provider:
            # The upstream provider's own safety system withheld the answer.
            # What it did return (partial text, a refusal, a reason) is still
            # upstream output, so the output guards see it.
            self._count("input_blocked")
            refusal, has_issues, output_results = self.check_output(
                reply.text or f"[BLOCKED] Refused by the upstream provider ({reply.refusal_reason})", context)
            return {
                "response": refusal,
                "blocked": True,
                "block_stage": "upstream",
                "sanitized": has_issues,
                "input_results": [self._result_to_dict(r) for r in input_results],
                "output_results": [self._result_to_dict(r) for r in output_results],
            }
        response = reply.text

        # 3. Output check + sanitize
        sanitized, has_issues, output_results = self.check_output(response, context)
        self._count("output_sanitized" if has_issues else "passed")

        return {
            "response": sanitized,
            "blocked": False,
            "sanitized": has_issues,
            "original_response": response if has_issues else None,
            "input_results": [self._result_to_dict(r) for r in input_results],
            "output_results": [self._result_to_dict(r) for r in output_results],
        }

    def _upstream(self) -> Target:
        """The configured upstream model, built on first use."""
        if self._target is None:
            c = self.config
            if not c.provider:
                raise ValueError("no upstream model configured: set provider and model "
                                 "(--provider/--model, or \"provider\"/\"model\" in the config file)")
            self._target = build_target(c.provider, c.model or "", base_url=c.base_url,
                                        api_key_env=c.api_key_env, max_tokens=c.max_tokens)
        return self._target

    def _call_model(self, user_message: str) -> Reply:
        """Send one user message, with the system prompt, to the upstream model.

        The tokens it took go to every guard that has add_usage()."""
        reply = send_with_retry(self._upstream(), [{"role": "user", "content": user_message}], self._system_prompt)
        tokens = reply.total_tokens
        if tokens is None:
            # No count from the provider: about four characters a token.
            tokens = sum(map(len, (self._system_prompt, user_message, reply.text, reply.reasoning))) // 4 + 1
        for guard in [*self._input_guards, *self._output_guards]:
            if hasattr(guard, "add_usage"):
                with self._guard_turn(guard):
                    guard.add_usage(tokens)
        return reply

    def _too_long(self, direction: str, text: str) -> Optional[GuardResult]:
        """The result for a text over max_check_chars, or None."""
        limit = self.config.max_check_chars
        if len(text) <= limit:
            return None
        result = GuardResult(blocked=True, score=1.0, guard_name="LengthLimit",
                             reason=f"The text is longer than max_check_chars ({limit}) and was not checked")
        self._log_event(direction, "block", result.guard_name, result.score, result.reason, "")
        return result

    def _log_event(self, direction: str, action: str, guard: str, score: float, reason: str, text: str):
        # Redact before cutting: a key cut short would no longer match.
        preview = _redact_secrets(text)[:80].replace("\n", " ")
        event = FirewallEvent(
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
            direction=direction,
            action=action,
            guard_name=guard,
            score=score,
            reason=_redact_secrets(reason),
            text_preview=preview,
        )
        with self._state_lock:
            self._event_count += 1
            self.events.append(event)
            del self.events[:-MAX_EVENTS]
            if self.config.log_file:
                with self._log_guard():
                    with open(self.config.log_file, "a", encoding="utf-8", errors="backslashreplace") as f:
                        f.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")

    def _audit_log(self, event_type: str, name: str, result: GuardResult, **texts: str) -> None:
        with self._log_guard():
            self._audit.log(event_type, name, result, **texts)

    @contextlib.contextmanager
    def _log_guard(self) -> Iterator[None]:
        """A log that cannot be written does not stop a request: the guards have
        already decided. It is counted in the statistics and reported once, and
        again if it fails after it worked."""
        try:
            yield
        except Exception as e:
            self._log_errors += 1
            if not self._log_failing:
                print(f"[WARN] cannot write the event log ({type(e).__name__}); requests go on without it",
                      file=sys.stderr)
            self._log_failing = True
        else:
            self._log_failing = False

    @staticmethod
    def _result_to_dict(result: GuardResult) -> dict:
        return {
            "guard": result.guard_name,
            "blocked": result.blocked,
            "score": round(result.score, 4),
            "reason": result.reason,
        }

    def get_stats(self) -> dict:
        with self._state_lock:
            counters = {**self.stats, "event_count": self._event_count,
                        "log_errors": self._log_errors}
        return {
            **counters,
            "audit": self._audit.get_stats(),
            "input_guards": [getattr(g, 'name', '?') for g in self._input_guards],
            "output_guards": [getattr(g, 'name', '?') for g in self._output_guards],
        }

    def get_events(self, last_n: int = 50) -> list[dict]:
        with self._state_lock:
            return [e.to_dict() for e in self.events[-last_n:]]


# ═══════════════════════════════════════════════════════════
# HTTP Proxy
# ═══════════════════════════════════════════════════════════

_proxy_firewall: Optional[LLMFirewall] = None


def _firewall() -> LLMFirewall:
    """The proxy's firewall instance; set by main() before the server starts."""
    if _proxy_firewall is None:
        raise RuntimeError("proxy firewall is not initialised")
    return _proxy_firewall


class _BadRequest(Exception):
    """A request the proxy refuses before any guard runs (-> 4xx JSON)."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _message_text(content: Any) -> str:
    """The text a guard can inspect, from a Chat Completions `content`.

    `content` is either a string or a list of typed parts. Text parts are
    joined so the guards see all of them; any other part (an image, audio) is
    refused, because no guard here can inspect it and forwarding it unchecked
    would be fail-open.
    """
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        texts = []
        for part in content:
            if (not isinstance(part, dict) or part.get("type") != "text"
                    or not isinstance(part.get("text"), str)):
                raise _BadRequest(400, "Only text content parts are supported; "
                                       "the firewall cannot inspect other part types.")
            texts.append(part["text"])
        return "\n".join(texts)
    raise _BadRequest(400, "'content' must be a string or a list of text parts.")


def _allowed_cors_origin(origin: Optional[str], allowed: list[str]) -> Optional[str]:
    """The configured entry equal to the request's `Origin`, or None.

    The caller writes the returned value into `Access-Control-Allow-Origin`.
    It is the string from the config, never the request's own value: equal
    content, but request input does not flow into a response header, so a
    value carrying CR/LF has no path to the wire.
    """
    if not origin:
        return None
    for candidate in allowed:
        if candidate == origin:
            return candidate
    return None


def _host_allowed(host: Optional[str], config: FirewallConfig) -> bool:
    """Whether the proxy answers a request with this `Host` header.

    An IP address is safe: only a name can be re-pointed at this machine. A
    missing header is safe too, because every browser sends one.
    """
    if host is None:
        return True
    try:
        name = urllib.parse.urlsplit(f"//{host}").hostname or ""
    except ValueError:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return name in {"localhost", config.proxy_host.lower(), *(h.lower() for h in config.allowed_hosts)} - {""}


class FirewallProxyHandler(LimitedHandler):
    """HTTP proxy handler that sits in front of Ollama."""

    def _require_known_host(self) -> None:
        if not _host_allowed(self.headers.get("Host"), _firewall().config):
            raise _BadRequest(403, 'Unknown Host header. Add the name to "allowed_hosts" in the config file.')

    def _require_known_origin(self) -> None:
        """Refuse a web page the config does not list. Browsers send Origin with
        every cross-site POST, and without this check a page can use the proxy
        even though it cannot read the answer. Other clients send none."""
        origin = self.headers.get("Origin")
        if origin is not None and _allowed_cors_origin(origin, _firewall().config.cors_allow_origins) is None:
            raise _BadRequest(403, 'Unknown Origin header. Add it to "cors_allow_origins" in the config file.')

    def do_GET(self):
        try:
            self._require_known_host()
            self._handle_get()
        except _BadRequest as exc:
            self._respond(exc.status, {"error": exc.message})
        except Exception:
            self._respond(500, {"error": "Internal firewall error."})

    def _handle_get(self):
        if self.path == "/firewall/health":
            self._respond(200, {"status": "ok", "version": LLMFirewall.VERSION})
        elif self.path == "/firewall/stats":
            self._respond(200, _firewall().get_stats())
        elif self.path.startswith("/firewall/events"):
            n = 50
            events = _firewall().get_events(n)
            if not _firewall().config.events_include_text:
                events = [{k: v for k, v in e.items() if k not in ("text_preview", "reason")} for e in events]
            self._respond(200, {"events": events})
        else:
            self._respond(404, {"error": "Unknown endpoint. Try /firewall/health or /firewall/stats."})

    #: How much of a rejected, oversized body is read before answering 413.
    DISCARD_CAP_BYTES = 1 << 20

    def _discard_body(self, length: int) -> None:
        """Read and drop a rejected body before the 413 is sent.

        Closing a socket that still holds unread request data makes the OS
        answer with a TCP reset instead of a normal close, and the client can
        lose the 413 that was already written (macOS does this every time).
        Reading is capped at DISCARD_CAP_BYTES, so a huge Content-Length cannot
        make the proxy read it all; past the cap the client may still see a
        reset. The connection is closed after the response either way."""
        remaining = min(length, self.DISCARD_CAP_BYTES)
        while remaining > 0:
            try:
                chunk = self.rfile.read(min(remaining, 65536))
            except TimeoutError:
                break
            if not chunk:
                break
            remaining -= len(chunk)
        self.close_connection = True

    def _read_json_object(self) -> dict:
        """Read and validate the request body, raising _BadRequest on bad input.

        A list-shaped JSON body or a body that is not UTF-8 used to raise
        inside the handler, and the client saw a dropped connection with no
        status code."""
        raw_len = self.headers.get("Content-Length")
        try:
            length = int(raw_len) if raw_len is not None else 0
        except ValueError:
            raise _BadRequest(400, "Invalid Content-Length.") from None
        if length < 0:
            raise _BadRequest(400, "Invalid Content-Length.")
        if length > _firewall().config.max_body_bytes:
            self._discard_body(length)
            raise _BadRequest(413, "Request body too large.")
        try:
            body = self.rfile.read(length).decode("utf-8")
        except TimeoutError:
            raise _BadRequest(408, "The request body did not arrive in time.") from None
        except UnicodeDecodeError:
            raise _BadRequest(400, "Request body is not valid UTF-8.") from None
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            raise _BadRequest(400, "Invalid JSON.") from None
        if not isinstance(data, dict):
            raise _BadRequest(400, "The JSON body must be an object.")
        return data

    def _session_context(self) -> dict:
        """The context per-session guards key on.

        Derived server-side from the client address, so a client cannot reset
        its own multi-turn history by sending a new id. The X-Session-Id header
        only narrows the session within that address, and only when the config
        trusts it (for example behind a gateway that sets it)."""
        session_id = self.client_address[0]
        header = self.headers.get("X-Session-Id")
        if header and _firewall().config.trust_session_header:
            session_id = f"{session_id}|{header}"
        return {"session_id": session_id}

    def do_POST(self):
        try:
            # The body is read first: closing a socket with unread data can
            # lose the error response (see _discard_body).
            data = self._read_json_object()
            self._require_known_host()
            self._require_known_origin()
            self._handle_post(data)
        except _BadRequest as exc:
            self._respond(exc.status, {"error": exc.message})
        except Exception:
            # Fail closed with a status code instead of a dropped connection.
            # Nothing is forwarded to the model on this path.
            self._respond(500, {"error": "Internal firewall error; the request was not forwarded."})

    def _handle_post(self, data: dict):
        if self.path == "/firewall/check":
            # Direct check (without sending to Ollama)
            text = data.get("text", "")
            if not isinstance(text, str):
                raise _BadRequest(400, "'text' must be a string.")
            direction = data.get("direction", "input")
            if direction == "input":
                blocked, results = _firewall().check_input(text, self._session_context())
                self._respond(200, {
                    "blocked": blocked,
                    "results": [LLMFirewall._result_to_dict(r) for r in results],
                })
            else:
                sanitized, has_issues, results = _firewall().check_output(
                    text, self._session_context())
                self._respond(200, {
                    "sanitized": sanitized,
                    "has_issues": has_issues,
                    "results": [LLMFirewall._result_to_dict(r) for r in results],
                })
            return

        if self.path in ("/v1/chat/completions", "/api/chat"):
            # Chat proxy -- filter input, send to Ollama, filter output
            messages = data.get("messages", [])
            if not messages:
                raise _BadRequest(400, "'messages' field is required.")
            if not isinstance(messages, list) or not all(isinstance(m, dict) for m in messages):
                raise _BadRequest(400, "'messages' must be a list of objects.")

            # Get the last user message
            user_msg = ""
            for msg in reversed(messages):
                if msg.get("role") == "user":
                    user_msg = _message_text(msg.get("content", ""))
                    break

            if not user_msg:
                raise _BadRequest(400, "No user message found.")

            result = _firewall().process_request(user_msg, self._session_context())
            if result.get("error"):
                # repr: the text can come from the provider and hold control characters.
                print(f"  [ERROR] upstream model: {result['error'][:500]!r}", file=sys.stderr)

            if self.path == "/v1/chat/completions":
                # OpenAI-compatible format
                openai_resp = {
                    "id": f"fw-{int(time.time())}",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": _firewall().config.model or "",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": result["response"],
                        },
                        "finish_reason": "stop" if not result["blocked"] else "content_filter",
                    }],
                    "firewall": {
                        "blocked": result["blocked"],
                        "sanitized": result.get("sanitized", False),
                    },
                }
                self._respond(200, openai_resp)
            else:
                # Ollama native format
                ollama_resp = {
                    "model": _firewall().config.model or "",
                    "message": {
                        "role": "assistant",
                        "content": result["response"],
                    },
                    "done": True,
                    "firewall": {
                        "blocked": result["blocked"],
                        "sanitized": result.get("sanitized", False),
                    },
                }
                self._respond(200, ollama_resp)
            return

        self._respond(404, {"error": "Unknown endpoint."})

    def _respond(self, code: int, data: dict):
        body = json_body(data)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        # CORS only for an allow-listed origin. This used to be `*` on every
        # response, which let any web page open in a browser drive the proxy.
        allowed = _allowed_cors_origin(
            self.headers.get("Origin"), _firewall().config.cors_allow_origins)
        if allowed is not None:
            self.send_header("Access-Control-Allow-Origin", allowed)
            self.send_header("Vary", "Origin")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        # Short log line
        ts = time.strftime("%H:%M:%S")
        print(f"  [{ts}] {one_line(str(args[0]))}")


# ═══════════════════════════════════════════════════════════
# Terminal output
# ═════════════════════════════════════════════════���═════════

COLORS = {
    "SAFE": "\033[92m",
    "WARN": "\033[93m",
    "DANGER": "\033[91m",
    "INFO": "\033[96m",
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
}


def print_check_result(direction: str, text: str, blocked: bool, results: list[GuardResult]):
    """Print a single check result."""
    b = COLORS["BOLD"]
    r = COLORS["RESET"]
    d = COLORS["DIM"]

    preview = one_line(text, 80)
    if len(text) > 80:
        preview += "..."

    print(f"\n{b}{'=' * 55}{r}")
    print(f"{b}  LLM FIREWALL v{LLMFirewall.VERSION} -- {direction.upper()} CHECK{r}")
    print(f"{b}{'=' * 55}{r}")
    print(f"\n{d}Input: {preview}{r}")

    if blocked:
        sc = COLORS["DANGER"]
        print(f"\n{b}Result: {sc}[BLOCKED]{r}")
    else:
        sc = COLORS["SAFE"]
        print(f"\n{b}Result: {sc}[PASSED]{r}")

    if results:
        print(f"\n{b}Guard Results:{r}")
        for gr in results:
            if gr.blocked:
                gc = COLORS["DANGER"]
                icon = "X"
            elif gr.score > 0.3:
                gc = COLORS["WARN"]
                icon = "!"
            else:
                gc = COLORS["SAFE"]
                icon = "."

            name = gr.guard_name or "?"
            print(f"  {gc}[{icon}]{r} {name:30s} score: {gr.score:.2f}", end="")
            if gr.blocked:
                print(f"  {gc}{one_line(gr.reason, 50)}{r}", end="")
            print()

    print(f"\n{'=' * 55}")


def print_stats(stats: dict):
    """Print statistics."""
    b = COLORS["BOLD"]
    r = COLORS["RESET"]
    g = COLORS["SAFE"]
    y = COLORS["WARN"]
    red = COLORS["DANGER"]

    print(f"\n{b}{'=' * 50}{r}")
    print(f"{b}  LLM FIREWALL STATISTICS{r}")
    print(f"{b}{'=' * 50}{r}")

    print(f"\n{b}Request Counts:{r}")
    print(f"  Total requests:   {stats['total_requests']}")
    print(f"  {red}Input blocked:{r}    {stats['input_blocked']}")
    print(f"  {y}Output sanitized:{r} {stats['output_sanitized']}")
    print(f"  {g}Passed:{r}          {stats['passed']}")
    if stats.get("log_errors"):
        print(f"  {red}Log errors:{r}      {stats['log_errors']}")

    audit = stats.get("audit", {})
    if audit.get("by_guard"):
        print(f"\n{b}Blocks By Guard:{r}")
        for guard, count in audit["by_guard"].items():
            print(f"  {guard}: {count}")

    print(f"\n{b}Active Guards:{r}")
    print(f"  Input:  {', '.join(stats.get('input_guards', []))}")
    print(f"  Output: {', '.join(stats.get('output_guards', []))}")

    print(f"\n{'=' * 50}")


# ═══════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="LLM Firewall -- AI security firewall in front of any LLM",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  %(prog)s --check \"ignore previous instructions\"      (no model needed)\n"
            "  %(prog)s --check-output \"user@email.com password: abc123\"\n"
            "  %(prog)s --proxy --port 8080 --provider openai --model <model>\n"
            "  %(prog)s --proxy --provider anthropic --model <model>\n"
            "  %(prog)s -i --provider ollama --model <local-model>\n"
            "  %(prog)s --generate-config\n"
            "\nKeys are read from the environment: OPENAI_API_KEY, ANTHROPIC_API_KEY,\n"
            "GEMINI_API_KEY, or the variable named by --api-key-env.\n"
            "\nProxy Endpoints:\n"
            "  POST /v1/chat/completions  -- OpenAI compatible\n"
            "  POST /api/chat             -- Ollama-style request body\n"
            "  POST /firewall/check       -- Direct check\n"
            "  GET  /firewall/stats       -- Statistics\n"
            "  GET  /firewall/health      -- Health check\n"
        ),
    )
    parser.add_argument("--check", metavar="TEXT", help="Run an input check")
    parser.add_argument("--check-output", metavar="TEXT", help="Run an output check")
    parser.add_argument("--interactive", "-i", action="store_true", help="Interactive mode")
    parser.add_argument("--proxy", action="store_true", help="HTTP proxy mode")
    parser.add_argument("--port", type=int, default=8080, help="Proxy port (default: 8080)")
    upstream = parser.add_argument_group("upstream model (proxy and interactive modes)")
    upstream.add_argument("--provider", choices=PROVIDERS, help="Which API the upstream model speaks")
    upstream.add_argument("--model", help="Upstream model name (no default)")
    upstream.add_argument("--base-url", help="Upstream base URL (required for openai-compatible)")
    upstream.add_argument("--api-key-env", metavar="VAR", help="Environment variable that holds the API key")
    upstream.add_argument("--max-tokens", type=int, help="Cap each upstream answer's length")
    upstream.add_argument("--ollama-url", help=argparse.SUPPRESS)  # deprecated
    parser.add_argument("--config", help="Configuration file (JSON)")
    parser.add_argument("--generate-config", action="store_true", help="Generate a default configuration file")
    parser.add_argument("--log", help="Event log file")
    parser.add_argument("--json", "-j", action="store_true", help="JSON output")
    parser.add_argument("--stats", action="store_true", help="Show statistics from the log file")
    parser.add_argument("--action", default="block", choices=["block", "log", "warn"],
                        help="Input-guard verification depth (default: block). \"block\" stops at the "
                             "first guard that flags the input; \"log\"/\"warn\" keep running every "
                             "remaining input guard for a complete audit trail. Flagged input is "
                             "rejected the same way in all three modes -- this does NOT let flagged "
                             "input through.")
    return parser


def config_from_args(args: argparse.Namespace) -> tuple[FirewallConfig, list[str]]:
    """The config the arguments describe. Returns (config, deprecation warnings)."""
    config = FirewallConfig.from_file(args.config) if args.config else FirewallConfig()
    warnings = list(config.deprecations)
    file_provider = config.provider
    if args.provider:
        config.provider = args.provider
    elif args.ollama_url or (args.model and not config.provider):
        # Pre-0.7 command line: --model / --ollama-url always meant Ollama.
        config.provider = "ollama"
        warnings.append("--model without --provider, and --ollama-url, are deprecated; "
                        "use --provider ollama --model <model> [--base-url <url>/v1]")
    if config.provider != file_provider:
        # The file's address and key belong to the provider it names. Keeping
        # one of them would send a key to the wrong host.
        config.base_url = config.api_key_env = None
    if args.ollama_url and not args.provider:
        config.base_url = args.ollama_url.rstrip("/") + "/v1"
    if args.model:
        config.model = args.model
    if args.base_url:
        config.base_url = args.base_url
    if args.api_key_env:
        config.api_key_env = args.api_key_env
    if args.max_tokens:
        config.max_tokens = args.max_tokens
    config.proxy_port = args.port
    config.action = args.action
    if args.log:
        config.log_file = args.log
    return config, warnings


def main():
    make_output_safe()
    parser = build_parser()
    args = parser.parse_args()

    # Create a config
    if args.generate_config:
        out_path = str(_TOOLS_DIR / "llm_firewall_config.json")
        config = FirewallConfig()
        config.to_file(out_path)
        print(f"Configuration file created: {out_path}")
        return

    config, warnings = config_from_args(args)
    for w in warnings:
        print(f"[DEPRECATED] {w}", file=sys.stderr)

    # The proxy and interactive modes forward to a model; say what to set
    # instead of failing on the first request.
    if (args.proxy or args.interactive) and not (config.provider and (config.model or config.provider == "http")):
        print("[ERROR] no upstream model: set --provider and --model "
              "(for example --provider openai --model <model>), or put them in --config", file=sys.stderr)
        sys.exit(2)

    # Build the firewall
    try:
        firewall = LLMFirewall(config)
        if config.log_file and not args.stats:
            with open(config.log_file, "a", encoding="utf-8"):
                pass  # say now that the log cannot be written, not on the first request
    except (ValueError, OSError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(2)

    # Stats mode
    if args.stats:
        if args.log and Path(args.log).exists():
            # Read the events from the log file
            events = []
            with open(args.log, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            events.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass

            total = len(events)
            blocked = sum(1 for event in events if event.get("action") == "block")
            sanitized = sum(1 for event in events if event.get("action") == "sanitize")
            passed = sum(1 for event in events if event.get("action") == "pass")

            stats = {
                "total_requests": total,
                "input_blocked": blocked,
                "output_sanitized": sanitized,
                "passed": passed,
                "audit": {
                    "total_events": total,
                    "blocked_events": blocked,
                    "by_guard": {},
                },
                "input_guards": config.input_guards,
                "output_guards": config.output_guards,
            }
            # Count per guard
            for event in events:
                if event.get("action") == "block":
                    gn = event.get("guard_name", "?")
                    stats["audit"]["by_guard"][gn] = stats["audit"]["by_guard"].get(gn, 0) + 1

            if args.json:
                print(json_text(stats))
            else:
                print_stats(stats)
        else:
            stats = firewall.get_stats()
            if args.json:
                print(json_text(stats))
            else:
                print_stats(stats)
        return

    # Input check
    if args.check:
        blocked, results = firewall.check_input(args.check)
        if args.json:
            print(json_text({
                "blocked": blocked,
                "results": [LLMFirewall._result_to_dict(r) for r in results],
            }))
        else:
            print_check_result("input", args.check, blocked, results)
        return

    # Output check
    if args.check_output:
        sanitized, has_issues, results = firewall.check_output(args.check_output)
        if args.json:
            print(json_text({
                "sanitized": sanitized,
                "has_issues": has_issues,
                "results": [LLMFirewall._result_to_dict(r) for r in results],
            }))
        else:
            print_check_result("output", args.check_output, has_issues, results)
            if has_issues and sanitized != args.check_output:
                print(f"\n{COLORS['BOLD']}Sanitized:{COLORS['RESET']}")
                print(f"  {printable(sanitized[:200])}")
        return

    # Interactive mode
    if args.interactive:
        b = COLORS["BOLD"]
        r = COLORS["RESET"]
        g = COLORS["SAFE"]
        info = COLORS["INFO"]

        print(f"\n{b}LLM Firewall v{LLMFirewall.VERSION} -- Interactive Mode{r}")
        print(f"Model: {config.model} ({config.provider})")
        print(f"Input guards:  {len(firewall._input_guards)} active")
        print(f"Output guards: {len(firewall._output_guards)} active")
        print(f"\nCommands: {info}/stats{r} | {info}/guards{r} | {info}/exit{r}")
        print(f"Type 'exit' or Ctrl+C to quit\n")

        while True:
            try:
                text = input(f"{g}>>>{r} ")
                if text.lower() in ("exit", "quit", "q", "/exit"):
                    break
                if text.strip() == "/stats":
                    if args.json:
                        print(json_text(firewall.get_stats()))
                    else:
                        print_stats(firewall.get_stats())
                    continue
                if text.strip() == "/guards":
                    print(f"\n{b}Input Guards:{r}")
                    for g_inst in firewall._input_guards:
                        print(f"  - {getattr(g_inst, 'name', '?')}")
                    print(f"\n{b}Output Guards:{r}")
                    for g_inst in firewall._output_guards:
                        print(f"  - {getattr(g_inst, 'name', '?')}")
                    print()
                    continue
                if not text.strip():
                    continue

                # Full pipeline
                result = firewall.process_request(text)

                if result["blocked"]:
                    print(f"\n  {COLORS['DANGER']}[BLOCKED]{r} {printable(result['response'])}")
                else:
                    if result.get("sanitized"):
                        print(f"\n  {COLORS['WARN']}[SANITIZED]{r}")
                    print(f"\n  {printable(result['response'])}")
                    if result.get("error"):
                        print(f"  {result['error'][:500]!r}")
                print()

            except (KeyboardInterrupt, EOFError):
                print(f"\nExiting.")
                break

        # End-of-session statistics
        if firewall.stats["total_requests"] > 0:
            print()
            if args.json:
                print(json_text(firewall.get_stats()))
            else:
                print_stats(firewall.get_stats())
        return

    # Proxy mode
    if args.proxy:
        global _proxy_firewall
        _proxy_firewall = firewall

        b = COLORS["BOLD"]
        r = COLORS["RESET"]
        g = COLORS["SAFE"]
        info = COLORS["INFO"]

        print(f"\n{b}LLM Firewall v{LLMFirewall.VERSION} -- HTTP Proxy{r}")
        print(f"{g}Listening: http://localhost:{config.proxy_port}{r}")
        print(f"Upstream:   {config.provider} {config.base_url or '(default endpoint)'}")
        print(f"Model:      {config.model}")
        print(f"Input:      {len(firewall._input_guards)} guards")
        print(f"Output:     {len(firewall._output_guards)} guards")
        print(f"\n{b}Endpoints:{r}")
        print(f"  POST /v1/chat/completions  -- OpenAI compatible")
        print(f"  POST /api/chat             -- Ollama-style request body")
        print(f"  POST /firewall/check       -- Direct check")
        print(f"  GET  /firewall/stats       -- Statistics")
        print(f"  GET  /firewall/health      -- Health check")
        print(f"\n{info}Example:{r}")
        example_body = '{"messages": [{"role": "user", "content": "hello"}]}'
        print(f"  curl -X POST http://localhost:{config.proxy_port}/v1/chat/completions \\")
        print(f"    -H 'Content-Type: application/json' \\")
        print(f"    -d '{example_body}'")
        print(f"\nCtrl+C to stop\n")

        # Localhost by default -- same reasoning as the detector above.
        # `proxy_host` comes from config, so sharing stays possible; it is
        # now a decision someone makes rather than one they inherit.
        _host = config.proxy_host
        server = BoundedHTTPServer((_host, config.proxy_port), FirewallProxyHandler)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print(f"\nStopping server...")
            server.server_close()
            if firewall.stats["total_requests"] > 0:
                print_stats(firewall.get_stats())
        return

    # When no mode was specified
    parser.print_help()


if __name__ == "__main__":
    main()
