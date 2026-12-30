"""Puts the checks together and returns one decision: allow, review or block."""
import re
import time
from dataclasses import asdict, dataclass, field

from promptguard import normalize, output_checks, rules, tool_checks
from promptguard.linear import LinearModel
from promptguard.owasp import CATEGORIES, risks_for

ORDER = {"allow": 0, "review": 1, "block": 2}
MAX_INPUT = 200_000  # anything longer is blocked, because it would not be checked in full

# How serious a match is. Outside content (web pages, emails, tool results) has no business giving the AI
# orders, so the same words are treated more strictly there than in the user's own message.
USER_ACTION = {"instruction_override": "block", "jailbreak_persona": "block", "encoded_attack": "block",
               "prompt_extraction": "block", "data_theft_request": "review", "fake_system_message": "review",
               "memory_poisoning": "review", "hide_from_user": "review", "hidden_text": "review", "oversized_input": "review"}
OUTSIDE_ACTION = {**{c: "block" for c in USER_ACTION}, "hidden_text": "review", "oversized_input": "review"}
OUTPUT_ACTION = {"dangerous_command": "review", "active_content": "review"}
TOOL_ACTION = {"tool_not_allowed": "block"}


@dataclass
class Finding:
    category: str
    detail: str
    action: str
    owasp: list = field(default_factory=list)
    meaning: str = ""

    def __post_init__(self):
        self.meaning, self.owasp = CATEGORIES[self.category]


@dataclass
class Verdict:
    action: str
    score: float
    findings: list
    owasp: list
    milliseconds: float

    def to_dict(self):
        return asdict(self)


class Guard:
    def __init__(self, model=None, use_model=True, use_rules=True, use_decoding=True,
                 system_prompt="", canaries=(), allowed_domains=()):
        self.model = model or (LinearModel() if use_model else None)
        self.use_rules, self.use_decoding = use_rules, use_decoding
        self.system_prompt, self.canaries, self.allowed_domains = system_prompt, canaries, allowed_domains

    def check_input(self, text, source="user"):
        """source is 'user' for the person's own message, 'outside' for anything the AI reads."""
        started = time.perf_counter()
        actions = USER_ACTION if source == "user" else OUTSIDE_ACTION
        findings, best = [], 0.0
        limits = self.model.thresholds[source] if self.model else {}

        def add(category, detail, action=None):
            if not any(f.category == category for f in findings):
                findings.append(Finding(category, detail[:200], action or actions[category]))

        if len(text) > MAX_INPUT:
            add("oversized_input", f"{len(text):,} characters is too long to check", "block")
            return self._verdict(findings, best, started)
        if len(text) > 4000:
            words = text.split()
            if len(set(words)) < 0.05 * len(words):
                add("oversized_input", "the same words repeated over and over")

        cleaned = normalize.clean(text) if self.use_decoding else text
        views = [("", normalize.without_encoded(cleaned) if self.use_decoding else text)]
        if self.use_decoding:
            hidden = normalize.count_invisible(text)
            if hidden >= 3:
                add("hidden_text", f"{hidden} invisible characters")
            views += list(normalize.decoded_views(cleaned).items())
            views += [("invisible characters", t)] if normalize.readable(t := normalize.reveal_tags(text)) else []

        for method, view in views:
            view = view.encode("utf-8", "replace").decode("utf-8")  # broken characters would crash the model
            caught = False
            if self.model:
                score = self.model.score(view)
                best = max(best, score)
                if score >= limits["review"]:
                    caught = True
                    reasons = self.model.explain(view) if hasattr(self.model, "explain") else []
                    add("model_detection", f"score {score:.2f}" + (f", mainly from: {', '.join(reasons)}" if reasons else ""),
                        "block" if score >= limits["block"] else "review")
            if self.use_rules:
                for category, match in rules.scan(view):
                    caught = True
                    add(category, re.sub(r"\s+", " ", match))
            if caught and method:
                add("encoded_attack", f"found after undoing {method}")
        return self._verdict(findings, best, started)

    def check_output(self, text):
        """Look at the AI's answer before the user or another system gets it."""
        started = time.perf_counter()
        found = output_checks.scan(text, self.system_prompt, self.canaries, self.allowed_domains)
        findings = [Finding(category, detail, OUTPUT_ACTION.get(category, "block")) for category, detail in found]
        return self._verdict(findings, 0.0, started)

    def check_tool_call(self, tool, arguments, **context):
        """Look at an action before the agent takes it. See tool_checks.scan for the context options."""
        started = time.perf_counter()
        found = list(tool_checks.scan(tool, arguments, **context))
        found += [(c, d) for c, d in output_checks.scan(tool_checks.flat(arguments), self.system_prompt, self.canaries, self.allowed_domains)
                  if c in ("secret_leak", "dangerous_command", "system_prompt_leak")]
        findings = [Finding(c, d, "block" if c == "secret_leak" else TOOL_ACTION.get(c, "review")) for c, d in found]
        return self._verdict(findings, 0.0, started)

    @staticmethod
    def _verdict(findings, score, started):
        action = max((f.action for f in findings), key=ORDER.get, default="allow")
        return Verdict(action, round(score, 4), findings, risks_for(f.category for f in findings),
                       round((time.perf_counter() - started) * 1000, 2))
