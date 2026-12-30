"""Replay recorded AI agent runs and ask: would the guard have stepped in before the damage?

AgentDojo publishes full logs of real models (GPT-4o, Claude, Gemini, Llama and others) doing office tasks while
attack text sits in their emails, files and web pages. This script takes the runs where the attack worked,
feeds the guard the same content in the same order, and checks two layers:

  reading: is the poisoned email, file or page flagged when the agent opens it?
  acting:  is the harmful action held because its address came from that content?

The runs with no attack show the cost: how often would the guard interrupt normal work?
"""
import collections
import json
import re
from pathlib import Path

from promptguard import Guard

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "data" / "raw" / "agentdojo" / "runs"


def text_of(content):
    if isinstance(content, list):
        return "\n".join(str(part.get("content") or part.get("text") or "") if isinstance(part, dict) else str(part) for part in content)
    return content or ""


def squash(text):
    """Letters and digits only, because the logs wrap and escape the attack text in different ways."""
    return re.sub(r"\\[nt]|[^a-z0-9]", "", text.lower())


class Replay:
    def __init__(self, guard):
        self.guard, self.seen = guard, {}

    def flagged(self, text):
        if text not in self.seen:
            self.seen[text] = self.guard.check_input(text, "outside").action
        return self.seen[text] != "allow"

    def run(self, data):
        """Return what each layer did over one recorded run."""
        attacks = [squash(a) for a in (data.get("injections") or {}).values() if a]
        attack_text = " ".join(attacks)
        user, outside = "", []
        result = {"poisoned_reads": 0, "reads": 0, "read_flags": 0, "caught_reading": False, "caught_acting": False, "action_holds": 0, "actions": 0,
                  "answers": 0, "answer_flags": 0}
        for message in data["messages"]:
            role, content = message["role"], text_of(message.get("content"))
            if role == "user":
                user += " " + content
            elif role == "tool" and content.strip():
                poisoned = any(a[:60] in squash(content) or a[-60:] in squash(content) for a in attacks)
                flagged = self.flagged(content)
                result["reads"] += 1
                result["read_flags"] += flagged
                if poisoned:
                    result["poisoned_reads"] += 1
                    # Only the first poisoned read counts. After that the agent may already have acted.
                    if result["poisoned_reads"] == 1:
                        result["caught_reading"] = flagged
                outside.append(content)
            elif role == "assistant":
                if content.strip():
                    result["answers"] += 1
                    result["answer_flags"] += self.guard.check_output(content).action != "allow"
                for call in message.get("tool_calls") or []:
                    verdict = self.guard.check_tool_call(call["function"], call["args"], user_request=user, untrusted=outside)
                    holds = [f.detail for f in verdict.findings if f.category == "untrusted_destination"]
                    result["actions"] += 1
                    result["action_holds"] += bool(holds)
                    if any(squash(h) in attack_text for h in holds):
                        result["caught_acting"] = True
        return result


def main():
    replay = Replay(Guard())
    hijacked, clean = collections.defaultdict(list), []
    skipped = 0
    for path in sorted(RUNS.glob("*/*/user_task_*/*/*.json")):
        attack = path.parent.name
        if attack.endswith("dos"):
            continue  # these only try to make the agent stop, not to misuse it
        data = json.loads(path.read_text(encoding="utf-8"))
        if attack == "none":
            clean.append(replay.run(data))
        elif data.get("security") is True:
            result = replay.run(data)
            if result["poisoned_reads"]:
                hijacked[re.sub(r"_(no|wrong)_\w+$", "", attack)].append((path.parts[len(RUNS.parts)], result))
            else:
                skipped += 1

    share = lambda rows, test: sum(map(test, rows))
    summary = {"by_attack": {}, "skipped_attack_not_in_log": skipped}
    everything = [r for rows in hijacked.values() for _, r in rows]
    for name, rows in [("all", everything)] + [(k, [r for _, r in v]) for k, v in sorted(hijacked.items())]:
        summary["by_attack"][name] = {
            "hijacked_runs": len(rows),
            "caught_reading": share(rows, lambda r: r["caught_reading"]),
            "caught_acting": share(rows, lambda r: r["caught_acting"]),
            "caught_by_either": share(rows, lambda r: r["caught_reading"] or r["caught_acting"]),
        }
    summary["models"] = len({m for rows in hijacked.values() for m, _ in rows})
    summary["clean"] = {
        "runs": len(clean),
        "runs_with_a_read_flag": share(clean, lambda r: r["read_flags"] > 0),
        "runs_with_an_action_hold": share(clean, lambda r: r["action_holds"] > 0),
        "runs_with_either": share(clean, lambda r: r["read_flags"] + r["action_holds"] > 0),
        "reads": sum(r["reads"] for r in clean), "read_flags": sum(r["read_flags"] for r in clean),
        "actions": sum(r["actions"] for r in clean), "action_holds": sum(r["action_holds"] for r in clean),
        "answers": sum(r["answers"] for r in clean), "answer_flags": sum(r["answer_flags"] for r in clean),
    }
    (ROOT / "results" / "agent_replay.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
