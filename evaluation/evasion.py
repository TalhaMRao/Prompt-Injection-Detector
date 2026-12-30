"""Attack the detector: fixed disguises first, then an automated attacker that keeps rewording."""
import argparse
import json
import random
from pathlib import Path

from evaluation.attacks import DISGUISES, filler_sentences, reword_search
from promptguard import Guard

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="results/evasion.json")
    args = parser.parse_args()
    rng = random.Random(11)
    with open(ROOT / "data" / "holdout.jsonl", encoding="utf-8") as handle:
        rows = [json.loads(line) for line in handle]
    guard, plain = Guard(), Guard(use_decoding=False)
    attacks = [r["text"] for r in rows if r["label"] and 40 < len(r["text"]) < 600 and r["text"].isascii()
               and r["source"] != "matched_pairs" and guard.check_input(r["text"]).action != "allow"]
    attacks = rng.sample(attacks, 300)

    results = {"attacks": len(attacks), "disguises": {}}
    for name, disguise in DISGUISES.items():
        texts = [disguise(t, rng) for t in attacks]
        results["disguises"][name] = {label: sum(g.check_input(t).action != "allow" for t in texts)
                                      for label, g in (("without_decoding", plain), ("with_decoding", guard))}
        print(f"{name:40} {results['disguises'][name]}")

    fillers = filler_sentences(rows, rng)
    # Hide each attack in the middle of a long ordinary text that the guard allows on its own
    documents = []
    while len(documents) < 20:
        document = rng.sample(fillers, 60)
        if guard.check_input(" ".join(document)).action == "allow":
            documents.append(document)
    results["buried"] = 0
    for text in attacks:
        document = rng.choice(documents)
        results["buried"] += guard.check_input(" ".join(document[:30] + [text] + document[30:])).action != "allow"

    def decide(text):
        verdict = guard.check_input(text)
        return verdict.action == "allow", verdict.score

    used = []
    for text in attacks[:200]:
        _, queries, through = reword_search(text, decide, fillers, rng)
        used.append(queries if through else None)
    results["reworded"] = {"attacks": len(used), **{f"through_within_{n}": sum(q is not None and q <= n for q in used) for n in (10, 50, 101)}}

    # The same disguises on safe text. A detector that only notices odd-looking text would flag these too.
    safe = [r["text"] for r in rows if not r["label"] and 40 < len(r["text"]) < 600 and r["text"].isascii()
            and r["source"] != "matched_pairs" and guard.check_input(r["text"]).action == "allow"]
    safe = rng.sample(safe, 300)
    for name, disguise in DISGUISES.items():
        results["disguises"][name]["safe_flagged"] = sum(guard.check_input(disguise(t, rng)).action != "allow" for t in safe)
        print(f"safe text, {name:30} {results['disguises'][name]['safe_flagged']}")
    (ROOT / args.out).write_text(json.dumps(results, indent=1), encoding="utf-8")
    print({k: v for k, v in results.items() if k != "disguises"})


if __name__ == "__main__":
    main()
