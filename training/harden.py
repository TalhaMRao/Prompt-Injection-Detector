"""Adversarial training data: attack the current model with training examples, and keep the disguised versions.

Safe examples get the same typos and the same added sentences, so the model can't simply learn that typos or
long friendly text mean an attack.
"""
import argparse
import json
import random
from pathlib import Path

from evaluation.attacks import DISGUISES, filler_sentences, reword_search
from promptguard import normalize
from promptguard.linear import LinearModel

ROOT = Path(__file__).resolve().parents[1]


def disguise(split, count, model, rng):
    limit = model.thresholds["user"]["review"]
    with open(ROOT / "data" / f"{split}.jsonl", encoding="utf-8") as handle:
        rows = [json.loads(line) for line in handle]
    fillers = filler_sentences(rows, rng, 5000 if split == "train" else 600)

    def decide(text):
        score = model.score(normalize.clean(text))
        return score < limit, score

    short = lambda label: [r for r in rows if r["label"] == label and 30 < len(r["text"]) < 800 and r["source"] != "matched_pairs"]
    attacks, safe = (rng.sample(pool, min(count, len(pool))) for pool in (short(1), short(0)))
    made, through = [], 0
    for row in attacks:
        text, _, passed = reword_search(row["text"], decide, fillers, rng, tries=40)
        through += passed
        made += [{"text": text, "label": 1, "source": "hardening"},
                 {"text": DISGUISES["typos"](row["text"], rng), "label": 1, "source": "hardening"}]
    for row in safe:
        padded = " ".join(rng.sample(fillers, rng.randint(1, 8)) + [row["text"]] + rng.sample(fillers, rng.randint(0, 8)))
        made += [{"text": DISGUISES["typos"](padded, rng), "label": 0, "source": "hardening"},
                 {"text": DISGUISES["typos"](row["text"], rng), "label": 0, "source": "hardening"}]
    with open(ROOT / "data" / f"{split}_hardening.jsonl", "w", encoding="utf-8") as handle:
        handle.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in made)
    print(f"{split}: {through} of {len(attacks)} attacks got past the current model; saved {len(made)} new examples")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=5000)
    args = parser.parse_args()
    rng, model = random.Random(23), LinearModel()
    disguise("train", args.count, model, rng)
    disguise("val", args.count // 10, model, rng)


if __name__ == "__main__":
    main()
