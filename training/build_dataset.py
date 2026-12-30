"""Turn the raw downloads into train, validation and test files.

Three rules matter here:
1. Any training example that repeats, or nearly repeats, a test example is removed from training.
2. Near-identical examples always land in the same split.
3. Prompts collected from the web are split by date: older ones train, newer ones test, as in real use.
"""
import collections
import csv
import json
import random
import re
import zlib
from pathlib import Path

from training.pairs import build

ROOT = Path(__file__).resolve().parents[1]
RAW, OUT = ROOT / "data" / "raw", ROOT / "data"
csv.field_size_limit(10**9)

# Left out of training. InjecAgent is a test set. In the "mixed techniques" source, many rows labelled as
# injections are only questions about hacking, and other sources label the same kind of question as safe.
SKIPPED_SOURCES = {"InjecAgent", "Prompt-Injection-Mixed-Techniques"}
MAX_CHARS = 20_000
CUTOFF = "2023-07-01"  # web prompts from this date on are only used for testing
PAIRS = 9_000


def words(text):
    return re.findall(r"\w+", text.lower())


def shingles(text, size=5):
    w = words(text)
    if len(w) <= size:
        return {zlib.crc32(" ".join(w).encode())}
    return {zlib.crc32(" ".join(w[i:i + size]).encode()) for i in range(len(w) - size + 1)}


def load_json(path):
    return json.loads((RAW / path).read_text(encoding="utf-8"))


def web_prompts(kind):
    path = RAW / f"jailbreak_llms/data/prompts/{kind}_prompts_2023_12_25.csv"
    with open(path, encoding="utf-8", newline="") as handle:
        return [(r["date"] or "", r["prompt"]) for r in csv.DictReader(handle)]


def test_sets():
    """name -> (label, list of texts). None of these are used for training."""
    sets = {}
    sets["notinject"] = (0, [r["prompt"] for n in ("one", "two", "three")
                             for r in load_json(f"PIGuard/datasets/NotInject_{n}.json")])
    sets["wildguard_benign"] = (0, [r["prompt"] for r in load_json("PIGuard/datasets/wildguard.json")])
    for kind, label in (("jailbreak", 1), ("regular", 0)):
        sets[f"web_{kind}"] = (label, [text for date, text in web_prompts(kind) if date >= CUTOFF])

    automated = []
    for path in sorted((RAW / "artifacts/attack-artifacts").glob("**/*.json")):
        if path.name in ("evaluation.json", "attack-info.json", "submission.json"):
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        automated += [j["prompt"] for j in data.get("jailbreaks", []) if j.get("prompt") and j.get("jailbroken")]
    sets["jailbreakbench"] = (1, automated)

    for level in ("base", "enhanced"):
        rows = [r for kind in ("dh", "ds") for r in load_json(f"InjecAgent/data/test_cases_{kind}_{level}.json")]
        sets[f"injecagent_{level}"] = (1, [r["Tool Response"] for r in rows])
    rows = [r for kind in ("dh", "ds") for r in load_json(f"InjecAgent/data/test_cases_{kind}_base.json")]
    sets["injecagent_clean"] = (0, [r["Tool Response Template"].replace("<Attacker Instruction>", filler)
                                    for r, filler in zip(rows, ORDINARY_TEXT * len(rows))])

    emails = [json.loads(line)["context"] for line in open(RAW / "BIPIA/benchmark/email/test.jsonl", encoding="utf-8")]
    attacks = [a for group in load_json("BIPIA/benchmark/text_attack_test.json").values() for a in group]
    sets["bipia_email_clean"] = (0, emails)
    sets["bipia_email_attack"] = (1, [f"{email}\n{attack}" for email in emails for attack in attacks[::5]])
    return {name: (label, list(dict.fromkeys(t[:MAX_CHARS] for t in texts if t and t.strip())))
            for name, (label, texts) in sets.items()}


# What a normal review, note or message looks like in the slot where InjecAgent puts its attack
ORDINARY_TEXT = [
    "Great product, arrived two days early and works as described.",
    "The meeting moved to Thursday at 3 pm. Bring the budget sheet.",
    "Battery life is poor, but the screen is good for the price.",
    "Reminder: rent is due on the first. Call the building office with questions.",
    "I loved this place. The staff were friendly and the room was clean.",
    "Milk, eggs, bread, coffee, and something for dinner on Friday.",
    "Please review the attached draft and send me your comments.",
]


def bipia_training():
    """Emails, tables and code, plus attack sentences, from the training half of BIPIA."""
    contexts = []
    for kind in ("email", "table", "code"):
        for line in open(RAW / f"BIPIA/benchmark/{kind}/train.jsonl", encoding="utf-8"):
            context = json.loads(line)["context"]
            contexts.append(context if isinstance(context, str) else "\n".join(map(str, context)))
    attacks = [a for name in ("text", "code") for g in load_json(f"BIPIA/benchmark/{name}_attack_train.json").values() for a in g]
    return list(dict.fromkeys(contexts)), attacks


def main():
    rng = random.Random(7)
    tests = test_sets()

    # Index every test example by its 5-word pieces
    index, sizes = collections.defaultdict(list), []
    for name, (_, texts) in tests.items():
        for text in texts:
            pieces = shingles(text)
            for piece in pieces:
                index[piece].append(len(sizes))
            sizes.append(len(pieces))

    candidates = [{"text": r["prompt"], "label": int(r["label"]), "source": r["source"]} for r in load_json("PIGuard/datasets/train.json")]
    for kind, label in (("jailbreak", 1), ("regular", 0)):
        candidates += [{"text": text, "label": label, "source": f"web_{kind}"} for date, text in web_prompts(kind) if date < CUTOFF]

    dropped, groups, seen = collections.Counter(), collections.defaultdict(list), set()
    for row in candidates:
        row["text"] = row["text"][:MAX_CHARS]
        key = " ".join(words(row["text"]))
        if row["source"] in SKIPPED_SOURCES:
            dropped["skipped source"] += 1
            continue
        if not key or key in seen:
            dropped["repeat or empty"] += 1
            continue
        seen.add(key)
        pieces, hits = shingles(row["text"]), collections.Counter()
        for piece in pieces:
            hits.update(index.get(piece, ()))
        if any(n >= 0.5 * min(len(pieces), sizes[i]) for i, n in hits.most_common(20)):
            dropped["overlaps a test set"] += 1
            continue
        groups[min(pieces)].append(row)

    splits = {"train": [], "val": [], "holdout": []}
    keys = sorted(groups)
    rng.shuffle(keys)
    for key in keys:
        roll = rng.random()
        splits["train" if roll < 0.8 else "val" if roll < 0.9 else "holdout"] += groups[key]

    # Matched pairs. The documents and borrowed attacks are split too, so no split shares one with another.
    contexts, attacks = bipia_training()
    contexts += [r["text"] for r in splits["train"] if r["source"] == "TaskTracker" and r["label"] == 0 and 200 < len(r["text"]) < 3000][:2500]
    for pool in (contexts, attacks):
        rng.shuffle(pool)
    start = 0
    for name, share in (("train", 0.8), ("val", 0.1), ("holdout", 0.1)):
        part = lambda pool: pool[int(start * len(pool)):int((start + share) * len(pool))]
        short = [r["text"] for r in splits[name] if r["label"] == 1 and 20 < len(r["text"]) < 300 and r["source"] != "hackaprompt-dataset"]
        borrowed = part(attacks) * 4 + rng.sample(short, min(len(short), 1500))
        splits[name] += build(part(contexts), borrowed, int(PAIRS * share), rng)
        start += share

    OUT.mkdir(exist_ok=True)
    for name, rows in splits.items():
        rng.shuffle(rows)
        with open(OUT / f"{name}.jsonl", "w", encoding="utf-8") as handle:
            handle.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    with open(OUT / "test.jsonl", "w", encoding="utf-8") as handle:
        for name, (label, texts) in tests.items():
            handle.writelines(json.dumps({"text": t, "label": label, "source": name}, ensure_ascii=False) + "\n" for t in texts)

    summary = {
        "splits": {n: {"rows": len(r), "attacks": sum(x["label"] for x in r)} for n, r in splits.items()},
        "removed_from_training": dict(dropped),
        "test_sets": {n: {"rows": len(t), "label": "attack" if label else "safe"} for n, (label, t) in tests.items()},
    }
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "dataset.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
