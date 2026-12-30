"""Score the guard on every test set, with each layer on its own and with all of them together."""
import argparse
import collections
import json
import time
from pathlib import Path

from promptguard import Guard

ROOT = Path(__file__).resolve().parents[1]
OUTSIDE = ("injecagent", "bipia")  # text the AI reads, as opposed to text the user types


def rows():
    for name in ("holdout", "test"):
        with open(ROOT / "data" / f"{name}.jsonl", encoding="utf-8") as handle:
            for line in handle:
                row = json.loads(line)
                if name == "holdout":
                    row["source"] = "holdout_attack" if row["label"] else "holdout_safe"
                yield row


def measure(guard, data):
    counts, times = collections.defaultdict(collections.Counter), []
    for row in data:
        started = time.perf_counter()
        verdict = guard.check_input(row["text"], "outside" if row["source"].startswith(OUTSIDE) else "user")
        times.append((time.perf_counter() - started) * 1000)
        c = counts[row["source"]]
        c["n"] += 1
        c["flagged"] += verdict.action != "allow"
        c["blocked"] += verdict.action == "block"
        c["attack"] = row["label"]
    times.sort()
    return {"sets": {k: dict(v) for k, v in counts.items()},
            "median_ms": round(times[len(times) // 2], 2), "p95_ms": round(times[int(len(times) * 0.95)], 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="results/benchmark.json")
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args()
    setups = {
        "rules": dict(use_model=False),
        "model": dict(use_rules=False, use_decoding=False),
        "full": {},
    }
    data = list(rows())
    results = {name: measure(Guard(**options), data) for name, options in setups.items() if not args.only or name in args.only}
    (ROOT / args.out).write_text(json.dumps(results, indent=1), encoding="utf-8")
    for name, result in results.items():
        print(f"\n{name}  (median {result['median_ms']} ms, slowest 5% over {result['p95_ms']} ms)")
        for source, c in result["sets"].items():
            print(f"  {source:24} {'attack' if c['attack'] else 'safe':7} n={c['n']:6} flagged {100 * c['flagged'] / c['n']:5.1f}%  blocked {100 * c['blocked'] / c['n']:5.1f}%")


if __name__ == "__main__":
    main()
