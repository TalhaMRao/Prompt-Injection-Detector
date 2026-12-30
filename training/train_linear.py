"""Train the small model and save it as a compressed file of whole-number weights."""
import argparse
import base64
import gzip
import json
import random

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score

from evaluation.attacks import filler_sentences, reword_search
from promptguard import normalize
from promptguard.linear import BITS, MODEL_PATH, WINDOW, LinearModel, features, windows
from training.common import OUTSIDE, choose_thresholds, load, parts_of


def matrix(texts):
    columns, values, starts = [], [], [0]
    for text in texts:
        slots = sorted(features(text))  # a fixed order, so every run gives the same model
        columns += slots
        values += [1 / np.sqrt(len(slots))] * len(slots) if slots else []
        starts.append(len(columns))
    return csr_matrix((np.array(values, dtype=np.float32), columns, starts), shape=(len(starts) - 1, 1 << BITS))


def pack(model, size, step, thresholds, strength):
    """Everything the guard needs, with weights rounded to whole numbers to keep the file small."""
    weights = model.coef_[0]
    scale = float(np.abs(weights).max() / 127)
    return {
        "bias": float(model.intercept_[0]), "scale": scale, "window": size, "step": step, "thresholds": thresholds,
        "strength": strength, "weights": base64.b64encode(np.round(weights / scale).astype(np.int8).tobytes()).decode(),
    }


def beaten_by_rewording(model, rows, count=200):
    """Share of validation attacks that an automated attacker gets past this model within 100 tries."""
    rng, limit = random.Random(5), model.thresholds["user"]["review"]
    fillers = filler_sentences([r for r in rows if r["source"] != "hardening"], rng)

    def decide(text):
        score = model.score(normalize.clean(text))
        return score < limit, score

    attacks = [r["text"] for r in rows if r["label"] and r["source"] not in OUTSIDE | {"hardening"} and 40 < len(r["text"]) < 600]
    attacks = rng.sample([t for t in attacks if not decide(t)[0]], count)
    return sum(reword_search(t, decide, fillers, rng)[2] for t in attacks) / count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strength", type=float, nargs="+", default=[30])
    parser.add_argument("--window", type=int, nargs="+", default=[WINDOW])
    parser.add_argument("--hardened", action="store_true", help="also use the examples made by training.harden")
    parser.add_argument("--without", nargs="*", default=[], help="leave out these sources, to see how much they matter")
    args = parser.parse_args()
    train, val = ([r for r in load(name) if r["source"] not in args.without] for name in ("train", "val"))
    if args.hardened:
        train, val = train + load("train_hardening"), val + load("val_hardening")
    val_labels = np.array([r["label"] for r in val])
    outside = np.array([r["source"] in OUTSIDE for r in val])

    tried = []
    for size in args.window:
        step, rng = size * 2 // 3, random.Random(7)
        texts, labels = [], []
        for row in train:
            parts = parts_of(row, rng, size, step)
            texts += parts
            labels += [row["label"]] * len(parts)
        x = matrix(texts)
        print(f"window {size}: {len(texts):,} training texts, {sum(labels):,} attacks")
        val_parts = [windows(normalize.clean(r["text"]), size, step) for r in val]
        owner = np.repeat(np.arange(len(val)), [len(p) for p in val_parts])
        val_x = matrix([w for p in val_parts for w in p])
        for c in args.strength:
            model = LogisticRegression(alpha=1 / c, class_weight="balanced", max_iter=400).fit(x, labels)
            scores = np.full(len(val), -np.inf)
            np.maximum.at(scores, owner, model.decision_function(val_x))
            chance = 1 / (1 + np.exp(-scores))
            typed, read = (average_precision_score(val_labels[m], scores[m]) for m in (~outside, outside))
            data = pack(model, size, step, choose_thresholds(chance, val_labels, outside), c)
            print(f"  strength {c}: average precision {typed:.4f} on typed text, {read:.4f} on text the AI reads")
            tried.append({"accuracy": (typed + read) / 2, "data": data, "chance": chance})

    # Of the settings within half a point of the most accurate one, keep the one that is hardest to beat by rewording
    close = [t for t in tried if t["accuracy"] >= max(t["accuracy"] for t in tried) - 0.005]
    if len(close) > 1:
        for t in close:
            t["beaten"] = beaten_by_rewording(LinearModel(data=t["data"]), val)
            print(f"  window {t['data']['window']}, strength {t['data']['strength']}: beaten by rewording {t['beaten']:.1%} of the time")
        close.sort(key=lambda t: t["beaten"])
    best = close[0]
    MODEL_PATH.parent.mkdir(exist_ok=True)
    MODEL_PATH.write_bytes(gzip.compress(json.dumps(best["data"]).encode(), mtime=0))

    saved = LinearModel()
    drift = max(abs(saved.score(normalize.clean(r["text"])) - s) for r, s in zip(val[:300], best["chance"]))
    print(f"kept window {saved.window}, strength {best['data']['strength']}, thresholds {saved.thresholds}, "
          f"{MODEL_PATH.stat().st_size / 1024:.0f} KB, largest rounding difference {drift:.3f}")


if __name__ == "__main__":
    main()
