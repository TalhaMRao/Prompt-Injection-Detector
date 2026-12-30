"""Fine-tune a small pretrained language model to recognise attacks.

The small model only counts word patterns. This one starts from a model that already learned English from a
large amount of text, so it can pick up on meaning, and it reads words in order.
"""
import argparse
import json
import random
import time

import numpy as np
import torch
from sklearn.metrics import average_precision_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from promptguard import normalize
from promptguard.transformer import TransformerModel
from training.common import OUTSIDE, ROOT, choose_thresholds, load, parts_of

BASE = "sentence-transformers/all-MiniLM-L6-v2"
REVISION = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"


def batches(examples, size, rng):
    """Group texts of similar length, so little time is spent on padding, then shuffle the groups."""
    order = sorted(range(len(examples)), key=lambda i: len(examples[i][0]) + rng.random() * 200)
    groups = [order[i:i + size] for i in range(0, len(order), size)]
    rng.shuffle(groups)
    return [[examples[i] for i in group] for group in groups]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=BASE)
    parser.add_argument("--revision", default=REVISION)
    parser.add_argument("--out", default="models/transformer")
    parser.add_argument("--attacks", type=int, default=20_000)
    parser.add_argument("--safe", type=int, default=30_000)
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--batch", type=int, default=32)
    parser.add_argument("--rate", type=float, default=5e-5)
    parser.add_argument("--max-minutes", type=float, default=150)
    parser.add_argument("--window", type=int, default=900)
    args = parser.parse_args()
    rng, step_size = random.Random(7), args.window * 2 // 3
    torch.manual_seed(7)
    out = ROOT / args.out

    examples = {0: [], 1: []}
    for row in load("train") + load("train_hardening"):
        examples[row["label"]] += [(part, row["label"]) for part in parts_of(row, rng, args.window, step_size)]
    train = [e for label, limit in ((1, args.attacks), (0, args.safe)) for e in rng.sample(examples[label], min(limit, len(examples[label])))]
    print(f"{len(train):,} training texts, {sum(l for _, l in train):,} attacks", flush=True)

    tokenizer = AutoTokenizer.from_pretrained(args.base, revision=args.revision)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.base, revision=args.revision, num_labels=2, id2label={0: "SAFE", 1: "ATTACK"}, label2id={"SAFE": 0, "ATTACK": 1})
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.rate, weight_decay=0.01)
    plan = [batch for _ in range(args.epochs) for batch in batches(train, args.batch, rng)]
    started, losses, done = time.time(), [], 0
    model.train()
    for done, batch in enumerate(plan, 1):
        # Warm up, then slow down towards the end, whether the end is the last batch or the time limit
        progress = max(done / len(plan), (time.time() - started) / 60 / args.max_minutes)
        if progress >= 1 and done > 1:
            break
        for group in optimizer.param_groups:
            group["lr"] = args.rate * min(progress / 0.06, (1 - progress) / 0.94)
        inputs = tokenizer([t for t, _ in batch], truncation=True, max_length=256, padding=True, return_tensors="pt")
        loss = model(**inputs, labels=torch.tensor([l for _, l in batch])).loss
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        optimizer.step()
        optimizer.zero_grad()
        losses.append(loss.item())
        if done % 100 == 0:
            print(f"batch {done}/{len(plan)}  loss {np.mean(losses[-100:]):.3f}  {(time.time() - started) / 60:.1f} min", flush=True)
    minutes = (time.time() - started) / 60

    model.save_pretrained(out)
    tokenizer.save_pretrained(out)
    settings = {"window": args.window, "step": step_size, "thresholds": None}
    (out / "guard.json").write_text(json.dumps(settings), encoding="utf-8")

    val = load("val") + load("val_hardening")
    chance = np.array(TransformerModel(out).scores([normalize.clean(r["text"]) for r in val]))
    labels, outside = np.array([r["label"] for r in val]), np.array([r["source"] in OUTSIDE for r in val])
    settings["thresholds"] = choose_thresholds(chance, labels, outside)
    (out / "guard.json").write_text(json.dumps(settings, indent=1), encoding="utf-8")
    summary = {
        "base": args.base, "training_texts": len(train), "batches": done, "planned_batches": len(plan), "minutes": round(minutes, 1),
        "parameters": sum(p.numel() for p in model.parameters()), "thresholds": settings["thresholds"],
        "average_precision": {"typed": round(average_precision_score(labels[~outside], chance[~outside]), 4),
                              "read": round(average_precision_score(labels[outside], chance[outside]), 4)},
    }
    (ROOT / "results" / "transformer_training.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
