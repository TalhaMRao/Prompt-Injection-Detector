"""Steps both training scripts share."""
import json
from pathlib import Path

import numpy as np

from promptguard import normalize
from promptguard.linear import windows

ROOT = Path(__file__).resolve().parents[1]
MAX_WINDOWS = 6
OUTSIDE = {"matched_pairs", "TaskTracker", "BIPIA"}  # text the AI reads; everything else is typed by a user


def load(name):
    with open(ROOT / "data" / f"{name}.jsonl", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


def parts_of(row, rng, size, step):
    """Safe text: every part of it is safe, so use several parts. Attacks: use the part that holds the attack
    when we know where it is, and the whole text when we don't."""
    text = normalize.clean(row["text"])
    parts = windows(text, size, step)
    if row["label"] == 0:
        return parts if len(parts) <= MAX_WINDOWS else rng.sample(parts, MAX_WINDOWS)
    if row.get("attack") and len(parts) > 1:
        attack = normalize.clean(row["attack"])[:size // 2]
        return [p for p in parts if attack in p][:2] or [text]
    return [text]


def choose_thresholds(chance, labels, outside):
    """Set on the validation set only: 1 in 100 safe texts goes to review and 1 in 1,000 is blocked."""
    limits = {}
    for name, mask in (("user", ~outside), ("outside", outside)):
        safe = chance[(labels == 0) & mask]
        limits[name] = {"review": round(float(np.quantile(safe, 0.99)), 4), "block": round(float(np.quantile(safe, 0.999)), 4)}
    return limits
