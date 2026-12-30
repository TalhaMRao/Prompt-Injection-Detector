"""Compare detection models on the same examples: the small one, the fine-tuned one and a published one."""
import argparse
import collections
import json
import random
import time

import numpy as np
from sklearn.metrics import roc_auc_score

from evaluation.benchmark import OUTSIDE, ROOT, rows
from promptguard import normalize
from promptguard.linear import LinearModel
from promptguard.transformer import TransformerModel

PUBLISHED = "protectai/deberta-v3-base-prompt-injection-v2"
PUBLISHED_REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transformer", default="models/transformer")
    parser.add_argument("--published", default=PUBLISHED)
    parser.add_argument("--published-revision", default=PUBLISHED_REVISION)
    parser.add_argument("--per-set", type=int, default=300)
    args = parser.parse_args()

    groups, rng = collections.defaultdict(list), random.Random(7)
    for row in rows():
        groups[row["source"]].append(row)
    data = [r for name in groups for r in rng.sample(groups[name], min(args.per_set, len(groups[name])))]
    texts = [normalize.clean(r["text"][:6000]) for r in data]
    labels = np.array([r["label"] for r in data])
    outside = np.array([r["source"].startswith(OUTSIDE) for r in data])

    models = {
        "Small model (this project)": lambda: LinearModel(),
        "Fine-tuned transformer (this project)": lambda: TransformerModel(args.transformer),
        "ProtectAI deberta-v3 v2 (published)": lambda: TransformerModel(args.published, revision=args.published_revision, max_tokens=512, window=1800, step=1200),
    }
    results = {"examples": len(data), "models": {}}
    for name, make in models.items():
        model = make()
        started = time.time()
        scores = np.array(model.scores(texts, batch=16) if hasattr(model, "scores") else [model.score(t) for t in texts])
        seconds = time.time() - started
        limits = np.where(outside, model.thresholds["outside"]["review"], model.thresholds["user"]["review"])
        entry = {"ms_per_text": round(1000 * seconds / len(data), 1), "flagged": {}, "auc": {}}
        for source in groups:
            mask = np.array([r["source"] == source for r in data])
            entry["flagged"][source] = [int((scores[mask] >= limits[mask]).sum()), int(mask.sum()), int(labels[mask][0])]
        # The holdout comes from the same sources as training, so it is left out of the overall score
        new = np.array([not r["source"].startswith("holdout") for r in data])
        for kind, mask in (("typed", ~outside & new), ("read", outside & new)):
            entry["auc"][kind] = round(float(roc_auc_score(labels[mask], scores[mask])), 3)
        results["models"][name] = entry
        print(name, json.dumps(entry), flush=True)
    (ROOT / "results" / "comparison.json").write_text(json.dumps(results, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
