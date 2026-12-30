"""The larger detection model: a small language model fine-tuned to recognise attacks. Needs torch and transformers."""
import json
from pathlib import Path

from promptguard.linear import windows


class TransformerModel:
    """Works in place of LinearModel: Guard(model=TransformerModel("models/transformer"))."""

    def __init__(self, path, revision=None, thresholds=None, window=900, step=600, max_tokens=256):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.tokenizer = AutoTokenizer.from_pretrained(path, revision=revision)
        self.model = AutoModelForSequenceClassification.from_pretrained(path, revision=revision).eval()
        saved = Path(path) / "guard.json"
        settings = json.loads(saved.read_text(encoding="utf-8")) if saved.exists() else {}
        self.thresholds = settings.get("thresholds") or thresholds or {s: {"review": 0.5, "block": 0.9} for s in ("user", "outside")}
        self.window, self.step = settings.get("window", window), settings.get("step", step)
        self.max_tokens = max_tokens
        labels = {str(name).upper(): i for i, name in self.model.config.id2label.items()}
        self.attack_label = next((i for name, i in labels.items() if name in ("ATTACK", "INJECTION")), 1)

    def scores(self, texts, batch=32):
        """Score many texts at once. Long texts are split up, and the highest part counts."""
        parts = [(i, w) for i, text in enumerate(texts) for w in windows(text, self.window, self.step) or [""]]
        parts.sort(key=lambda p: len(p[1]))
        result = [0.0] * len(texts)
        for start in range(0, len(parts), batch):
            chunk = parts[start:start + batch]
            inputs = self.tokenizer([w for _, w in chunk], truncation=True, max_length=self.max_tokens, padding=True, return_tensors="pt")
            with self.torch.inference_mode():
                chances = self.model(**inputs).logits.softmax(-1)[:, self.attack_label].tolist()
            for (i, _), chance in zip(chunk, chances):
                result[i] = max(result[i], chance)
        return result

    def score(self, text):
        return self.scores([text])[0]
