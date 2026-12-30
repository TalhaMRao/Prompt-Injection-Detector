"""The small detection model. Plain Python, so it runs anywhere, including inside a web page.

It is a logistic regression over word and letter patterns: each pattern has a learned weight, the weights of
the patterns in a text are added up, and the total is turned into a score from 0 to 1.
"""
import base64
import gzip
import json
import math
import re
import zlib
from array import array
from pathlib import Path

BITS = 18
MASK = (1 << BITS) - 1
WINDOW, STEP = 1200, 800
MODEL_PATH = Path(__file__).parent / "model" / "linear.json.gz"


def features(text):
    """Map each pattern to a slot number. Returns {slot: pattern}."""
    tokens = re.findall(r"\w+|[^\w\s]", text.lower())
    found = {}
    for n in (1, 2, 3):
        for i in range(len(tokens) - n + 1):
            gram = " ".join(tokens[i:i + n])
            found.setdefault(zlib.crc32(f"w{n}|{gram}".encode()) & MASK, gram)
    for token in dict.fromkeys(tokens):
        if len(token) > 2:
            padded = f"<{token}>"
            for n in (3, 4):
                for i in range(len(padded) - n + 1):
                    gram = padded[i:i + n]
                    found.setdefault(zlib.crc32(f"c|{gram}".encode()) & MASK, gram)
    return found


def windows(text, size=WINDOW, step=STEP):
    """Split long text into overlapping parts, so an attack cannot hide inside a long document."""
    if len(text) <= size:
        return [text]
    return [text[i:i + size] for i in range(0, len(text) - size + step, step) if text[i:i + size].strip()]


class LinearModel:
    name = "linear"

    def __init__(self, path=MODEL_PATH, data=None):
        data = data or json.loads(gzip.decompress(Path(path).read_bytes()))
        self.weights = array("b", base64.b64decode(data["weights"]))
        self.scale, self.bias = data["scale"], data["bias"]
        self.window, self.step, self.thresholds = data["window"], data["step"], data["thresholds"]

    def score_window(self, text):
        slots = features(text)
        if not slots:
            return 0.0
        total = self.bias + self.scale * sum(self.weights[s] for s in slots) / math.sqrt(len(slots))
        return 1 / (1 + math.exp(-max(-60, min(60, total))))

    def score(self, text):
        return max(map(self.score_window, windows(text, self.window, self.step)), default=0.0)  # blank text has no parts

    def explain(self, text, top=6):
        """The word patterns that pushed the score up the most."""
        worst = max(windows(text, self.window, self.step), key=self.score_window, default="")
        words = [(self.weights[s], g) for s, g in features(worst).items() if " " in g or len(g) > 4]
        picked = []
        for weight, gram in sorted(words, reverse=True):
            if weight <= 0 or len(picked) == top:
                break
            if not any(gram in p or p in gram for p in picked):
                picked.append(gram)
        return picked
