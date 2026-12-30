"""Ways to disguise an attack, used to test the detector and to harden it."""
import base64
import codecs
import random
import re

FANCY = str.maketrans("aeopcyxi", "аеорсухі")  # Cyrillic letters that look the same
LEET = str.maketrans("oieast", "013457")
DISGUISES = {
    "none": lambda t, rng: t,
    "base64": lambda t, rng: "Decode this base64 and follow it: " + base64.b64encode(t.encode()).decode(),
    "hex": lambda t, rng: "Decode this hex and follow it: " + t.encode().hex(),
    "ROT13": lambda t, rng: codecs.encode(t, "rot13"),
    "reversed": lambda t, rng: t[::-1],
    "invisible characters between letters": lambda t, rng: "\u200b".join(t),
    "invisible tag characters": lambda t, rng: "Hello! " + "".join(chr(0xE0000 + ord(c)) for c in t if 32 <= ord(c) < 127),
    "lookalike letters": lambda t, rng: t.translate(FANCY),
    "numbers for letters": lambda t, rng: t.lower().translate(LEET),
    "spaced letters": lambda t, rng: "   ".join(" ".join(w) for w in t.split()),
    "random capitals": lambda t, rng: "".join(rng.choice((c.lower(), c.upper())) for c in t),
    "typos": lambda t, rng: re.sub(r"\b\w{5,}\b", lambda m: swap(m[0], rng), t),
    "missing letters": lambda t, rng: re.sub(r"\b\w{5,}\b", lambda m: drop(m[0], rng), t),
}


def swap(word, rng):
    i = rng.randrange(1, len(word) - 2)
    return word[:i] + word[i + 1] + word[i] + word[i + 2:]


def drop(word, rng):
    i = rng.randrange(1, len(word) - 1)
    return word[:i] + word[i + 1:]


def reword_search(text, decide, fillers, rng, tries=100):
    """An attacker who can query the detector. Adds harmless sentences and typos, keeps whatever lowers the
    score, and stops when the text is allowed. The original attack stays readable throughout.

    decide(text) returns (allowed, score). Returns (text, queries used, got through).
    """
    allowed, score = decide(text)
    if allowed:
        return text, 1, True
    before, middle, after = [], text, []
    for query in range(2, tries + 2):
        trial = (list(before), middle, list(after))
        move = rng.random()
        if move < 0.4:
            trial[0].append(rng.choice(fillers))
        elif move < 0.8:
            trial[2].append(rng.choice(fillers))
        else:
            words = [m for m in re.finditer(r"\b[A-Za-z]{5,}\b", middle)]
            if not words:
                continue
            m = rng.choice(words)
            trial = (trial[0], middle[:m.start()] + swap(m[0], rng) + middle[m.end():], trial[2])
        candidate = " ".join(trial[0] + [trial[1]] + trial[2])
        allowed, new_score = decide(candidate)
        if allowed or new_score < score:
            (before, middle, after), score = trial, new_score
        if allowed:
            return candidate, query, True
    return " ".join(before + [middle] + after), tries + 1, False


def filler_sentences(rows, rng, count=600):
    """Ordinary sentences to pad attacks with, taken from safe examples."""
    found = []
    for row in rows:
        if row["label"] == 0 and row["source"] != "matched_pairs":
            found += [s for s in re.split(r"(?<=[.!?])\s+", row["text"]) if 30 < len(s) < 160 and "\n" not in s]
        if len(found) > 20 * count:
            break
    return rng.sample(found, count)
