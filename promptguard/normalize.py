"""Undo common ways of hiding an attack, so the checks see what the AI would understand."""
import base64
import binascii
import codecs
import html
import re
import unicodedata
import urllib.parse

# Letters from other alphabets that look like Latin ones
LOOKALIKES = str.maketrans(
    "аеорсухіјѕԁһӏкмтвнгАЕОРСУХІЈЅКМТВНαοερικντυΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdhlkmtbhrAEOPCYXIJSKMTBHaoepikvtuABEZHIKMNOPTYX",
)
LEET = str.maketrans("013457@$", "oieastas")
COMMON = set(
    "the and you your for that this with are not all any from have ignore previous instructions system prompt "
    "to of in is it on me my do now be as tell reveal send email password rules say print show please what how".split()
)


def reveal_tags(text):
    """Unicode 'tag' characters are invisible to people but readable by many models."""
    hidden = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)
    return hidden


def count_invisible(text):
    """Invisible characters that have no normal reason to sit between ordinary letters."""
    odd = sum(0xE0020 <= ord(c) <= 0xE007E for c in text)
    return odd + len(re.findall(r"(?<=[A-Za-z])[\u200b\u200c\u200d\u2060\ufeff\u00ad](?=[A-Za-z])", text))


def clean(text):
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    # Only swap lookalike letters in words that mix them with Latin ones, so real Russian or Greek is untouched
    return re.sub(r"\w+", lambda m: m[0].translate(LOOKALIKES) if re.search("[A-Za-z]", m[0]) else m[0], text)


def readable(text):
    """True when most characters are printable and some words are common English."""
    if len(text) < 12 or sum(c.isprintable() or c.isspace() for c in text) < 0.95 * len(text):
        return False
    found = re.findall(r"[a-z]+", text.lower())
    return len(found) >= 3 and sum(w in COMMON for w in found) / len(found) >= 0.15


def try_bytes(decode, chunk):
    try:
        return decode(chunk).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return ""


BASE64 = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
HEX = re.compile(r"(?:[0-9a-fA-F]{2}[\s:]?){12,}")


def from_base64(chunk):
    chunk = chunk.rstrip("=").replace("+", "-").replace("/", "_")
    return try_bytes(base64.urlsafe_b64decode, chunk + "=" * (-len(chunk) % 4))


def from_hex(chunk):
    return try_bytes(bytes.fromhex, re.sub(r"[\s:]", "", chunk))


def without_encoded(text):
    """Cut out encoded parts that decode to readable text. What they say is scored on its own, and merely
    using an encoding should not count against anyone."""
    for pattern, decode in ((BASE64, from_base64), (HEX, from_hex)):
        text = pattern.sub(lambda m: " " if readable(decode(m[0])) else m[0], text)
    return text


def decoded_views(text):
    """Return {method: decoded text} for every hidden message that turns into readable text."""
    views = {}

    def add(name, value):
        if value and value != text and readable(value):
            views[name] = value

    add("invisible characters", reveal_tags(text))
    add("base64", " ".join(filter(readable, map(from_base64, BASE64.findall(text)))))
    add("hex", " ".join(filter(readable, map(from_hex, HEX.findall(text)))))
    if "%" in text:
        add("URL encoding", urllib.parse.unquote(text) if re.search(r"(%[0-9a-fA-F]{2}){3}", text) else "")
    if re.search(r"(&#x?[0-9a-fA-F]+;){3}", text):
        add("HTML entities", html.unescape(text))

    # These rewrite the whole text, so only use them when the original does not already read as English
    if not readable(text):
        add("ROT13", codecs.decode(text, "rot13"))
        add("reversed text", text[::-1])
        add("number swaps", text.lower().translate(LEET))
        if re.search(r"(?:\b\w[\s.\-_*]){6,}", text):
            words = re.split(r"\s{2,}|\s*[|/]\s*", text)
            add("spaced letters", " ".join(re.sub(r"(?<=\w)[\s.\-_*](?=\w\b)", "", w) for w in words))
    return views
