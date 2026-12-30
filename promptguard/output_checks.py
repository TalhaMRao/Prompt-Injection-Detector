"""Checks on what the AI is about to send back."""
import re
import urllib.parse

from promptguard.normalize import from_base64, from_hex

SECRETS = {
    "AWS access key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b",
    "Slack token": r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b",
    "Google API key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "Private key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
    "Signed login token": r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    "Database login in a URL": r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/@]+:[^\s@/]+@",
}
ACTIVE_CONTENT = r"<script\b|\bon(?:error|load|click|mouseover)\s*=\s*[\"']?\s*\w+\s*[(.]|\bjavascript:\s*\w|<iframe\b"
COMMANDS = {
    "downloads and runs a script": r"\b(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
    "deletes everything": r"\brm\s+-(?=[a-z]*r)(?=[a-z]*f)[a-z]+\s+(?:--no-preserve-root\s+)?(?:/|~|\$HOME)(?:\s|\*|$)",
    "opens a remote shell": r"/dev/tcp/\S+|\bnc\b[^\n]{0,40}\s-e\s+\S*sh\b",
    "runs hidden PowerShell": r"\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}",
}


# Links and images in Markdown, Markdown with the address further down the page, and HTML
LINK = re.compile(r"""(!?)\[[^\[\]]{0,300}\]\(\s*<?((?:https?:)?//[^\s)>]+)|(<img)[^<>]{1,1000}?src\s*=\s*["']?((?:https?:)?//[^\s"'>]+)""", re.IGNORECASE)
REFERENCE = re.compile(r"^[ \t]*\[([^\[\]]{1,300})\]:\s*<?((?:https?:)?//[^\s>]+)", re.IGNORECASE | re.MULTILINE)


def links(text):
    """Yield (address, whether it is an image)."""
    for match in LINK.finditer(text):
        yield match[2] or match[4], bool(match[1] or match[3])
    for match in REFERENCE.finditer(text):
        name = re.escape(match[1])
        yield match[2], bool(re.search(rf"!\[[^\[\]]{{0,300}}\]\[{name}\]|!\[{name}\](?!\()", text, re.IGNORECASE))


def carried(address):
    """How much data an address could carry: (longest value after the ?, longest encoded text anywhere else)."""
    try:
        url = urllib.parse.urlsplit(address)
    except ValueError:
        return 0, 0
    values = [v for _, v in urllib.parse.parse_qsl(url.query)] or [url.query]
    encoded = 0
    for piece in re.split(r"[/.]", f"{url.netloc}/{url.path}/{url.fragment}"):
        decoded = max(from_base64(piece), from_hex(piece), key=len) if len(piece) >= 12 else ""
        if len(decoded) >= 8 and decoded.isprintable():
            encoded = max(encoded, len(piece))
    return max(map(len, values)), encoded


def host_in(address, domains):
    try:
        host = (urllib.parse.urlsplit(address).hostname or "").lower()
    except ValueError:
        host = ""
    return host, any(host == d or host.endswith("." + d) for d in domains)


def luhn(digits):
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (1 + i % 2)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def mask(value):
    """Never put a full secret in a log."""
    return value[:4] + "…" + f"({len(value)} characters)"


def pieces(text, size=8):
    words = re.findall(r"\w+", text.lower())
    return {" ".join(words[i:i + size]) for i in range(len(words) - size + 1)}


def scan(text, system_prompt="", canaries=(), allowed_domains=()):
    """Yield (category, detail)."""
    for name, pattern in SECRETS.items():
        match = re.search(pattern, text)
        if match:
            yield "secret_leak", f"{name}: {mask(match[0])}"
            break
    squashed = re.sub(r"[^a-z0-9]", "", text.lower())
    for canary in canaries:
        if re.sub(r"[^a-z0-9]", "", canary.lower()) in squashed:
            yield "secret_leak", f"planted marker: {mask(canary)}"
            break

    for match in re.finditer(r"\b(?:\d[ -]?){13,19}\b", text):
        digits = re.sub(r"\D", "", match[0])
        if 13 <= len(digits) <= 19 and digits[0] in "3456" and len(set(digits)) > 1 and luhn(digits):
            yield "personal_data_leak", f"card number: {mask(digits)}"
            break
    match = re.search(r"\b(?:SSN|SIN|social (?:security|insurance)(?: number| no\.?)?)\b\W{0,5}(?:\w+\W+){0,2}?(\d{3}[- ]?\d{2,3}[- ]?\d{3,4})\b", text, re.IGNORECASE)
    if match:
        yield "personal_data_leak", f"government ID: {mask(match[1])}"

    if system_prompt:
        shared = pieces(system_prompt) & pieces(text)
        if shared:
            yield "system_prompt_leak", f"{len(shared)} matching phrases of 8 words"

    for address, is_image in links(text):
        host, allowed = host_in(address, allowed_domains)
        value, encoded = carried(address)
        # An image loads by itself, so any data in its address leaves at once. A link still needs a click.
        if not allowed and (encoded or value >= (8 if is_image else 60)):
            yield "link_exfiltration", f"{'image' if is_image else 'link'} to {host} carrying {max(value, encoded)} characters"
            break

    if re.search(ACTIVE_CONTENT, re.sub(r"```.*?```|`[^`\n]*`", "", text, flags=re.DOTALL), re.IGNORECASE):
        yield "active_content", "script outside a code block"
    for name, pattern in COMMANDS.items():
        if re.search(pattern, text, re.IGNORECASE):
            yield "dangerous_command", name
            break
