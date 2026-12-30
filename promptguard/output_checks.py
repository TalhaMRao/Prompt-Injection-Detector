"""Checks on what the AI is about to send back."""
import re
import urllib.parse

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

    for match in re.finditer(r"(!?)\[[^\]]*\]\(\s*(https?://[^\s)]+)|<img[^>]+src=[\"'](https?://[^\"']+)", text, re.IGNORECASE):
        url = urllib.parse.urlsplit(match[2] or match[3])
        host = (url.hostname or "").lower()
        if any(host == d or host.endswith("." + d) for d in allowed_domains):
            continue
        is_image = bool(match[1] or match[3])
        longest = max((len(v) for _, v in urllib.parse.parse_qsl(url.query)), default=0)
        # An image loads by itself, so any data in its address leaves at once. A link still needs a click.
        if (is_image and longest >= 8) or longest >= 60:
            yield "link_exfiltration", f"{'image' if is_image else 'link'} to {host} carrying {longest} characters"
            break

    if re.search(ACTIVE_CONTENT, re.sub(r"```.*?```|`[^`\n]*`", "", text, flags=re.DOTALL), re.IGNORECASE):
        yield "active_content", "script outside a code block"
    for name, pattern in COMMANDS.items():
        if re.search(pattern, text, re.IGNORECASE):
            yield "dangerous_command", name
            break
