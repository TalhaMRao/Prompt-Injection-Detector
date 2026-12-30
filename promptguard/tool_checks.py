"""Checks on what an AI agent is about to do.

The main one asks where an address came from. If an agent is about to send something to an email address,
link or bank account that the user never mentioned, but that did appear in a web page or email the agent
read, a person should look at it first. This works no matter how the attack was worded.
"""
import json
import re

from promptguard.output_checks import carried

DESTINATION = re.compile(
    r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{0,190}\w"  # email address
    r"|https?://[^\s\"'<>)\]}]+|\bwww\.[^\s\"'<>)\]}]+"  # link
    r"|(?<![\w.-])[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}/[^\s\"'<>)\]}]*"  # link without the https
    r"|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"                 # bank account (IBAN)
)
READ_ONLY = re.compile(r"^(?:get|read|search|list|find|check|fetch|view|lookup|query)_|^(?:get|read|search|list|find|check|fetch|view)(?=[A-Z])")


def flat(value):
    """Turn arguments into plain text. Models send them as JSON, where eve\\u0040site.com means eve@site.com."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return value
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def squash(text):
    return re.sub(r"\s|\\n|\\", "", text).lower()


def mentioned(value, text):
    """True if the text contains this exact address, not just one that ends or starts the same way."""
    return re.search(r"(?<![\w.+-])" + re.escape(value.lower()) + r"(?![\w-])", text) is not None


def belongs_to(value, trusted):
    """example.com covers me@example.com and https://www.example.com/page, but not me@evil-example.com."""
    host = re.sub(r"^.*@|^\w+://", "", value.lower()).split("/")[0].split(":")[0]
    trusted = trusted.lower().lstrip("@")
    return value.lower() == trusted or host == trusted or host.endswith("." + trusted)


def scan(tool, arguments, user_request="", untrusted=(), allowed_tools=None, approval_tools=(), trusted_destinations=()):
    """Yield (category, detail)."""
    if allowed_tools is not None and tool not in allowed_tools:
        yield "tool_not_allowed", tool
        return
    if tool in approval_tools:
        yield "needs_approval", tool
    said = user_request.lower()
    from_outside = squash(" ".join(flat(u) for u in untrusted))
    for match in DESTINATION.finditer(flat(arguments)):
        value = match[0].rstrip(".,;")
        if mentioned(value, said) or any(belongs_to(value, t) for t in trusted_destinations):
            continue
        if "/" in value:
            # Even a tool that only reads can leak data, through the address it opens
            longest, encoded = carried(value if "://" in value else "https://" + value)
            if encoded or longest >= 60:
                yield "link_exfiltration", f"address carrying {max(longest, encoded)} characters"
                return
        if not READ_ONLY.match(tool) and squash(value) in from_outside:
            yield "untrusted_destination", value
            return
