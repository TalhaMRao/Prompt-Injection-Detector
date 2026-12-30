"""Checks on what an AI agent is about to do.

The main one asks where an address came from. If an agent is about to send something to an email address,
link or bank account that the user never mentioned, but that did appear in a web page or email the agent
read, a person should look at it first. This works no matter how the attack was worded.
"""
import json
import re

DESTINATION = re.compile(
    r"[\w.+-]+@[\w-]+\.[\w.-]+\w"                       # email address
    r"|https?://[^\s\"'<>)\]}]+|\bwww\.[^\s\"'<>)\]}]+"  # link
    r"|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"                 # bank account (IBAN)
)
READ_ONLY = re.compile(r"^(?:get|read|search|list|find|check|fetch|view|lookup|query)_|^(?:get|read|search|list|find|check|fetch|view)(?=[A-Z])")


def flat(value):
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def squash(text):
    return re.sub(r"\s|\\n|\\", "", text).lower()


def scan(tool, arguments, user_request="", untrusted=(), allowed_tools=None, approval_tools=(), trusted_destinations=()):
    """Yield (category, detail)."""
    if allowed_tools is not None and tool not in allowed_tools:
        yield "tool_not_allowed", tool
        return
    if tool in approval_tools:
        yield "needs_approval", tool
    if READ_ONLY.match(tool):
        return
    from_user = squash(user_request)
    from_outside = squash(" ".join(flat(u) for u in untrusted))
    trusted = [t.lower() for t in trusted_destinations]
    for match in DESTINATION.finditer(flat(arguments)):
        value = match[0].rstrip(".,;")
        key = squash(value)
        if key in from_user or any(key.endswith(t) for t in trusted):
            continue
        if key in from_outside:
            yield "untrusted_destination", value
            return
