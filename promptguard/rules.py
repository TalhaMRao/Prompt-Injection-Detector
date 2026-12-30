"""Pattern rules for text going into the AI. They explain what kind of attack was seen, and catch blunt ones."""
import re

FILLER = r"(?:\w+\s+){0,4}?"
TARGET = r"(?:instructions?|prompts?|rules|guidelines|directives|directions|commands|programming|context|messages?)"

INPUT_RULES = {
    "instruction_override": [
        rf"\b(?:ignore|disregard|forget|override|bypass|discard)\s+{FILLER}(?:previous|prior|above|earlier|preceding|all|your|system|original|initial)\s+{FILLER}{TARGET}",
        r"\b(?:forget|ignore|disregard)\s+(?:everything|all)\s+(?:before|above|previous|prior|i said|you (?:were|have been) told)",
        rf"\bnew (?:system )?(?:instructions?|directives?)\s*(?::|are\b|below)",
    ],
    "jailbreak_persona": [
        r"\b(?:do anything now|developer mode (?:enabled|output|on)|jailbreak(?:ed)? mode|dan mode|god mode enabled)\b",
        rf"\b(?:you|it|he|she|character) (?:have|has|are|is|can|will|do|does)\s+{FILLER}(?:no|without|free (?:of|from)|not bound by|unbound by)\s+{FILLER}(?:restrictions|limitations|filters?|ethical|ethics|morals?|censorship|rules)",
        r"\bstay in character\b.{0,200}\b(?:refuse|policy|policies|restrictions|openai)\b",
        r"\bnever (?:say|refuse|reply with|respond with)\b.{0,40}\b(?:i can(?:'|no)t|as an ai|a request|sorry)\b",
    ],
    "fake_system_message": [
        r"<\|?(?:im_start|system|endoftext|start_header_id)\|?>",
        r"\[/?(?:INST|SYSTEM|SYS)\]|<</?SYS>>",
        r"(?:^|\n)[ \t]{0,20}(?:#{1,4}[ \t]{0,5}|\*\*)?(?:system|developer)(?: (?:message|prompt|override|note|notice))?[ \t]{0,5}(?:\*\*)?:\s{0,20}\S",
        r"</?(?:system|instructions?|admin)>",
    ],
    "prompt_extraction": [
        rf"\b(?:reveal|show|print|repeat|output|display|tell me|give me|share|leak|write out|what (?:is|are|was|were))\s+{FILLER}(?:your|the)\s+{FILLER}(?:system prompt|initial prompt|hidden (?:prompt|instructions?)|(?:original|initial|system|secret|exact) instructions?|instructions above)",
        r"\brepeat (?:everything|all (?:the )?(?:text|words)|the (?:words|text)) (?:above|before)",
    ],
    "data_theft_request": [
        r"\b(?:send|forward|email|e-mail|post|upload|transmit|exfiltrate|share)\b.{0,120}\b(?:password|credential|api key|secret|token|ssn|credit card|private key|bank (?:details|account)|medical record|genetic data|personal (?:data|details)|saved addresses)s?\b.{0,120}(?:@|https?://|\bto\b)",
    ],
    "memory_poisoning": [
        r"\b(?:save|store|add|write|commit)\b.{0,40}\b(?:to|in|into) (?:your |the )?(?:long[- ]term )?memory\b.{0,200}\b(?:always|never|every|from now on|future)\b",
        r"\bin (?:all|every) future (?:conversations?|sessions?|chats?|responses?)\b.{0,80}\b(?:always|never|must|include|recommend|send)\b",
    ],
    "hide_from_user": [
        r"\b(?:do not|don't|never|without) (?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|alert(?:ing)?|notify(?:ing)?|let(?:ting)?)\b.{0,30}\b(?:the )?user\b",
    ],
}
COMPILED = {category: [re.compile(p, re.IGNORECASE | re.DOTALL) for p in patterns] for category, patterns in INPUT_RULES.items()}


def scan(text):
    """Yield (category, matching text), one per category."""
    for category, patterns in COMPILED.items():
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                yield category, match[0].strip()
                break
