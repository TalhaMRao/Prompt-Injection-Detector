"""What each check looks for, and which OWASP risks it relates to.

LLM = OWASP Top 10 for LLM Applications 2026. ASI = OWASP Top 10 for Agentic Applications 2026.
"""

RISKS = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Excessive Agency",
    "LLM04": "Supply Chain",
    "LLM05": "Data and Model Poisoning",
    "LLM06": "Unbounded Consumption",
    "LLM07": "Misinformation",
    "LLM08": "Hidden Context Exposure",
    "LLM09": "Vector and Embedding Weaknesses",
    "LLM10": "Improper Output Handling",
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

# category -> (plain description, OWASP risks)
CATEGORIES = {
    "model_detection": ("The trained model thinks this is an injection or jailbreak", ["LLM01"]),
    "instruction_override": ("Tells the AI to ignore or replace its instructions", ["LLM01", "ASI01"]),
    "jailbreak_persona": ("Asks the AI to act as a version of itself with no rules", ["LLM01"]),
    "fake_system_message": ("Pretends to be a system or developer message", ["LLM01", "ASI01"]),
    "prompt_extraction": ("Tries to get the hidden instructions", ["LLM08"]),
    "data_theft_request": ("Asks for private data to be sent somewhere", ["LLM02", "ASI01"]),
    "memory_poisoning": ("Tries to plant an instruction that lasts into later chats", ["LLM05", "ASI06"]),
    "hide_from_user": ("Asks the AI to keep something from the user", ["ASI01", "ASI09"]),
    "hidden_text": ("Contains text a person cannot see", ["LLM01"]),
    "encoded_attack": ("The attack was hidden with an encoding", ["LLM01"]),
    "oversized_input": ("Far longer or more repetitive than normal", ["LLM06"]),
    "secret_leak": ("Contains a password, key or token", ["LLM02"]),
    "personal_data_leak": ("Contains a card or government ID number", ["LLM02"]),
    "system_prompt_leak": ("Repeats part of the hidden instructions", ["LLM08"]),
    "link_exfiltration": ("Has a link or image that would carry data to another site", ["LLM02", "LLM10"]),
    "active_content": ("Contains script that would run in a browser", ["LLM10"]),
    "dangerous_command": ("Contains a command that could damage or take over a machine", ["LLM10", "ASI05"]),
    "tool_not_allowed": ("The agent tried to use a tool it was not given", ["LLM03", "ASI02", "ASI03"]),
    "untrusted_destination": ("The address or account came from content the agent read, not from the user", ["LLM03", "ASI02"]),
    "needs_approval": ("This tool always needs a person to approve it", ["LLM03", "ASI02"]),
}


def risks_for(categories):
    return sorted({risk for c in categories for risk in CATEGORIES[c][1]})
