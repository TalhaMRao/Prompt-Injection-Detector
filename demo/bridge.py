import json
import sys

sys.path.insert(0, ".")
from promptguard import Guard
from promptguard.normalize import clean
from promptguard.owasp import RISKS

guard = Guard()


def check(text, kind):
    """Called from the page. Returns the verdict as JSON."""
    if kind == "output":
        result = guard.check_output(text).to_dict()
        result["limits"], result["phrases"] = None, []
    else:
        result = guard.check_input(text, kind).to_dict()
        result["limits"] = guard.model.thresholds[kind]
        result["phrases"] = guard.model.explain(clean(text)) if result["action"] != "allow" else []
    for finding in result["findings"]:
        finding["risks"] = [f"{risk} {RISKS[risk]}" for risk in finding["owasp"]]
    return json.dumps(result)


check
