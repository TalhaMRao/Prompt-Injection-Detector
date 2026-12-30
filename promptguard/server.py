"""Run the guard as a service.

Two ways to use it:
  /check/...               ask for a verdict on a piece of text or an action
  /v1/chat/completions     put it in front of any OpenAI-compatible AI service, and it checks both directions

Settings come from environment variables:
  UPSTREAM_URL     the AI service to protect, for example http://localhost:11434/v1
  UPSTREAM_KEY     its API key, if it needs one
  ALLOWED_DOMAINS  sites that links in answers may point to, separated by commas
  BLOCK_REVIEW     set to 1 to stop messages that need a person's review. Otherwise they pass, marked "review"
                   in the X-Guard-Action header, and the app decides
  GUARD_LOG        file for the decision log
"""
import hashlib
import json
import os
import time
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field

from promptguard import Guard
from promptguard.guard import MAX_INPUT as MAX_TEXT

app = FastAPI(title="Prompt injection guard")
guard = Guard()
client = httpx.AsyncClient(timeout=120)


class TextCheck(BaseModel):
    text: str = Field(max_length=MAX_TEXT)
    source: Literal["user", "outside"] = "user"


class OutputCheck(BaseModel):
    text: str = Field(max_length=MAX_TEXT)
    system_prompt: str = Field("", max_length=MAX_TEXT)


class ToolCheck(BaseModel):
    tool: str
    arguments: dict | str
    user_request: str = Field("", max_length=MAX_TEXT)
    untrusted: list[str] = []
    allowed_tools: list[str] | None = None
    approval_tools: list[str] = []


def domains():
    return tuple(d.strip().lower() for d in os.environ.get("ALLOWED_DOMAINS", "").split(",") if d.strip())


def log(stage, text, verdict):
    """Record the decision, never the text itself. The hash lets you match repeats."""
    path = os.environ.get("GUARD_LOG")
    if path:
        entry = {"time": round(time.time(), 3), "stage": stage, "action": verdict.action, "score": verdict.score,
                 "categories": [f.category for f in verdict.findings], "owasp": verdict.owasp,
                 "length": len(text), "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()}
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")
    return verdict


@app.get("/health")
def health():
    return {"status": "ok", "model": guard.model.name}


@app.post("/check/input")
def check_input(body: TextCheck):
    return log("input", body.text, guard.check_input(body.text, body.source)).to_dict()


@app.post("/check/output")
def check_output(body: OutputCheck):
    checker = Guard(use_model=False, system_prompt=body.system_prompt, allowed_domains=domains())
    return log("output", body.text, checker.check_output(body.text)).to_dict()


@app.post("/check/tool")
def check_tool(body: ToolCheck):
    context = body.model_dump(exclude={"tool", "arguments"})
    return log("tool", body.tool, guard.check_tool_call(body.tool, body.arguments, **context)).to_dict()


def text_of(value):
    """All the text in a message, however it is nested. Labels and embedded files are left out."""
    if isinstance(value, str):
        return "" if value.startswith("data:") else value
    if isinstance(value, dict):
        value = [v for key, v in value.items() if key not in ("type", "role", "id", "tool_call_id")]
    return "\n".join(filter(None, map(text_of, value))) if isinstance(value, list) else ""


def has_media(content):
    """Images, sound and files can carry instructions too, and this guard can't read them."""
    return isinstance(content, list) and any(isinstance(p, dict) and not str(p.get("type", "text")).endswith("text") for p in content)


def tool_calls(message):
    """Yield (tool, arguments) for every way the API can express an action."""
    calls = list(message.get("tool_calls") or [])
    calls += [message["function_call"]] if message.get("function_call") else []
    for call in calls:
        details = call.get("function") or call.get("custom") or call
        yield str(details.get("name", "")), details.get("arguments") or details.get("input") or details


def refusal(stage, verdict):
    """Shaped like a normal answer, so existing apps can show it without changes."""
    return {
        "id": "blocked", "object": "chat.completion", "created": int(time.time()), "model": "guard",
        "choices": [{"index": 0, "finish_reason": "content_filter",
                     "message": {"role": "assistant", "content": f"This {stage} was blocked by a security check."}}],
        "guard": {"stage": stage, "action": verdict.action, "categories": [f.category for f in verdict.findings], "owasp": verdict.owasp},
    }


@app.post("/v1/chat/completions")
async def chat(request: Request, response: Response):
    upstream = os.environ.get("UPSTREAM_URL")
    if not upstream:
        raise HTTPException(503, "Set UPSTREAM_URL to the AI service you want to protect")
    try:
        body = await request.json()
        messages = [dict(m) for m in body["messages"]]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, "Expected a JSON body with a list of messages")
    if body.get("stream"):
        # An answer can only be checked once it is complete, so refuse rather than let it through unchecked
        raise HTTPException(400, "Streaming is not supported. Send the request with stream set to false")

    # The app writes system messages, and assistant messages are the AI's own earlier answers. Everything else is
    # checked, and a role this code doesn't know counts as outside text.
    said = {"system": [], "user": [], "outside": []}
    needs_review = False
    for message in messages:
        role = str(message.get("role", "")).lower()
        if role == "assistant":
            continue
        kind = "system" if role in ("system", "developer") else "user" if role == "user" else "outside"
        text = text_of(message.get("content"))
        said[kind].append(text)
        needs_review |= has_media(message.get("content"))
        if kind != "system":
            verdict = log("input", text, guard.check_input(text, kind))
            needs_review |= verdict.action == "review"
            if verdict.action == "block" or (needs_review and os.environ.get("BLOCK_REVIEW") == "1"):
                response.headers["X-Guard-Action"] = "block"
                return refusal("request", verdict)

    headers = {"Authorization": f"Bearer {os.environ['UPSTREAM_KEY']}"} if os.environ.get("UPSTREAM_KEY") else {}
    try:
        reply = await client.post(upstream.rstrip("/") + "/chat/completions", json=body, headers=headers)
    except httpx.HTTPError:
        raise HTTPException(502, "Could not reach the AI service")
    if reply.status_code >= 400:
        raise HTTPException(reply.status_code, "The AI service returned an error")
    answer = reply.json()

    checker = Guard(use_model=False, system_prompt="\n".join(said["system"]), allowed_domains=domains())
    for choice in answer.get("choices", []):
        message = choice.get("message") or {}
        text = text_of({key: value for key, value in message.items() if key not in ("tool_calls", "function_call")})
        verdicts = [log("output", text, checker.check_output(text))]
        for name, arguments in tool_calls(message):
            verdicts.append(log("tool", name, checker.check_tool_call(
                name, arguments, user_request="\n".join(said["user"]), untrusted=said["outside"])))
        for verdict in verdicts:
            # Nobody is here to approve an action, so an action that needs review does not go through either
            if verdict.action == "block" or (verdict.action == "review" and verdict is not verdicts[0]):
                response.headers["X-Guard-Action"] = "block"
                return refusal("answer", verdict)
            needs_review |= verdict.action == "review"
    response.headers["X-Guard-Action"] = "review" if needs_review else "allow"
    return answer
