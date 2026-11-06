"""Local inference over a llama.cpp server's OpenAI-compatible API.

The engine never touches this module: it is the agent's local dialog layer.
One server, one model, one alias — there is no model marketplace to probe, so
"is the model installed" becomes "is the server answering".
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from .config import DIALOG_MODEL, LOCAL_LLM_MODEL, LOCAL_LLM_URL

HINT = ("start it with: python core\\scripts\\llm_server.py start "
        "(or core\\scripts\\llm_server.py status)")


def _request(path: str, payload: dict | None = None, timeout: float = 120) -> dict:
    url = f"{LOCAL_LLM_URL}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"},
        method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def available_models() -> list[str]:
    """Model aliases the server reports. Empty list means "not running"."""
    try:
        data = _request("/v1/models", timeout=3)
    except Exception:
        return []
    items = data.get("data") or data.get("models") or []
    names = []
    for item in items:
        name = item.get("id") or item.get("name")
        if name:
            names.append(name)
    return names


def _normalise(data: dict, model: str) -> dict:
    choice = (data.get("choices") or [{}])[0]
    message = choice.get("message") or {}
    usage = data.get("usage") or {}
    calls = []
    for tc in message.get("tool_calls") or []:
        fn = tc.get("function") or {}
        args = fn.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args or "{}")
            except ValueError:
                args = {"raw": args}
        calls.append({"id": tc.get("id") or f"call_{len(calls)}",
                      "name": fn.get("name", ""),
                      "arguments": args or {}})
    return {
        "ok": True,
        "answer": (message.get("content") or "").strip(),
        "tool_calls": calls,
        "model": data.get("model", model),
        "prompt_tokens": usage.get("prompt_tokens", 0) or 0,
        "completion_tokens": usage.get("completion_tokens", 0) or 0,
        "finish_reason": choice.get("finish_reason", "") or "",
        "error": "",
    }


def chat(messages: list[dict], tools: list[dict] | None = None, *,
         model: str | None = None, timeout: float = 120,
         max_tokens: int | None = None, temperature: float = 0.1) -> dict:
    """One completion. Never raises: a dead server is an ``ok: False`` result."""
    model = model or LOCAL_LLM_MODEL or DIALOG_MODEL
    payload = {"model": model, "messages": messages, "stream": False,
               "temperature": temperature}
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    if max_tokens:
        payload["max_tokens"] = int(max_tokens)
    try:
        return _normalise(_request("/v1/chat/completions", payload, timeout), model)
    except Exception as exc:  # noqa: BLE001 - callers render this as a result
        return {"ok": False, "answer": "", "tool_calls": [], "error": str(exc),
                "model": model, "prompt_tokens": 0, "completion_tokens": 0,
                "finish_reason": ""}


def chat_text(prompt: str, model: str | None = None, timeout: float = 120,
              system: str | None = None, max_tokens: int | None = None) -> dict:
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    return chat(messages, model=model, timeout=timeout, max_tokens=max_tokens)


def is_up() -> bool:
    try:
        _request("/v1/models", timeout=3)
        return True
    except Exception:
        return False
