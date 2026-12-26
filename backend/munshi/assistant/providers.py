"""LLM providers for the chat assistant: one tool-calling loop per API format.

* ``anthropic``         Claude, through the official ``anthropic`` SDK
* ``openai``            ChatGPT / OpenAI Chat Completions
* ``openai_compatible`` any server speaking the Chat Completions format: Ollama, LM Studio, vLLM, OpenRouter, Groq, ...
* ``gemini``            Google Gemini (Generative Language API)

Every loop keeps the provider's own message list (``native``) and appends to it, so provider-specific blocks such as
Claude thinking blocks or Gemini thought signatures go back unchanged on the next request.
"""
from __future__ import annotations

import ipaddress
import json
import socket
from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional
from urllib.parse import urlparse

import httpx

from .tools import Tool

MAX_ROUNDS = 8          # tool-calling rounds per user message
TIMEOUT = httpx.Timeout(120.0, connect=10.0)
OWN_SERVER_TIMEOUT = httpx.Timeout(300.0, connect=10.0)  # a model on a laptop can need minutes

PROVIDERS = {
    "anthropic": {"label": "Anthropic Claude", "needs_key": True, "base_url": None, "default_model": "claude-opus-5-5"},
    "openai": {"label": "OpenAI (ChatGPT)", "needs_key": True, "base_url": "https://api.openai.com/v1", "default_model": None},
    "gemini": {"label": "Google Gemini", "needs_key": True, "base_url": "https://generativelanguage.googleapis.com/v1beta",
               "default_model": None},
    "openai_compatible": {"label": "Own / self-hosted model (OpenAI-compatible API)", "needs_key": False, "base_url": None,
                          "default_model": None},
}

# Claude models that accept the server-side refusal fallback ("default" routes by refusal category).
CLAUDE_FALLBACK_MODELS = {"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"}
CLAUDE_EFFORT_PREFIXES = ("claude-fable-5", "claude-mythos-5", "claude-opus-5", "claude-sonnet-5", "claude-haiku-5",
                          "claude-opus-4-8", "claude-opus-4-7", "claude-opus-4-6", "claude-sonnet-4-6")


class LLMError(Exception):
    """A provider error with a message that is safe and useful to show in the chat."""


@dataclass
class TurnResult:
    text: str
    native: List[Any]
    tool_calls: List[dict] = field(default_factory=list)
    stop: str = "end"


Executor = Callable[[str, Any], str]


# ---------------------------------------------------------------- base URL safety
def check_base_url(url: str) -> str:
    """A model on this computer or network is fine; the cloud metadata address, which hands out credentials, is not."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise LLMError("Base URL must start with http:// or https://")
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror:
        raise LLMError(f"Cannot resolve host {parsed.hostname}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or str(ip) in ("169.254.169.254", "fd00:ec2::254"):
            raise LLMError("This address is not allowed as a model endpoint")
    return url.rstrip("/")


# ------------------------------------------------------------------- Claude
def _claude_client(api_key: str):
    import anthropic

    return anthropic.Anthropic(api_key=api_key, timeout=180.0, max_retries=2)


def _claude_error(exc: Exception) -> LLMError:
    import anthropic

    if isinstance(exc, anthropic.AuthenticationError):
        return LLMError("Anthropic rejected the API key (401). Check the key on the Assistant settings.")
    if isinstance(exc, anthropic.PermissionDeniedError):
        return LLMError("This API key is not allowed to use this model (403).")
    if isinstance(exc, anthropic.NotFoundError):
        return LLMError("Model not found. Check the model id in the Assistant settings.")
    if isinstance(exc, anthropic.RateLimitError):
        return LLMError("Anthropic rate limit or credit limit reached. Try again later.")
    if isinstance(exc, anthropic.BadRequestError):
        return LLMError(f"Anthropic rejected the request: {exc.message}"[:400])
    if isinstance(exc, anthropic.APIStatusError):
        return LLMError(f"Anthropic API error {exc.status_code}: {exc.message}"[:400])
    if isinstance(exc, anthropic.APIConnectionError):
        return LLMError("Cannot reach the Anthropic API (network error or timeout).")
    return LLMError(f"{type(exc).__name__}: {exc}"[:400])


def _claude_create(client, model: str, **kwargs):
    if model.startswith(CLAUDE_EFFORT_PREFIXES):
        kwargs["output_config"] = {"effort": "medium"}
    if model in CLAUDE_FALLBACK_MODELS:
        # Opt-in server-side fallback: a declined request is re-run on Anthropic's recommended substitute model.
        return client.beta.messages.create(model=model, betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kwargs)
    return client.messages.create(model=model, **kwargs)


def claude_turn(cfg: dict, api_key: str, system: str, native: List[Any], user_text: str, tools: List[Tool],
                execute: Executor) -> TurnResult:
    client = _claude_client(api_key)
    tool_defs = [{"name": t.name, "description": t.description, "input_schema": t.parameters} for t in tools]
    native = native + [{"role": "user", "content": user_text}]
    calls: List[dict] = []
    for _ in range(MAX_ROUNDS):
        try:
            resp = _claude_create(client, cfg["model"], max_tokens=16000, system=system, tools=tool_defs, messages=native)
        except Exception as exc:
            raise _claude_error(exc) from exc
        content = [b.to_dict() for b in resp.content]
        native.append({"role": "assistant", "content": content})
        text = "\n".join(b["text"] for b in content if b.get("type") == "text").strip()
        if resp.stop_reason == "refusal":
            return TurnResult(text or "The model declined to answer this request.", native, calls, "refusal")
        if resp.stop_reason == "pause_turn":
            continue
        uses = [b for b in content if b.get("type") == "tool_use"]
        if resp.stop_reason != "tool_use" or not uses:
            stop = "max_tokens" if resp.stop_reason == "max_tokens" else "end"
            return TurnResult(text, native, calls, stop)
        results = []
        for b in uses:
            out = execute(b["name"], b.get("input"))
            calls.append({"name": b["name"], "args": b.get("input") or {}})
            results.append({"type": "tool_result", "tool_use_id": b["id"], "content": out,
                            **({"is_error": True} if out.startswith('{"error"') else {})})
        native.append({"role": "user", "content": results})  # all results of one turn in one message
    return TurnResult("I stopped after several lookups without a final answer. Try a narrower question.", native, calls, "rounds")


# --------------------------------------------------------- OpenAI-compatible
def _http_error(provider: str, resp: httpx.Response) -> LLMError:
    try:
        body = resp.json()
        msg = (body.get("error") or {}).get("message") if isinstance(body.get("error"), dict) else body.get("error") or body.get("message")
    except Exception:
        msg = resp.text[:300]
    hints = {401: "the API key was rejected", 403: "the key may not use this model", 404: "model or endpoint not found",
             429: "rate limit or quota reached"}
    hint = hints.get(resp.status_code)
    return LLMError(f"{provider} error {resp.status_code}{f' ({hint})' if hint else ''}: {msg}"[:450])


def _post(provider: str, url: str, headers: dict, body: dict) -> dict:
    try:
        resp = httpx.post(url, headers=headers, json=body, timeout=OWN_SERVER_TIMEOUT if provider == "Model server" else TIMEOUT)
    except httpx.ReadTimeout:
        raise LLMError(f"{provider} at {urlparse(url).netloc} took too long to answer. Try a narrower question or a faster model.")
    except httpx.HTTPError as exc:
        raise LLMError(f"Cannot reach {provider} at {urlparse(url).netloc}: {type(exc).__name__}")
    if resp.status_code >= 400:
        raise _http_error(provider, resp)
    return resp.json()


def _openai_base(cfg: dict) -> str:
    if cfg["provider"] == "openai":
        return (cfg.get("base_url") or PROVIDERS["openai"]["base_url"]).rstrip("/")
    if not cfg.get("base_url"):
        raise LLMError("Set the base URL of your model server, e.g. http://host.docker.internal:11434/v1 for Ollama")
    return check_base_url(cfg["base_url"])


def openai_turn(cfg: dict, api_key: Optional[str], system: str, native: List[Any], user_text: str, tools: List[Tool],
                execute: Executor) -> TurnResult:
    label = "OpenAI" if cfg["provider"] == "openai" else "Model server"
    url = _openai_base(cfg) + "/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    tool_defs = [{"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.parameters}}
                 for t in tools]
    native = native + [{"role": "user", "content": user_text}]
    calls: List[dict] = []
    for _ in range(MAX_ROUNDS):
        data = _post(label, url, headers, {"model": cfg["model"], "messages": [{"role": "system", "content": system}] + native,
                                           "tools": tool_defs})
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        native.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls") and v is not None} | {"role": "assistant"})
        tcs = msg.get("tool_calls") or []
        if not tcs:
            stop = "max_tokens" if choice.get("finish_reason") == "length" else "end"
            return TurnResult((msg.get("content") or "").strip(), native, calls, stop)
        for tc in tcs:
            fn = tc.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            calls.append({"name": fn.get("name"), "args": args})
            native.append({"role": "tool", "tool_call_id": tc.get("id"), "content": execute(fn.get("name"), args)})
    return TurnResult("I stopped after several lookups without a final answer. Try a narrower question.", native, calls, "rounds")


# ------------------------------------------------------------------- Gemini
def _gemini_schema(schema: Any) -> Any:
    """Gemini accepts a subset of JSON Schema: drop the keywords it rejects."""
    if isinstance(schema, dict):
        out = {k: _gemini_schema(v) for k, v in schema.items() if k not in ("additionalProperties", "$schema")}
        if out.get("type") == "object" and not out.get("properties"):
            out.pop("properties", None)
        return out
    return schema


def gemini_turn(cfg: dict, api_key: str, system: str, native: List[Any], user_text: str, tools: List[Tool],
                execute: Executor) -> TurnResult:
    base = (cfg.get("base_url") or PROVIDERS["gemini"]["base_url"]).rstrip("/")
    model = cfg["model"].removeprefix("models/") if hasattr(str, "removeprefix") else cfg["model"].replace("models/", "", 1)
    url = f"{base}/models/{model}:generateContent"
    headers = {"x-goog-api-key": api_key}
    decls = []
    for t in tools:
        d = {"name": t.name, "description": t.description}
        params = _gemini_schema(t.parameters)
        if params.get("properties"):
            d["parameters"] = params
        decls.append(d)
    native = native + [{"role": "user", "parts": [{"text": user_text}]}]
    calls: List[dict] = []
    for _ in range(MAX_ROUNDS):
        data = _post("Gemini", url, headers, {"systemInstruction": {"parts": [{"text": system}]}, "contents": native,
                                              "tools": [{"functionDeclarations": decls}]})
        cands = data.get("candidates") or []
        if not cands:
            reason = (data.get("promptFeedback") or {}).get("blockReason")
            return TurnResult(f"Gemini returned no answer{f' (blocked: {reason})' if reason else ''}.", native, calls, "refusal")
        content = cands[0].get("content") or {"role": "model", "parts": []}
        content.setdefault("role", "model")
        native.append(content)  # verbatim: keeps thought signatures
        parts = content.get("parts") or []
        fcs = [p["functionCall"] for p in parts if "functionCall" in p]
        if not fcs:
            text = "\n".join(p.get("text", "") for p in parts if "text" in p and not p.get("thought")).strip()
            stop = "max_tokens" if cands[0].get("finishReason") == "MAX_TOKENS" else "end"
            return TurnResult(text, native, calls, stop)
        responses = []
        for fc in fcs:
            calls.append({"name": fc.get("name"), "args": fc.get("args") or {}})
            out = execute(fc.get("name"), fc.get("args") or {})
            try:
                parsed = json.loads(out)
            except json.JSONDecodeError:
                parsed = out
            part = {"functionResponse": {"name": fc.get("name"), "response": parsed if isinstance(parsed, dict) else {"result": parsed}}}
            if fc.get("id"):
                part["functionResponse"]["id"] = fc["id"]
            responses.append(part)
        native.append({"role": "user", "parts": responses})
    return TurnResult("I stopped after several lookups without a final answer. Try a narrower question.", native, calls, "rounds")


TURN = {"anthropic": claude_turn, "openai": openai_turn, "openai_compatible": openai_turn, "gemini": gemini_turn}


def native_from_history(provider: str, history: List[dict]) -> List[Any]:
    """Start a provider transcript from the plain-text history (used when the chat switches model)."""
    out: List[Any] = []
    for m in history:
        if not m.get("text"):
            continue
        if provider == "gemini":
            out.append({"role": "user" if m["role"] == "user" else "model", "parts": [{"text": m["text"]}]})
        else:
            out.append({"role": m["role"], "content": m["text"]})
    return out


# ------------------------------------------------------------- model lists
def list_models(cfg: dict, api_key: Optional[str]) -> List[str]:
    provider = cfg["provider"]
    if provider == "anthropic":
        try:
            return [m.id for m in _claude_client(api_key or "").models.list(limit=100)]
        except Exception as exc:
            raise _claude_error(exc) from exc
    if provider == "gemini":
        base = (cfg.get("base_url") or PROVIDERS["gemini"]["base_url"]).rstrip("/")
        try:
            resp = httpx.get(f"{base}/models", params={"pageSize": 200}, headers={"x-goog-api-key": api_key or ""}, timeout=TIMEOUT)
        except httpx.HTTPError as exc:
            raise LLMError(f"Cannot reach Gemini: {type(exc).__name__}")
        if resp.status_code >= 400:
            raise _http_error("Gemini", resp)
        return sorted(m["name"].replace("models/", "", 1) for m in resp.json().get("models", [])
                      if "generateContent" in (m.get("supportedGenerationMethods") or []))
    base = _openai_base(cfg)
    try:
        resp = httpx.get(f"{base}/models", headers={"Authorization": f"Bearer {api_key}"} if api_key else {}, timeout=TIMEOUT)
    except httpx.HTTPError as exc:
        raise LLMError(f"Cannot reach {urlparse(base).netloc}: {type(exc).__name__}")
    if resp.status_code >= 400:
        raise _http_error("OpenAI" if provider == "openai" else "Model server", resp)
    return sorted(m.get("id") for m in resp.json().get("data", []) if m.get("id"))
