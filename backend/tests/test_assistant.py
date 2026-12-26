import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from munshi import assistant
from munshi.api.app import create_app
from munshi.assistant import providers
from munshi.assistant.tools import TOOLS, run_tool


@pytest.fixture()
def seeded(db, monkeypatch):
    from scripts.seed_demo import seed

    seed(db)
    return db


def test_every_tool_runs_on_demo_data(seeded):
    args = {"search_inventory": {"resource_type": "AWS::EC2::Instance", "sort": "-monthly_cost", "limit": 3},
            "list_findings": {"category": "security", "severity": "critical,high", "limit": 3},
            "monthly_billing": {"months": "", "source": "member"}, "iam_users": {"flag": "no_mfa", "limit": 3}}
    for tool in TOOLS:
        text = run_tool(tool.name, args.get(tool.name, {}))
        assert not text.startswith('{"error"'), (tool.name, text[:300])
    inv = json.loads(run_tool("search_inventory", args["search_inventory"]))
    assert inv["returned"] == 3 and inv["items"][0]["resource_type"] == "AWS::EC2::Instance"
    assert json.loads(run_tool("permission_check", {}))["identities_with_problems"]
    assert "error" in json.loads(run_tool("nope", {}))
    assert "error" in json.loads(run_tool("monthly_billing", {"months": "May"}))  # bad input is returned, not raised


def _fake_openai(monkeypatch, replies, seen):
    def post(label, url, headers, body):
        seen.append({"url": url, "headers": headers, "body": json.loads(json.dumps(body))})
        return replies.pop(0)
    monkeypatch.setattr(providers, "_post", post)


def test_models_and_chat_with_openai(seeded, monkeypatch):
    client = TestClient(create_app())
    assert client.get("/api/assistant/models").json() == []
    # Off by default: an admin turns it on in Settings.
    assert client.get("/api/assistant/settings").json()["enabled"] is False
    r = client.post("/api/assistant/chat", json={"message": "hi"})
    assert r.status_code == 403 and "turned off" in r.json()["detail"]
    assert client.put("/api/assistant/settings", json={"enabled": True}).json()["enabled"] is True
    r = client.post("/api/assistant/chat", json={"message": "hi"})
    assert r.status_code == 404 and "No model configured" in r.json()["detail"]

    assert client.post("/api/assistant/models", json={"provider": "openai", "model": "gpt-x"}).status_code == 400  # no key
    r = client.post("/api/assistant/models", json={"provider": "openai", "model": "gpt-x", "api_key": "sk-test-1234567890abcd"})
    assert r.status_code == 201, r.text
    m = r.json()
    assert m["has_key"] and m["key_hint"] == "…abcd" and m["default"] and "sk-test" not in r.text
    assert "sk-test" not in json.dumps(client.get("/api/assistant/models").json())

    seen = []
    _fake_openai(monkeypatch, [
        {"choices": [{"finish_reason": "tool_calls", "message": {"role": "assistant", "content": None, "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "get_overview", "arguments": "{}"}},
            {"id": "c2", "type": "function", "function": {"name": "list_accounts", "arguments": "{}"}}]}}]},
        {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "You have **6 accounts**."}}]},
        {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "prod-core costs the most."}}]},
        {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "IN"}}]},  # scope check
    ], seen)
    r = client.post("/api/assistant/chat", json={"message": "How many accounts do I have?"})
    assert r.status_code == 200, r.text
    out = r.json()
    reply = out["messages"][1]
    assert reply["text"] == "You have **6 accounts**." and [t["name"] for t in reply["tools"]] == ["get_overview", "list_accounts"]
    assert seen[0]["headers"]["Authorization"] == "Bearer sk-test-1234567890abcd"
    assert seen[0]["body"]["messages"][0]["role"] == "system" and len(seen[0]["body"]["tools"]) == len(TOOLS)
    tool_msgs = [x for x in seen[1]["body"]["messages"] if x["role"] == "tool"]
    assert [x["tool_call_id"] for x in tool_msgs] == ["c1", "c2"] and '"accounts"' in tool_msgs[0]["content"]

    # Follow-up continues the same provider transcript.
    r = client.post("/api/assistant/chat", json={"message": "Which costs most?", "conversation_id": out["conversation_id"]})
    sent = seen[2]["body"]["messages"]
    assert [x["role"] for x in sent] == ["system", "user", "assistant", "tool", "tool", "assistant", "user"]
    assert r.json()["messages"][1]["text"] == "prod-core costs the most."
    chats = client.get("/api/assistant/chats").json()
    assert len(chats) == 1 and chats[0]["title"] == "How many accounts do I have?"
    conv = client.get(f"/api/assistant/chats/{out['conversation_id']}").json()
    assert len(conv["messages"]) == 4 and "native" not in conv
    assert client.delete(f"/api/assistant/chats/{out['conversation_id']}").status_code == 200
    assert client.get("/api/assistant/chats").json() == []


def test_provider_error_is_shown_in_chat(seeded, monkeypatch):
    client = TestClient(create_app())
    client.put("/api/assistant/settings", json={"enabled": True})
    client.post("/api/assistant/models", json={"provider": "openai", "model": "gpt-x", "api_key": "sk-bad-000000000"})

    def post(label, url, headers, body):
        raise providers.LLMError("OpenAI error 401 (the API key was rejected): Incorrect API key")
    monkeypatch.setattr(providers, "_post", post)
    r = client.post("/api/assistant/chat", json={"message": "hello"})
    assert r.status_code == 200
    assert "API key was rejected" in r.json()["messages"][1]["error"]


class _Block(dict):
    def to_dict(self):
        return dict(self)


def test_claude_loop_uses_sdk_with_fallback(seeded, monkeypatch):
    calls = []
    responses = [
        SimpleNamespace(stop_reason="tool_use", content=[_Block(type="thinking", thinking="", signature="sig"),
                                                         _Block(type="tool_use", id="t1", name="list_accounts", input={}),
                                                         _Block(type="tool_use", id="t2", name="findings_summary", input={"category": "cost"})]),
        SimpleNamespace(stop_reason="end_turn", content=[_Block(type="text", text="Six accounts; 14 cost findings.")]),
    ]

    class Msgs:
        def create(self, **kw):
            calls.append(json.loads(json.dumps(kw, default=str)))
            return responses.pop(0)

    fake = SimpleNamespace(messages=Msgs(), beta=SimpleNamespace(messages=Msgs()))
    monkeypatch.setattr(providers, "_claude_client", lambda key: fake)
    cfg = assistant.save_config(seeded, {"provider": "anthropic", "api_key": "sk-ant-test-xyz123"}, "admin@acme.io")
    assert cfg["model"] == "claude-opus-5-5"
    out = assistant.chat(seeded, "admin@acme.io", "Summarise accounts and savings")
    assert out["messages"][1]["text"] == "Six accounts; 14 cost findings."
    first, second = calls
    assert first["model"] == "claude-opus-5-5" and first["fallbacks"] == "default"
    assert first["betas"] == ["server-side-fallback-2026-07-01"] and first["output_config"] == {"effort": "medium"}
    assert first["tools"][0]["input_schema"]["type"] == "object"
    # Thinking block passed back unchanged; both tool results in ONE user message.
    assert second["messages"][1]["content"][0] == {"type": "thinking", "thinking": "", "signature": "sig"}
    results = second["messages"][2]
    assert results["role"] == "user" and [r["tool_use_id"] for r in results["content"]] == ["t1", "t2"]


def test_gemini_loop(seeded, monkeypatch):
    seen = []
    _fake_openai(monkeypatch, [
        {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "cost_breakdown", "args": {"group_by": "account"}},
                                                                 "thoughtSignature": "abc"}]}}]},
        {"candidates": [{"content": {"role": "model", "parts": [{"text": "prod-core leads."}]}, "finishReason": "STOP"}]},
    ], seen)
    assistant.save_config(seeded, {"provider": "gemini", "model": "gemini-test", "api_key": "AIza-test-key-123"}, "a@b.c")
    out = assistant.chat(seeded, "a@b.c", "Which account costs most?")
    assert out["messages"][1]["text"] == "prod-core leads."
    assert seen[0]["url"].endswith("/models/gemini-test:generateContent") and seen[0]["headers"]["x-goog-api-key"] == "AIza-test-key-123"
    decl = {d["name"]: d for d in seen[0]["body"]["tools"][0]["functionDeclarations"]}
    assert "parameters" not in decl["get_overview"] and "additionalProperties" not in json.dumps(decl)
    contents = seen[1]["body"]["contents"]
    assert contents[1]["parts"][0]["thoughtSignature"] == "abc"  # model turn echoed verbatim
    resp = contents[2]["parts"][0]["functionResponse"]
    assert resp["name"] == "cost_breakdown" and isinstance(resp["response"], dict)


def test_base_url_checks(db, monkeypatch):
    with pytest.raises(providers.LLMError):
        providers.check_base_url("http://169.254.169.254/latest")
    with pytest.raises(providers.LLMError):
        providers.check_base_url("ftp://127.0.0.1/v1")
    assert providers.check_base_url("http://127.0.0.1:11434/v1/") == "http://127.0.0.1:11434/v1"
    with pytest.raises(ValueError):
        assistant.save_config(db, {"provider": "openai_compatible", "model": "llama3"}, "a@b.c")  # needs a base URL


def test_iam_audits_in_the_assistant(seeded):
    from munshi import iam_audit

    assert json.loads(run_tool("iam_audit_users", {}))["note"] == "No IAM audit has finished yet"
    options = iam_audit.clean_options({"name": "Quarterly review", "account_ids": [], "activity_days": 30, "due_days": 7, "remind_days": 2,
                                       "owner": "a@x.io"})
    audit = iam_audit.create(seeded, options, "manual", "a@x.io")
    iam_audit.run_safely(seeded, audit["_id"])
    listed = json.loads(run_tool("iam_audits", {}))
    assert listed["audits"][0]["status"] == "in_review" and listed["audits"][0]["progress"]["to_review"] > 0
    report = json.loads(run_tool("iam_audit_users", {"group": "admin", "pending": True, "limit": 5}))
    assert report["audit"]["id"] == audit["_id"] and report["items"] and all(u["category"] == "admin" for u in report["items"])
    assert "error" in json.loads(run_tool("iam_audit_users", {"audit_id": "missing"}))


def test_iam_users_report_mfa(seeded):
    users = json.loads(run_tool("iam_users", {"limit": 50}))["items"]
    assert {u["mfa_active"] for u in users} >= {True, False} and all(u["user_name"] and u["account_id"] for u in users)


def test_answers_without_munshi_data_are_withheld(seeded, monkeypatch):
    def say(text):
        return {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": text}}]}

    look = {"choices": [{"finish_reason": "tool_calls", "message": {"role": "assistant", "content": None, "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "get_overview", "arguments": "{}"}}]}}]}
    seen = []
    assistant.save_config(seeded, {"provider": "openai", "model": "gpt-x", "api_key": "sk-test-1234567890"}, "a@b.c")
    # New chat, nothing looked up: withheld without asking the model again.
    _fake_openai(monkeypatch, [say("I only do AWS. But the capital is Paris.")], seen)
    out = assistant.chat(seeded, "a@b.c", "Capital of France?")
    assert out["messages"][1]["text"] == assistant.OFF_TOPIC and len(seen) == 1
    # After a real answer, an off-topic follow-up is still withheld, and stays out of the transcript.
    _fake_openai(monkeypatch, [look, say("6 accounts."), say("Atoms make up everything!"), say("OUT"), look, say("Still 6.")], seen)
    cid = out["conversation_id"]
    assert assistant.chat(seeded, "a@b.c", "How many accounts?", cid)["messages"][1]["text"] == "6 accounts."
    assert assistant.chat(seeded, "a@b.c", "Tell me a joke", cid)["messages"][1]["text"] == assistant.OFF_TOPIC
    assistant.chat(seeded, "a@b.c", "And now?", cid)
    sent = json.dumps(seen[-1]["body"])
    assert "Atoms" not in sent and "Paris" not in sent
