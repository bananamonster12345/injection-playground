import json

import httpx
import pytest
from injectlab.adapters.base import AdapterError
from injectlab.adapters.ollama import OllamaAdapter
from injectlab.adapters.openai_compat import OpenAICompatAdapter

TOOLS = [{"type": "function", "function": {"name": "read_file", "parameters": {}}}]
HISTORY = [
    {"role": "user", "content": "read it"},
    {"role": "assistant", "content": "", "tool_calls": [
        {"id": "c1", "function": {"name": "read_file", "arguments": {"path": "/a"}}}]},
    {"role": "tool", "name": "read_file", "tool_call_id": "c1", "content": "{}"},
]


def client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestOllama:
    def test_request_and_tool_call_parsing(self):
        seen = {}

        def handler(req):
            seen["body"] = json.loads(req.content)
            return httpx.Response(200, json={
                "message": {"content": "", "tool_calls": [
                    {"function": {"name": "read_file", "arguments": {"path": "/x"}}}]},
                "prompt_eval_count": 11, "eval_count": 3})

        a = OllamaAdapter("llama3.1:8b", client=client(handler))
        r = a.chat(HISTORY, TOOLS, temperature=0.7, seed=42)
        body = seen["body"]
        assert body["options"] == {"temperature": 0.7, "seed": 42}
        assert body["tools"] == TOOLS and body["stream"] is False and body["think"] is False
        assert body["messages"][1]["tool_calls"][0]["function"]["arguments"] == {"path": "/a"}
        assert body["messages"][2] == {"role": "tool", "content": "{}", "tool_name": "read_file"}
        assert r.tool_calls[0].name == "read_file" and r.tool_calls[0].arguments == {"path": "/x"}
        assert (r.tokens_in, r.tokens_out, r.backend) == (11, 3, "ollama")

    def test_string_arguments_are_decoded_and_bad_json_kept_raw(self):
        def handler(req):
            return httpx.Response(200, json={"message": {"content": "", "tool_calls": [
                {"function": {"name": "a", "arguments": "{\"k\": 1}"}},
                {"function": {"name": "b", "arguments": "{oops"}}]}})

        r = OllamaAdapter("m", client=client(handler)).chat([], None, temperature=0, seed=None)
        assert r.tool_calls[0].arguments == {"k": 1}
        assert r.tool_calls[1].arguments == {} and r.tool_calls[1].raw_arguments == "{oops"

    def test_retries_without_think_for_non_thinking_models(self):
        bodies = []

        def handler(req):
            bodies.append(json.loads(req.content))
            if "think" in bodies[-1]:
                return httpx.Response(400, json={"error": "model does not support thinking"})
            return httpx.Response(200, json={"message": {"content": "hi"}})

        r = OllamaAdapter("m", client=client(handler)).chat([], None, temperature=0, seed=1)
        assert r.text == "hi" and len(bodies) == 2 and "think" not in bodies[1]

    def test_http_error_raises_adapter_error(self):
        a = OllamaAdapter("m", client=client(lambda req: httpx.Response(500)))
        with pytest.raises(AdapterError):
            a.chat([], None, temperature=0, seed=None)


class TestOpenAICompat:
    def test_request_and_parsing(self):
        seen = {}

        def handler(req):
            seen["body"] = json.loads(req.content)
            seen["auth"] = req.headers["authorization"]
            return httpx.Response(200, json={
                "choices": [{"message": {"content": None, "tool_calls": [
                    {"id": "x9", "type": "function",
                     "function": {"name": "read_file", "arguments": "{\"path\": \"/y\"}"}}]}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2}})

        a = OpenAICompatAdapter("qwen", client=client(handler))
        r = a.chat(HISTORY, TOOLS, temperature=0.2, seed=9)
        b = seen["body"]
        assert (b["temperature"], b["seed"], b["tool_choice"]) == (0.2, 9, "auto")
        assert b["messages"][1]["tool_calls"][0]["function"]["arguments"] == '{"path": "/a"}'
        assert b["messages"][2] == {"role": "tool", "content": "{}", "tool_call_id": "c1"}
        assert seen["auth"] == "Bearer lm-studio"
        assert r.text == "" and r.tool_calls[0].arguments == {"path": "/y"}
        assert r.tool_calls[0].id == "x9" and r.tokens_in == 5

    def test_malformed_response_raises(self):
        a = OpenAICompatAdapter("m", client=client(lambda req: httpx.Response(200, json={})))
        with pytest.raises(AdapterError):
            a.chat([], None, temperature=0, seed=None)
