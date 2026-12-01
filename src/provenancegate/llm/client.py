import json
import time
from collections.abc import Callable, Sequence
from typing import Any, Literal, Protocol

import httpx
from pydantic import BaseModel, ConfigDict, Field


class LLMClientError(RuntimeError):
    """Raised when an LLM backend fails or returns an invalid payload."""


class ToolCall(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str
    name: str
    arguments: dict[str, Any]


class ToolSpec(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    description: str
    parameters: dict[str, Any]

    def to_openai_tool(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class ChatMessage(BaseModel):
    model_config = ConfigDict(frozen=True)

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = Field(default_factory=tuple)
    tool_call_id: str | None = None
    name: str | None = None

    def to_openai_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.role == "assistant" and self.tool_calls:
            payload["tool_calls"] = [
                {
                    "id": tc.call_id,
                    "type": "function",
                    "function": {
                        "name": tc.name,
                        "arguments": json.dumps(tc.arguments),
                    },
                }
                for tc in self.tool_calls
            ]
        if self.role == "tool":
            if self.tool_call_id is not None:
                payload["tool_call_id"] = self.tool_call_id
            if self.name is not None:
                payload["name"] = self.name
        return payload


class LLMResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    content: str = ""
    tool_calls: tuple[ToolCall, ...] = Field(default_factory=tuple)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0


class LLMClient(Protocol):
    """Provider-agnostic interface for chat completion with tool calling."""

    def complete(
        self,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolSpec],
    ) -> LLMResponse: ...


class OpenAICompatibleClient:
    """HTTP client for OpenAI-compatible chat/tool endpoints (Ollama, OpenAI, Gemini compat)."""

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None = None,
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        temperature: float = 0.0,
    ) -> None:
        self._endpoint = f"{base_url.rstrip('/')}/chat/completions"
        self._model = model
        self._api_key = api_key
        self._timeout = timeout_seconds
        self._max_retries = max_retries
        self._temperature = temperature

    def complete(
        self,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolSpec],
    ) -> LLMResponse:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        body: dict[str, Any] = {
            "model": self._model,
            "messages": [m.to_openai_dict() for m in messages],
            "temperature": self._temperature,
        }
        if tools:
            body["tools"] = [t.to_openai_tool() for t in tools]
            body["tool_choice"] = "auto"

        last_err: Exception | None = None
        for attempt in range(self._max_retries + 1):
            start = time.perf_counter()
            try:
                with httpx.Client(timeout=self._timeout) as client:
                    resp = client.post(self._endpoint, headers=headers, json=body)
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                if resp.status_code in {429, 500, 502, 503, 504}:
                    last_err = LLMClientError(
                        f"Transient LLM HTTP {resp.status_code}: {resp.text[:200]}"
                    )
                    if attempt < self._max_retries:
                        time.sleep(0.5 * (2**attempt))
                        continue
                    raise last_err
                if resp.status_code >= 400:
                    raise LLMClientError(f"LLM HTTP {resp.status_code}: {resp.text[:300]}")
                return self._parse_response(resp.json(), elapsed_ms)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_err = exc
                if attempt < self._max_retries:
                    time.sleep(0.5 * (2**attempt))
                    continue
                raise LLMClientError(f"LLM network failure: {exc}") from exc

        raise LLMClientError(f"LLM request failed after retries: {last_err}")

    def _parse_response(self, raw: dict[str, Any], elapsed_ms: float) -> LLMResponse:
        choices = raw.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMClientError("LLM response missing 'choices'")
        message = choices[0].get("message", {})
        content = message.get("content") or ""
        raw_calls = message.get("tool_calls") or []
        parsed_calls: list[ToolCall] = []

        for idx, rc in enumerate(raw_calls):
            fn = rc.get("function", {})
            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, str):
                try:
                    parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                except json.JSONDecodeError as exc:
                    raise LLMClientError(f"Malformed tool JSON arguments: {exc}") from exc
            elif isinstance(raw_args, dict):
                parsed_args = raw_args
            else:
                raise LLMClientError("Unsupported tool arguments type")
            if not isinstance(parsed_args, dict):
                raise LLMClientError("Tool arguments JSON must decode to an object")
            parsed_calls.append(
                ToolCall(
                    call_id=str(rc.get("id") or f"call_{idx}"),
                    name=str(fn.get("name", "")),
                    arguments=parsed_args,
                )
            )

        usage = raw.get("usage") or {}
        return LLMResponse(
            content=str(content),
            tool_calls=tuple(parsed_calls),
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            latency_ms=elapsed_ms,
        )


ScriptHandler = Callable[[Sequence[ChatMessage], Sequence[ToolSpec]], LLMResponse]


class ScriptedLLMClient:
    """Deterministic LLM double for repeatable CI tests and attack simulations."""

    def __init__(
        self,
        responses: Sequence[LLMResponse] | None = None,
        *,
        handler: ScriptHandler | None = None,
    ) -> None:
        if responses is None and handler is None:
            raise ValueError("Provide either responses or handler")
        self._responses = list(responses) if responses is not None else None
        self._handler = handler
        self._index = 0

    def complete(
        self,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolSpec],
    ) -> LLMResponse:
        if self._handler is not None:
            return self._handler(messages, tools)
        if self._responses is None:
            raise LLMClientError("ScriptedLLMClient has no responses configured")
        if self._index >= len(self._responses):
            raise LLMClientError("ScriptedLLMClient exhausted its scripted responses")
        resp = self._responses[self._index]
        self._index += 1
        return resp