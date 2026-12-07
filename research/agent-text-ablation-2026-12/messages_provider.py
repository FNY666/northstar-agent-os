"""A Provider adapter for the Anthropic Messages API, over plain HTTP.

The runtime's own providers need an SDK (``anthropic`` or ``openai``), and
neither is installed on this host.  The ablation needs the runtime's REAL
agent loop -- the one that enforces the permission gate, writes the session
transcript, and records which files were opened -- not a re-implementation
of it.  So this module supplies the missing transport and nothing else:
it speaks the Messages API with the standard library and hands the runtime
the same :class:`Generation` shape every other provider returns.

What this module deliberately does NOT do:

* it does not retry.  The runtime owns the retry budget
  (``provider_retry.py``); a second loop here would multiply the request
  count past what any policy approved.
* it does not stream.  The runtime's streaming fidelity check treats a
  provider that advertises ``streams = True`` and then delivers nothing as
  a broken promise, so this provider honestly reports ``streams = False``.
* it does not record anything about the model beyond what the API returned.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from providers.base import (
    Generation,
    GenerationRequest,
    Provider,
    ProviderError,
    TextBlock,
    ThinkingBlock,
    ToolUseBlock,
    Usage,
)

#: The Messages API version this adapter speaks.
API_VERSION = "2023-06-01"

#: The default model.  It is the model the repository's own sessions run on.
DEFAULT_MODEL = "claude-fable-5-2"


class MessagesApiProvider(Provider):
    """The Anthropic Messages API, spoken directly."""

    name = "anthropic-messages"
    #: The Messages API is not streamed here, and the runtime checks this
    #: claim: advertising streaming without delivering chunks is a broken
    #: promise the runtime is entitled to catch.
    streams = False

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        api_key: str | None = None,
        base_url: str | None = None,
        max_tokens: int = 8192,
        timeout: float = 600.0,
        thinking_budget: int = 0,
    ) -> None:
        self.model = model
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.thinking_budget = thinking_budget
        key = api_key or os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")
        if not key:
            raise ProviderError(
                "no API key: set ANTHROPIC_API_KEY, or pass api_key="
            )
        self._api_key = key
        base = (base_url or os.environ.get("ANTHROPIC_BASE_URL") or "").strip()
        if not base:
            raise ProviderError("no base URL: set ANTHROPIC_BASE_URL, or pass base_url=")
        self._endpoint = base.rstrip("/") + "/v1/messages"

    # -- the wire ------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "anthropic-version": API_VERSION,
            "x-api-key": self._api_key,
            "Authorization": "Bearer " + self._api_key,
        }

    def _body(self, request: GenerationRequest) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": request.model or self.model,
            "max_tokens": request.max_tokens or self.max_tokens,
            "system": request.system,
            "messages": list(request.messages),
        }
        if request.tools:
            body["tools"] = list(request.tools)
        if request.stop_sequences:
            body["stop_sequences"] = list(request.stop_sequences)
        if self.thinking_budget:
            body["thinking"] = {"type": "enabled", "budget_tokens": self.thinking_budget}
        return body

    # -- the provider contract ----------------------------------------------

    def generate(self, request: GenerationRequest) -> Generation:
        payload = json.dumps(self._body(request)).encode("utf-8")
        http_request = urllib.request.Request(
            self._endpoint,
            data=payload,
            headers=self._headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(http_request, timeout=self.timeout) as response:
                document = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:800]
            raise ProviderError(f"messages API returned {error.code}: {detail}") from error
        except Exception as error:  # network, timeout, malformed body
            raise ProviderError(f"messages API call failed: {type(error).__name__}: {error}") from error

        blocks: list[Any] = []
        for block in document.get("content") or []:
            kind = block.get("type")
            if kind == "text":
                blocks.append(TextBlock(text=str(block.get("text", ""))))
            elif kind == "thinking":
                blocks.append(
                    ThinkingBlock(
                        text=str(block.get("thinking", "")),
                        signature=str(block.get("signature", "")),
                    )
                )
            elif kind == "tool_use":
                raw = block.get("input")
                blocks.append(
                    ToolUseBlock(
                        id=str(block.get("id", "")),
                        name=str(block.get("name", "")),
                        input=dict(raw) if isinstance(raw, dict) else {"value": raw},
                    )
                )

        usage = document.get("usage") or {}
        return Generation(
            content=tuple(blocks),
            usage=Usage(
                input_tokens=int(usage.get("input_tokens") or 0),
                output_tokens=int(usage.get("output_tokens") or 0),
            ),
            stop_reason=str(document.get("stop_reason") or "end_turn"),
            model=str(document.get("model") or self.model),
        )
