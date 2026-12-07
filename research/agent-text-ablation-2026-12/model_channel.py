"""A minimal, scriptable model channel for the agent-text ablation.

The ablation needs to run the SAME model, with the SAME task, under three
different instruction conditions, and to record exactly what the model saw
and what it produced.  It cannot use the interactive CLI (that is not
scriptable, and it inherits whatever the operator's session had loaded), so
it talks to the Anthropic Messages API directly.

Three properties matter for the measurement to mean anything:

* the **request** is byte-identical between conditions except for the
  instruction block, so the only variable is the text under test;
* the **transcript** records the full system prompt, so a leak audit can
  check which files were actually opened rather than merely listed;
* the **credentials** are read from the environment and never written to
  disk, logged, or included in a transcript.

The channel is deliberately thin.  It returns the model's text and its token
usage; the scoring is done elsewhere, by the task pack's own evaluator.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

#: The default model for the ablation.  It is the same model the repository's
#: own sessions run on, so a score measured here transfers to the way the
#: repository is actually worked on.
DEFAULT_MODEL = "claude-fable-5-2"

#: The API version the Messages API is called with.
API_VERSION = "2023-06-01"

#: How long a single request may take.  A slow answer is a failed answer,
#: not a silent one: the caller is told which condition timed out.
DEFAULT_TIMEOUT = 300


class ModelError(RuntimeError):
    """A model call failed, timed out, or returned an unusable response."""


@dataclass
class ModelReply:
    """One model answer."""

    text: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    stop_reason: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    def as_dict(self) -> dict[str, object]:
        return {
            "text": self.text,
            "model": self.model,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "stop_reason": self.stop_reason,
            "error": self.error,
        }


def _endpoint() -> str:
    base = os.environ.get("ANTHROPIC_BASE_URL", "").strip()
    if not base:
        raise ModelError("ANTHROPIC_BASE_URL is not set")
    return base.rstrip("/") + "/v1/messages"


def _headers() -> dict[str, str]:
    key = os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")
    if not key:
        raise ModelError("neither ANTHROPIC_API_KEY nor ANTHROPIC_AUTH_TOKEN is set")
    return {
        "Content-Type": "application/json",
        "anthropic-version": API_VERSION,
        "x-api-key": key,
        "Authorization": "Bearer " + key,
    }


def call_model(
    system: str,
    prompt: str,
    *,
    model: str = DEFAULT_MODEL,
    max_tokens: int = 4096,
    timeout: int = DEFAULT_TIMEOUT,
    temperature: float | None = None,
) -> ModelReply:
    """Ask the model one question and return its answer.

    ``system`` is the instruction block under test.  It is passed as the
    system prompt, so it occupies the same place in the context window that
    the repository's own root instructions occupy -- which is the thing the
    ablation is measuring.
    """
    body: dict[str, object] = {
        "model": model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": [{"role": "user", "content": prompt}],
    }
    if temperature is not None:
        body["temperature"] = temperature
    request = urllib.request.Request(
        _endpoint(),
        data=json.dumps(body).encode("utf-8"),
        headers=_headers(),
        method="POST",
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")[:600]
        return ModelReply(text="", model=model, error=f"http {error.code}: {detail}")
    except Exception as error:  # network, timeout, malformed body
        return ModelReply(
            text="",
            model=model,
            error=f"{type(error).__name__}: {error} (after {time.monotonic() - started:.1f}s)",
        )

    blocks = payload.get("content") or []
    text = "".join(
        block.get("text", "") for block in blocks if block.get("type") == "text"
    )
    usage = payload.get("usage") or {}
    return ModelReply(
        text=text,
        model=payload.get("model", model),
        input_tokens=int(usage.get("input_tokens") or 0),
        output_tokens=int(usage.get("output_tokens") or 0),
        stop_reason=payload.get("stop_reason", "") or "",
    )


@dataclass
class Transcript:
    """One recorded run: the request, the answer, and what was opened."""

    condition: str
    task_id: str
    system_prompt: str
    prompt: str
    reply: ModelReply
    opened_files: tuple[str, ...] = ()
    notes: dict[str, object] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "condition": self.condition,
            "task_id": self.task_id,
            "system_prompt": self.system_prompt,
            "prompt": self.prompt,
            "reply": self.reply.as_dict(),
            "opened_files": list(self.opened_files),
            "notes": dict(self.notes),
        }

    def write(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.as_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return path
