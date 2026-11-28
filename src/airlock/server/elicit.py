"""Ask the person through the MCP client (elicitation), from a tool that runs in a worker thread.

The answer comes from the client's user, never from the agent: there is no tool parameter that
approves. ``registry.bind`` sets ``ELICITOR`` for the duration of one call when the request has an
MCP context; a client without the elicitation capability gives ``available() == False``.

Two eras. Up to protocol 2025-11-25 the server sends ``elicitation/create`` mid-call (``ctx.elicit``).
From 2026-07-28 server-initiated requests are forbidden: the tool returns an ``InputRequiredResult``
(one form request, keyed by a digest of the question) and the client re-calls the tool with
``input_responses``. The tool runs again from the top, recomputes the same question and accepts the
answer only under the digest of that exact question (``request_state`` repeats it and carries no
spec text), so a client cannot approve something other than what was shown. Nothing is written
before ``ask`` returns, so the re-run is safe.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import logging
from typing import Any

import anyio.from_thread
from mcp.server.elicitation import render_elicitation_schema
from mcp_types import ElicitRequest, ElicitRequestFormParams, ElicitResult, InputRequiredResult
from mcp_types.version import is_version_at_least
from pydantic import BaseModel, Field

log = logging.getLogger("airlock")

MAX_TEXT = 700          # characters of one spec shown to the person
MAX_MESSAGE = 6000


class Approval(BaseModel):
    approve: bool = Field(description="Approve and publish these specs")


class InputNeeded(Exception):
    """Raised by ``ask`` in the 2026-07-28 era; ``registry.bind`` returns ``result`` to the client."""

    def __init__(self, result: InputRequiredResult) -> None:
        super().__init__("input required")
        self.result = result


class Elicitor:
    """Wraps the SDK ``Context`` of one tool call (needs ``.session`` and ``async .elicit``)."""

    def __init__(self, mcp_ctx: Any) -> None:
        self.mcp_ctx = mcp_ctx

    def available(self) -> bool:
        try:
            caps = self.mcp_ctx.session.client_capabilities
        except Exception:  # noqa: BLE001  no session (direct call): not supported
            return False
        return caps is not None and getattr(caps, "elicitation", None) is not None

    def modern(self) -> bool:
        v = getattr(self.mcp_ctx, "protocol_version", None)
        return isinstance(v, str) and is_version_at_least(v, "2026-07-28")

    def roots(self, timeout: float = 2.0) -> list[str]:
        """URIs of the client's MCP roots; any failure (no capability, 2026-07-28 era, timeout) is none."""
        if self.modern():
            return []
        try:
            caps = self.mcp_ctx.session.client_capabilities
            if caps is None or getattr(caps, "roots", None) is None:
                return []

            async def fetch() -> list[str]:
                with anyio.fail_after(timeout):
                    res = await self.mcp_ctx.session.list_roots()
                return [str(r.uri) for r in res.roots]

            return anyio.from_thread.run(fetch)
        except Exception as e:  # noqa: BLE001  no roots is a normal answer
            log.info("roots not available: %s", e)
            return []

    def ask(self, message: str, bind: Any = None) -> bool:
        """True only when the user accepted with ``approve`` set. Any failure is a no.

        ``bind`` is everything the answer must cover beyond the shown text (full spec bodies);
        in the modern era the call ends with ``InputNeeded`` until the client answers it."""
        if self.modern():
            return self._ask_modern(message, bind)
        try:
            res = anyio.from_thread.run(self.mcp_ctx.elicit, message, Approval)
        except Exception as e:  # noqa: BLE001  client refused, dropped or does not implement it
            log.warning("elicitation failed: %s", e)
            return False
        return getattr(res, "action", "") == "accept" and bool(getattr(getattr(res, "data", None), "approve", False))


    def _ask_modern(self, message: str, bind: Any) -> bool:
        raw = json.dumps([message, bind], sort_keys=True, default=str, ensure_ascii=False)
        digest = hashlib.sha256(raw.encode()).hexdigest()[:32]
        key = f"approve-{digest}"
        answer = (getattr(self.mcp_ctx, "input_responses", None) or {}).get(key)
        if answer is None or getattr(self.mcp_ctx, "request_state", None) != digest:
            schema = render_elicitation_schema(Approval)
            req = ElicitRequest(params=ElicitRequestFormParams(message=message, requested_schema=schema))
            raise InputNeeded(InputRequiredResult(input_requests={key: req}, request_state=digest))
        if not isinstance(answer, ElicitResult) or answer.action != "accept":
            return False
        try:
            return Approval.model_validate(answer.content or {}).approve
        except Exception:  # noqa: BLE001  bad content is a no
            return False


ELICITOR: contextvars.ContextVar[Elicitor | None] = contextvars.ContextVar("airlock_elicitor", default=None)


def available() -> bool:
    e = ELICITOR.get()
    return e is not None and e.available()


def client_roots(timeout: float = 2.0) -> list[str]:
    e = ELICITOR.get()
    return e.roots(timeout) if e is not None else []


def ask(message: str, bind: Any = None) -> bool:
    e = ELICITOR.get()
    return e is not None and e.available() and e.ask(message, bind)


def spec_message(project: str, specs: list[dict], what: str) -> str:
    """Prompt text: topic, title and the spec text (clean content only; no provenance, no ids)."""
    parts = [f"Project {project}: {what}"]
    for s in specs:
        body = " ".join(str(s["body"]).split())
        if len(body) > MAX_TEXT:
            body = body[:MAX_TEXT] + f"... ({len(str(s['body']))} characters)"
        ver = f" v{s['version']}" if s["version"] else ""
        parts.append(f"{s['topic']}{ver} | {s['title']}\n{body}")
    text = "\n\n".join(parts)
    return text if len(text) <= MAX_MESSAGE else text[:MAX_MESSAGE] + "\n... (more specs not shown)"
