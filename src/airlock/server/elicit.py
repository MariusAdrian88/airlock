"""Ask the person through the MCP client (elicitation), from a tool that runs in a worker thread.

The answer comes from the client's user, never from the agent: there is no tool parameter that
approves. ``registry.bind`` sets ``ELICITOR`` for the duration of one call when the request has an
MCP context; a client without the elicitation capability gives ``available() == False``.
"""

from __future__ import annotations

import contextvars
import logging
from typing import Any

import anyio.from_thread
from pydantic import BaseModel, Field

log = logging.getLogger("airlock")

MAX_TEXT = 700          # characters of one spec shown to the person
MAX_MESSAGE = 6000


class Approval(BaseModel):
    approve: bool = Field(description="Approve and publish these specs")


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

    def ask(self, message: str) -> bool:
        """True only when the user accepted with ``approve`` set. Any failure is a no."""
        try:
            res = anyio.from_thread.run(self.mcp_ctx.elicit, message, Approval)
        except Exception as e:  # noqa: BLE001  client refused, dropped or does not implement it
            log.warning("elicitation failed: %s", e)
            return False
        return getattr(res, "action", "") == "accept" and bool(getattr(getattr(res, "data", None), "approve", False))


ELICITOR: contextvars.ContextVar[Elicitor | None] = contextvars.ContextVar("airlock_elicitor", default=None)


def available() -> bool:
    e = ELICITOR.get()
    return e is not None and e.available()


def ask(message: str) -> bool:
    e = ELICITOR.get()
    return e is not None and e.available() and e.ask(message)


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
