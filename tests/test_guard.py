"""Clean-room follow-ups: the guard hook, the Codex profile, approval by elicitation."""

from __future__ import annotations

import json
from types import SimpleNamespace

import anyio
import anyio.to_thread
import pytest

from airlock import guard
from airlock import projects as P

from airlock.server import registry, roles
from test_tools import fill, make_ctx

CWD = r"D:\w\proj\clean"


def _run(tool, **inp):
    ev = json.dumps({"tool_name": tool, "cwd": CWD, "tool_input": inp})
    return guard.run(["D:/w/proj/dirty", "C:/data"], ["D:/w/proj/airlock-project.jsonc"], ev, True)


def test_guard_blocks_dirty_paths_and_allows_clean_ones():
    for cmd in (r"type D:\w\proj\dirty\a.txt", "cat /d/w/proj/DIRTY/a", "cat ../dirty/x",
                r"Get-Content ..\dirty\x", "cat ./s/../../dirty/x", "cat ../*/*",
                r"copy \\localhost\d$\w\proj\dirty\a .", r"type ..\airlock-project.jsonc"):
        assert _run("Bash", command=cmd) == 2, cmd
    assert _run("PowerShell", command=r"gc C:\data\logs\x") == 2
    assert _run("Read", file_path=r"D:\w\proj\dirty\a.bin") == 2
    assert _run("Grep", pattern="x", path=r"D:\w\proj") == 2
    for cmd in ("ls", "cat ../clean/specs/a.md", "python -c 1", "type D:/w/proj/clean/PROJECT.md"):
        assert _run("Bash", command=cmd) == 0, cmd
    assert _run("Read", file_path=r"D:\w\proj\clean\specs\a.md") == 0


def test_guard_fails_closed_on_bad_input():
    for bad in ("not json", "[]", "", json.dumps({"tool_name": "Bash"}), json.dumps({"tool_name": "Bash", "tool_input": "x"})):
        assert guard.run(["D:/w/proj/dirty"], [], bad) == 2, bad


def test_reinstall_replaces_the_guard_entry_and_keeps_user_entries(tmp_path):
    pp = P.project_paths(tmp_path / "projects", "demo", create=True)
    P.write_clean_deny_rules(pp)
    cj = pp.clean / ".claude" / "settings.json"
    cs = json.loads(cj.read_text("utf-8"))
    mine = {"matcher": "Bash", "hooks": [{"type": "command", "command": "mine"}]}
    old = cs["hooks"]["PreToolUse"][0]
    old["hooks"][0]["command"] = "C:/gone/python.exe"            # a reinstall moved the interpreter
    cs["hooks"]["PreToolUse"] = [mine, old]
    cj.write_text(json.dumps(cs))
    assert not P.deny_rules_current(pp)
    P.write_clean_deny_rules(pp)
    pre = json.loads(cj.read_text("utf-8"))["hooks"]["PreToolUse"]
    assert len(pre) == 2 and pre[0] == mine and pre[1]["hooks"][0]["command"] != "C:/gone/python.exe"
    assert P.deny_rules_current(pp)


def test_clean_settings_get_the_hook_and_keep_user_entries(tmp_path):
    pp = P.project_paths(tmp_path / "projects", "demo", create=True)
    cj = pp.clean / ".claude" / "settings.json"
    cj.parent.mkdir(parents=True)
    mine = {"matcher": "Bash", "hooks": [{"type": "command", "command": "mine"}]}
    cj.write_text(json.dumps({"hooks": {"PreToolUse": [mine]}, "permissions": {"deny": ["Read(x)"]}}))
    P.write_clean_deny_rules(pp)
    P.write_clean_deny_rules(pp)                              # idempotent
    cs = json.loads(cj.read_text("utf-8"))
    pre = cs["hooks"]["PreToolUse"]
    assert pre[0] == mine and len(pre) == 2 and cs["permissions"]["deny"][0] == "Read(x)"
    h = pre[1]["hooks"][0]
    assert pre[1]["matcher"].split("|")[:2] == ["Bash", "PowerShell"] and h["type"] == "command"
    assert h["args"][:3] == ["-m", "airlock", "guard"] and "--deny-dir" in h["args"] and "--deny-file" in h["args"]
    assert P.deny_rules_current(pp)


def test_codex_profile_has_the_documented_shape(tmp_path):
    import tomllib
    pp = P.project_paths(tmp_path / "projects", "demo", create=True)
    P.write_clean_deny_rules(pp, deny_dirs=[tmp_path / "data"], deny_files=[tmp_path / "cfg.jsonc"])
    t = tomllib.loads((pp.clean / ".codex" / "config.toml").read_text("utf-8"))
    assert t["default_permissions"] == "airlock-clean"
    fs = t["permissions"]["airlock-clean"]["filesystem"]
    assert fs[":root"] == "read" and fs[":workspace_roots"] == {".": "write"}
    denied = {k for k, v in fs.items() if v == "deny"}
    assert str(pp.dirty.resolve()).replace("\\", "/") in denied and len(denied) == 4
    assert all(not k.startswith(":") or k in (":root", ":workspace_roots") for k in fs)


@pytest.fixture
def dctx(tmp_path):
    registry.load_tool_modules()
    c = make_ctx(tmp_path)
    fill(c)
    c.session = roles.SessionState(roles.DIRTY, c.indexer.paths("proj"))
    return c


# -- approval through the client (elicitation) ------------------------------------------

class FakeMcp:
    def __init__(self, action="accept", approve=True, supported=True):
        caps = SimpleNamespace(elicitation=SimpleNamespace(form=SimpleNamespace())) if supported else \
            SimpleNamespace(elicitation=None)
        self.session = SimpleNamespace(client_capabilities=caps)
        self.action, self.approve, self.messages = action, approve, []

    async def elicit(self, message, schema):
        self.messages.append(message)
        return SimpleNamespace(action=self.action, data=schema(approve=self.approve))


def _with(mcp, fn):
    from airlock.server import elicit

    async def go():
        elicit.ELICITOR.set(elicit.Elicitor(mcp))
        return await anyio.to_thread.run_sync(fn)
    return anyio.run(go)


def test_elicitation_accept_approves_and_decline_keeps_needs_approval(dctx):
    from airlock.server import registry
    from airlock.server import specs as sp
    dctx.config.defaults["require_spec_review"] = True

    def write(topic):
        return registry.call(dctx, "spec_write", topic=topic, title="T", sources="observation",
                             body="The header starts with a length field.\n", status="final")

    ok = FakeMcp()
    assert _with(ok, lambda: write("fmt/a")).startswith("spec ")
    assert "fmt/a" in ok.messages[0] and "length field" in ok.messages[0] and "provenance" not in ok.messages[0].lower()
    st = dctx.indexer.store("proj")
    assert sp.get_spec(st, "fmt/a")["status"] == "final"
    assert st.db.execute("SELECT COUNT(*) FROM audit WHERE tool='spec_approve' AND profile='person'").fetchone()[0] == 1
    assert _with(FakeMcp(), lambda: registry.call(dctx, "spec_export")).startswith("published 1 specs")
    for fake in (FakeMcp("decline"), FakeMcp(approve=False), FakeMcp(supported=False)):
        assert _with(fake, lambda: write("fmt/b")).startswith("error needs_approval:")
    assert sp.get_spec(st, "fmt/b") is None
    assert write("fmt/c").startswith("error needs_approval:")        # no elicitor at all


def test_elicitation_on_export_approves_reviewed_specs(dctx):
    from airlock.server import registry
    from airlock.server import specs as sp
    dctx.config.defaults["require_spec_review"] = True
    registry.call(dctx, "spec_write", topic="fmt/r", title="T", sources="observation",
                  body="A record is 16 bytes.\n", status="reviewed")
    assert _with(FakeMcp("decline"), lambda: registry.call(dctx, "spec_export")).startswith("error needs_approval:")
    assert sp.get_spec(dctx.indexer.store("proj"), "fmt/r")["status"] == "reviewed"
    assert _with(FakeMcp(), lambda: registry.call(dctx, "spec_export")).startswith("published 1 specs")
    assert sp.get_spec(dctx.indexer.store("proj"), "fmt/r")["status"] == "final"


def test_export_approval_excludes_specs_written_during_elicitation(dctx):
    from airlock.server import registry
    from airlock.server import specs as sp

    st = dctx.indexer.store("proj")
    pp = dctx.indexer.paths("proj")
    dctx.config.defaults["require_spec_review"] = True
    for topic in ("fmt/changed", "fmt/unchanged"):
        sp.write_spec(st, roles.DIRTY, topic, "Header", "Original version.", "reviewed", [])

    class EditingMcp(FakeMcp):
        async def elicit(self, message, schema):
            from airlock.index.store import Store

            with Store(pp.index_db) as other:
                sp.write_spec(other, roles.DIRTY, "fmt/changed", "Header", "A change.", "reviewed", [])
                sp.write_spec(other, roles.DIRTY, "fmt/new", "Header", "A new page.", "final", [])
            return await super().elicit(message, schema)

    fake = EditingMcp()
    assert _with(fake, lambda: registry.call(dctx, "spec_export")).startswith("published 1 specs")
    assert [e["topic"] for e in sp.published(pp)] == ["fmt/unchanged"]
    assert sp.get_spec(st, "fmt/changed")["status"] == "reviewed"
    assert sp.get_spec(st, "fmt/changed", version=1)["status"] == "reviewed"


def test_published_spec_keeps_approval_when_audit_summary_write_fails(dctx, monkeypatch):
    from airlock.server import specs as sp

    st = dctx.indexer.store("proj")
    pp = dctx.indexer.paths("proj")
    dctx.config.defaults["require_spec_review"] = True
    sp.write_spec(st, roles.DIRTY, "fmt/reviewed", "Header", "A reviewed page.", "reviewed", [])
    atomic = sp._atomic

    def fail_summary(path, text):
        if path.name == "audit-summary.md":
            raise OSError("cannot write audit summary")
        atomic(path, text)

    monkeypatch.setattr(sp, "_atomic", fail_summary)
    with pytest.raises(OSError, match="cannot write audit summary"):
        _with(FakeMcp(), lambda: registry.call(dctx, "spec_export"))
    assert [e["topic"] for e in sp.published(pp)] == ["fmt/reviewed"]
    assert sp.get_spec(st, "fmt/reviewed")["status"] == "final"
    assert st.db.execute("SELECT detail FROM audit WHERE tool='spec_approve'").fetchone()[0] == "fmt/reviewed v1"


def test_review_mode_withdraws_without_approval(dctx):
    from airlock.server import registry
    from airlock.server import specs as sp

    st = dctx.indexer.store("proj")
    pp = dctx.indexer.paths("proj")
    sp.write_spec(st, roles.DIRTY, "fmt/withdraw", "Header", "Original version.", "final", [])
    registry.call(dctx, "spec_export")
    sp.write_spec(st, roles.DIRTY, "fmt/withdraw", "Header", "Reworking the page.", "draft", [])
    dctx.config.defaults["require_spec_review"] = True
    assert "1 withdrawn" in registry.call(dctx, "spec_export")
    assert sp.published(pp) == []
    assert not (pp.specs / "fmt/withdraw.md").exists()


def test_cli_approval_withdraws_when_no_reviewed_specs_remain(dctx, monkeypatch, capsys):
    from airlock import config
    from airlock.cli import main
    from airlock.server import specs as sp

    st = dctx.indexer.store("proj")
    pp = dctx.indexer.paths("proj")
    sp.write_spec(st, roles.DIRTY, "fmt/withdraw", "Header", "Original version.", "final", [])
    registry.call(dctx, "spec_export")
    sp.write_spec(st, roles.DIRTY, "fmt/withdraw", "Header", "Reworking the page.", "draft", [])
    dctx.config.defaults["require_spec_review"] = True
    monkeypatch.setattr(config, "load_config", lambda *_: dctx.config)
    assert main(["spec-approve", pp.name]) == 0
    assert (pp.specs / "fmt/withdraw.md").is_file()
    assert main(["spec-approve", pp.name, "--yes"]) == 0
    assert "1 withdrawn" in capsys.readouterr().out
    assert sp.published(pp) == []


# -- the same approval through the real SDK client, both protocol eras --------------------

def _sdk_run(dctx, mode, answer, calls):
    """Run ``calls`` ([(tool, args)]) against a real MCPServer with the SDK in-memory client."""
    from mcp.client import Client
    from mcp.server.mcpserver import MCPServer
    from mcp_types import ElicitResult

    server = MCPServer(name="t")
    for n in ("spec_write", "spec_export"):
        server.add_tool(registry.bind(registry.IMPLEMENTED[n], dctx), name=n, structured_output=False)
    asked, out = [], []

    async def cb(context, params):
        asked.append(params.message)
        return answer(params)

    async def go():
        global SDK_VERSION
        async with Client(server, mode=mode, elicitation_callback=cb) as c:
            SDK_VERSION = c.protocol_version
            for tool, args in calls:
                r = await c.call_tool(tool, args)
                out.append("\n".join(x.text for x in r.content if hasattr(x, "text")))
    anyio.run(go)
    return out, asked


_ACCEPT = lambda p: __import__("mcp_types").ElicitResult(action="accept", content={"approve": True})  # noqa: E731
_NO = {"decline": lambda p: __import__("mcp_types").ElicitResult(action="decline"),
       "cancel": lambda p: __import__("mcp_types").ElicitResult(action="cancel"),
       "false": lambda p: __import__("mcp_types").ElicitResult(action="accept", content={"approve": False}),
       "bad": lambda p: __import__("mcp_types").ElicitResult(action="accept", content={"approve": "maybe"})}


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_sdk_client_elicitation_both_eras(dctx, mode):
    from airlock.server import specs as sp
    dctx.config.defaults["require_spec_review"] = True
    st = dctx.indexer.store("proj")

    def w(topic):
        return ("spec_write", {"topic": topic, "title": "T", "sources": "observation", "status": "final",
                               "body": "The header starts with a length field.\n"})
    out, asked = _sdk_run(dctx, mode, _ACCEPT, [w("fmt/a")])
    assert (SDK_VERSION >= "2026-07-28") == (mode == "auto"), SDK_VERSION
    assert out[0].startswith("spec ") and len(asked) == 1       # asked once per call
    assert sp.get_spec(st, "fmt/a")["status"] == "final"
    for name, ans in _NO.items():
        out, asked = _sdk_run(dctx, mode, ans, [w(f"fmt/{name}")])
        assert out[0].startswith("error needs_approval:"), name
        assert sp.get_spec(st, f"fmt/{name}") is None
    out, _ = _sdk_run(dctx, mode, _ACCEPT, [("spec_export", {})])
    assert out[0].startswith("published 1 specs")


def test_modern_answer_is_bound_to_the_question(dctx):
    """An answer under another question's key, or with a foreign request_state, does not approve."""
    from mcp_types import ElicitResult
    from airlock.server import elicit
    ctx = SimpleNamespace(
        protocol_version="2026-07-28", session=SimpleNamespace(client_capabilities=SimpleNamespace(
            elicitation=SimpleNamespace(form=SimpleNamespace()))), input_responses=None, request_state=None)
    e = elicit.Elicitor(ctx)
    with pytest.raises(elicit.InputNeeded) as first:
        e.ask("msg", ["body one"])
    key, state = next(iter(first.value.result.input_requests)), first.value.result.request_state
    assert "body one" not in state and key.endswith(state)
    yes = ElicitResult(action="accept", content={"approve": True})
    ctx.input_responses, ctx.request_state = {key: yes}, state
    assert e.ask("msg", ["body one"]) is True
    with pytest.raises(elicit.InputNeeded):                     # same text, different body: asked again
        e.ask("msg", ["body two"])
    ctx.request_state = "forged"
    with pytest.raises(elicit.InputNeeded):
        e.ask("msg", ["body one"])
