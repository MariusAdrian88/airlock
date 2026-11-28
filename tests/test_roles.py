"""Session roles, tool gating, project_create, manifest and deny rules (no Ghidra)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import anyio
import pytest

from airlock import projects as P
from airlock.config.loader import deep_merge, default_config_text, parse_jsonc, resolve
from airlock.server import roles
from airlock.server.app import build_server
from airlock.server.scan import ScanOption, ScannedFile, ScanResult
from airlock.server.tools import project_create as pc
from test_tools import make_ctx


def _cfg(tmp_path, profile="dirty"):
    merged = deep_merge(parse_jsonc(default_config_text()),
                        {"ghidra_dir": str(tmp_path / "g"), "index_dir": str(tmp_path / "d"),
                         "projects_root": str(tmp_path / "projects")})
    return resolve(merged, profile, None)


def make_project(root: Path, name="demo") -> P.ProjectPaths:
    return P.project_paths(root, name, create=True)


# -- config / layout / manifest ------------------------------------------------

def test_projects_root_config(tmp_path):
    assert _cfg(tmp_path).projects_root == tmp_path / "projects"
    merged = deep_merge(parse_jsonc(default_config_text()), {"ghidra_dir": "x"})
    assert resolve(merged, "dirty", None).projects_root.name == "airlock-projects"
    with pytest.raises(Exception, match="absolute"):
        resolve(deep_merge(merged, {"projects_root": "rel/dir"}), "dirty", None)


def test_manifest_round_trip(tmp_path):
    f = tmp_path / "m" / P.MANIFEST_NAME
    data = {"name": "x", "files": [{"path": "a b.exe", "sha256": "ab"}]}
    P.write_manifest(f, data)
    assert f.read_text("utf-8").startswith("//")
    assert P.read_manifest(f) == data


# -- gating and session tools ---------------------------------------------------------

def _call(server, name, args=None):
    async def go():
        return (await server.call_tool(name, args or {})).content[0].text
    return anyio.run(go)


def _server(tmp_path, profile="dirty", explicit=False):
    pp = make_project(tmp_path / "projects")
    man = P.read_manifest(pp.manifest)
    man.update({"source": {"root_exe": "app.exe"}, "files": [
        {"path": "app.exe", "kind": "pe", "state": "ready"},
        {"path": "a.dll", "kind": "pe", "state": "queued"},
        {"path": "d.bin", "kind": "data", "state": "queued"}]})
    P.write_manifest(pp.manifest, man)
    (pp.specs / "one.md").write_text("x")
    server, ctx = build_server(_cfg(tmp_path, profile), profile_explicit=explicit)
    return server, ctx, pp


@pytest.mark.parametrize("tool", ["open_binary", "function", "index_status", "spec_write"])
def test_unbound_blocks_other_tools(tool):
    assert roles.gate(roles.SessionState(), tool).startswith("error unbound:")


@pytest.mark.parametrize("tool", ["projects", "project_open", "project_create", "program_scan",
                                  "project_info"])
def test_unbound_allows(tool):
    assert roles.gate(roles.SessionState(), tool) is None


def test_clean_gate(tmp_path):
    s = roles.SessionState(roles.CLEAN, make_project(tmp_path))
    for t in ("spec_read", "spec_list", "spec_export", "projects", "project_info"):
        assert roles.gate(s, t) is None
    for t in ("function", "program_scan", "spec_write"):
        assert roles.gate(s, t).startswith("error wrong_role:")
    for t in ("project_open", "project_create"):
        assert roles.gate(s, t).startswith("error role_locked:")


def test_dirty_gate(tmp_path):
    s = roles.SessionState(roles.DIRTY, make_project(tmp_path))
    assert roles.gate(s, "function") is None and roles.gate(s, "program_scan") is None
    for t in ("project_open", "project_create"):
        assert roles.gate(s, t).startswith("error role_locked:")


def test_new_session_is_unbound(tmp_path):
    server, ctx, pp = _server(tmp_path)
    assert ctx.session.role == "unbound"
    assert _call(server, "function", {"query": "x"}).startswith("error unbound:")
    assert not pp.index_db.exists()


def test_projects_lists_full_when_not_clean(tmp_path):
    server, ctx, pp = _server(tmp_path)
    assert _call(server, "projects") == "demo | specs 1"      # unbound: redacted (clean audit, finding 3)
    ctx.session = roles.SessionState(roles.DIRTY, pp)
    assert _call(server, "projects") == (
        f"demo | root app.exe | binaries 1 ready/1 queued | specs 1 | {pp.root}")


def test_project_open_dirty_then_locked(tmp_path):
    server, ctx, pp = _server(tmp_path)
    out = _call(server, "project_open", {"name": "demo", "role": "dirty"})
    assert out.splitlines()[0] == (
        f"session dirty for demo: write notes and scratch files only under {pp.dirty}")
    assert out.splitlines()[1] == "binaries: 1 ready, 1 queued"
    assert ctx.session.role == "dirty" and ctx.indexer.current == "demo"
    locked = ("error role_locked: this session is already dirty for demo; "
              "other work needs a new session.")
    assert _call(server, "project_open", {"name": "demo", "role": "clean"}) == locked
    assert _call(server, "project_open", {"name": "nope", "role": "dirty"}) == locked
    assert _call(server, "project_create", {"path": str(tmp_path), "name": "z"}) == locked
    assert ctx.session.role == "dirty"


def test_project_open_clean_and_redaction(tmp_path):
    server, ctx, pp = _server(tmp_path)
    out = _call(server, "project_open", {"name": "demo", "role": "clean"})
    assert out.splitlines()[0] == (f"session clean for demo: write the implementation under {pp.clean}; "
                                   f"Specs: 1 published in {pp.specs}")
    assert "# demo (clean map)" in out and "one" in out and "app.exe" not in out
    assert _call(server, "projects") == "demo | specs 1"
    info = _call(server, "project_info")
    assert "role clean | project demo" in info
    for leak in (str(tmp_path), "app.exe", "ghidra", "jdk", "config"):
        assert leak not in info
    assert "function" not in info.replace("spec_read", "")
    assert _call(server, "function", {"query": "x"}).startswith("error wrong_role:")
    assert _call(server, "project_open", {"name": "demo", "role": "dirty"}).startswith(
        "error role_locked:")


def test_clean_tools_show_no_dirty_path(tmp_path):
    server, ctx, pp = _server(tmp_path)
    (pp.dirty / "notes.txt").write_text("secret")
    pp.specs.joinpath("specs.json").write_text(
        '{"specs":[{"topic":"one","title":"One","version":1,"status":"final","file":"one.md"}]}')
    pp.specs.joinpath("one.md").write_text("---\ntopic: one\n---\nbody text\n")
    leaks = [str(pp.dirty), str(pp.dirty).replace("\\", "/"), "dirty\\", "dirty/", "app.exe", "a.dll"]
    outs = [_call(server, "project_open", {"name": "demo", "role": "clean"}), _call(server, "projects"),
            _call(server, "project_info"), _call(server, "spec_list"), _call(server, "spec_read", {"topic": "one"}),
            _call(server, "spec_read", {"topic": "nope"}), _call(server, "spec_read"),
            _call(server, "spec_export")]
    for out in outs:
        for leak in leaks:
            assert leak not in out, (leak, out)
    assert str(pp.clean) in outs[0]


def test_clean_map_scrubs_the_dirty_path(tmp_path):
    from airlock.server import projectmap
    _, _, pp = _server(tmp_path)
    text = f"notes live in {pp.dirty}\\x and {str(pp.dirty).replace(chr(92), '/')}/y"
    out = projectmap.scrub_dirty_path(text, pp)
    assert "dirty" not in out.replace("[path removed]", "") and "[path removed]" in out


def test_project_open_errors(tmp_path):
    server, ctx, _ = _server(tmp_path)
    assert _call(server, "project_open", {"name": "nope", "role": "dirty"}).startswith(
        "error not_found: no project 'nope' (have: demo")
    assert _call(server, "project_open", {"name": "demo", "role": "x"}).startswith("error bad_role:")
    assert ctx.session.role == "unbound"  # failures do not bind
    assert _call(server, "project_open", {"name": "DEMO", "role": "Dirty"}).startswith("session dirty")


def test_profile_mismatch(tmp_path):
    server, ctx, _ = _server(tmp_path, "clean", explicit=True)
    assert _call(server, "project_open", {"name": "demo", "role": "dirty"}) == (
        "error wrong_role: this server was started with --profile clean.")
    assert ctx.session.role == "unbound"
    assert _call(server, "projects") == "demo | specs 1"  # clean profile redacts when unbound too
    assert _call(server, "project_open", {"name": "demo", "role": "clean"}).startswith("session clean")
    server, ctx, _ = _server(tmp_path / "b", "dirty", explicit=True)
    assert _call(server, "project_open", {"name": "demo", "role": "dirty"}).startswith("session dirty")
    server, ctx, _ = _server(tmp_path / "c", "dirty")  # not explicit: no restriction
    assert _call(server, "project_open", {"name": "demo", "role": "clean"}).startswith("session clean")


def test_clean_profile_lists_session_tools_only(tmp_path):
    server, _ = build_server(_cfg(tmp_path, "clean"))
    names = {t.name for t in anyio.run(server.list_tools)}
    assert names == {"projects", "project_open", "project_info", "spec_read", "spec_list",
                     "spec_export"}


# -- project_create ------------------------------------------------------------------

def _sf(rel, group, kind="pe", code=1 << 20, dll=False):
    pe = kind == "pe"
    return ScannedFile(rel, kind, group, 2 << 20 if pe else 10, code if pe else 0,
                       32 if pe else None, dll, False, False, None, None, (), 0)


@pytest.fixture
def fake_scan(tmp_path, monkeypatch):
    src = tmp_path / "prog"
    (src / "plug").mkdir(parents=True)
    for rel, body in {"app.exe": b"A" * 100, "core.dll": b"B" * 100, "plug/p1.dll": b"C" * 100,
                      "data.bin": b"D" * 10}.items():
        (src / rel).write_bytes(body)
    app, core = _sf("app.exe", "core"), _sf("core.dll", "core", dll=True)
    plug, data = _sf("plug/p1.dll", "own_plugin", dll=True), _sf("data.bin", "data", kind="data")
    a = ScanOption("A", "Core", ("core",), (app, core), 2 << 20, 160.0)
    b = ScanOption("B", "Core + own plugins", ("core", "own_plugin"), (app, core, plug),
                   3 << 20, 240.0)
    res = ScanResult(src, "app.exe", "largest executable", (app, core, plug, data), (), (),
                     (a, b), "B")
    monkeypatch.setattr(pc, "scan_program", lambda path, root_exe=None, s_per_code_mb=120.0, overhead_s=20.0: res)
    monkeypatch.setattr(pc, "render_scan", lambda r: ["SCANTABLE"])
    return src


def test_project_create_need_name(tmp_path, fake_scan):
    ctx = make_ctx(tmp_path)
    out = pc.project_create(ctx, str(fake_scan))
    assert out == "error need_name: the project name comes from the user."


def test_project_create_table_then_create_then_exists(tmp_path, fake_scan):
    ctx = make_ctx(tmp_path)
    out = pc.project_create(ctx, str(fake_scan), name="My Prog")
    assert out.splitlines()[0] == "SCANTABLE"
    assert "option=A..B picks the files (recommended B)" in out
    assert not (tmp_path / "projects" / "My_Prog").exists()

    out = pc.project_create(ctx, str(fake_scan), name="My Prog", option="b", remove="core.dll",
                            add="data.bin")
    root = tmp_path / "projects" / "My_Prog"
    assert out.splitlines()[-2] == (
        f"session dirty for My_Prog: write notes and scratch files only under {root / 'dirty'}")
    assert ctx.session.role == "dirty" and ctx.session.project.name == "My_Prog"
    assert "session bound dirty by project_create" in out
    assert "Open the MCP client" not in out
    man = P.read_manifest(root / P.MANIFEST_NAME)
    assert man["selected_option"] == "B" and man["source"]["root_exe"] == "app.exe"
    paths = {f["path"]: f for f in man["files"]}
    assert set(paths) == {"app.exe", "plug/p1.dll", "data.bin"}
    assert paths["plug/p1.dll"]["group"] == "own_plugin" and len(paths["app.exe"]["sha256"]) == 64
    assert paths["plug/p1.dll"]["state"] == "error"  # every PE is enqueued; the fake file is no PE
    assert paths["app.exe"]["state"] == "error"  # fake file is not a PE: indexer refuses it
    for f in man["files"]:
        assert (root / "dirty" / ".airlock" / "artifacts" / f["sha256"]).is_file()
    assert (root / "clean" / "specs").is_dir()
    assert pc.project_create(ctx, str(fake_scan), name="my prog!", option="A").startswith("error exists:")
    assert pc.project_create(ctx, str(fake_scan), name="q", option="Z").startswith("error bad_option:")
    assert pc.project_create(ctx, str(fake_scan), name="q", option="A",
                             add="nope.dll").startswith("error bad_file:")


def test_project_create_can_retry_after_artifact_copy_fails(tmp_path, fake_scan):
    ctx = make_ctx(tmp_path)
    core = fake_scan / "core.dll"
    core.unlink()  # the file disappeared after the scan
    out = pc.project_create(ctx, str(fake_scan), name="Retry", option="A")
    assert out.startswith("error ") and "core.dll" in out
    core.write_bytes(b"B" * 100)
    assert pc.project_create(ctx, str(fake_scan), name="Retry", option="A").startswith("project Retry created")


def test_project_create_enqueues_all_pe_files(tmp_path, fake_scan, monkeypatch):
    ctx = make_ctx(tmp_path)
    calls = []
    monkeypatch.setattr(ctx.indexer, "enqueue", lambda slug, files: calls.append((slug, files)) or [])
    monkeypatch.setattr(ctx.indexer, "open_binary", lambda *a, **k: pytest.fail("open_binary used"))
    pc.project_create(ctx, str(fake_scan), name="q", option="B")
    assert calls and calls[0][0] == "q"  # later calls are resume_project at bind
    assert [f["path"] for f in calls[0][1] if f["kind"] == "pe"] == [
        "app.exe", "core.dll", "plug/p1.dll"]
    assert all(len(f["sha256"]) == 64 for f in calls[0][1])
    man = P.read_manifest(tmp_path / "projects" / "q" / P.MANIFEST_NAME)
    assert {f["path"]: f["state"] for f in man["files"]} == {
        "app.exe": "queued", "core.dll": "queued", "plug/p1.dll": "queued"}


def test_deny_rules(tmp_path):
    pp = make_project(tmp_path)
    P.write_clean_deny_rules(pp)
    rule = "//" + str(pp.dirty.resolve()).replace("\\", "/")
    cs = json.loads((pp.clean / ".claude" / "settings.json").read_text("utf-8"))
    assert cs["permissions"]["deny"][:2] == [f"Read({rule}/**)", f"Edit({rule}/**)"]
    assert set(cs) == {"permissions", "hooks"} and set(cs["permissions"]) == {"deny"}
    assert json.loads((pp.clean / "opencode.json").read_text("utf-8")) == {
        "permission": {"external_directory": {"*": "deny"}}}
    toml = (pp.clean / ".codex" / "config.toml").read_text("utf-8")
    assert 'default_permissions = "airlock-clean"' in toml and "dirty\"" in toml


def test_deny_rules_merge_and_keep_existing(tmp_path):
    pp = make_project(tmp_path)
    cj = pp.clean / ".claude" / "settings.json"
    cj.parent.mkdir(parents=True)
    cj.write_text(json.dumps({"permissions": {"deny": ["Read(secret)"], "allow": ["Bash(ls)"]},
                              "x": 1}))
    linked = tmp_path / "linked.json"
    os.link(cj, linked)
    (pp.clean / ".codex").mkdir()
    (pp.clean / ".codex" / "config.toml").write_text("mine = true\n")
    P.write_clean_deny_rules(pp)
    cs = json.loads(cj.read_text("utf-8"))
    assert cs["x"] == 1 and cs["permissions"]["allow"] == ["Bash(ls)"]
    assert linked.read_bytes() == cj.read_bytes()
    n = len(cs["permissions"]["deny"])
    assert cs["permissions"]["deny"][0] == "Read(secret)" and n == 5   # + dirty Read/Edit, manifest Read/Edit
    P.write_clean_deny_rules(pp)  # idempotent
    assert len(json.loads(cj.read_text("utf-8"))["permissions"]["deny"]) == n
    assert (pp.clean / ".codex" / "config.toml").read_text() == "mine = true\n"


@pytest.mark.parametrize("content", [b'{\r\n', b'[1, 2]\n'])
def test_deny_rules_preserve_invalid_client_settings(tmp_path, content):
    pp = make_project(tmp_path)
    cj = pp.clean / ".claude" / "settings.json"
    cj.parent.mkdir(parents=True)
    cj.write_bytes(content)
    out = P.write_clean_deny_rules(pp)
    assert cj.read_bytes() == content
    assert any(str(cj) in line and "JSON" in line for line in out)
    assert not P.deny_rules_current(pp)


def test_projects_counts_binaries_from_the_index_when_the_manifest_has_none(tmp_path):
    pp = make_project(tmp_path / "projects", "idx")
    man = P.new_manifest("idx")
    man["files"] = []
    P.write_manifest(pp.manifest, man)
    ctx = make_ctx(tmp_path)
    from airlock.index.store import Store
    pp.data.mkdir(parents=True, exist_ok=True)
    st = Store(pp.index_db)
    for i, state in enumerate(("ready", "ready", "error", "analysing")):
        st.set_meta(f"status:{i + 1}", state)
    st.db.close()
    s = P.summarize(pp)
    assert (s.ready, s.queued, s.errors) == (2, 1, 1)


def test_project_create_state_counts():
    class F:
        def __init__(self, r): self.rel_path = r
    root, a, b = F("A.exe"), F("B.dll"), F("C.dll")
    states = {"A.exe": "queued", "B.dll": "importing", "C.dll": "queued"}
    assert pc._state_counts([root, a, b], root, states) == " (1 importing, 1 queued)"
    assert pc._state_counts([root, b], root, states) == " (1 queued)"
    assert pc._state_counts([root], root, states) == ""


def test_project_create_removes_only_stale_staging_folders(tmp_path, fake_scan):
    import os
    import time
    ctx = make_ctx(tmp_path)
    parent = tmp_path / "projects"
    parent.mkdir(exist_ok=True)
    old, new = parent / ".airlock-create-old", parent / ".airlock-create-new"
    for d in (old, new):
        d.mkdir()
        (d / "x.bin").write_bytes(b"x")
    past = time.time() - 2 * 3600
    os.utime(old, (past, past))
    assert pc.project_create(ctx, str(fake_scan), name="Stage", option="A").startswith("project Stage created")
    assert not old.exists() and new.exists()


# -- project_open detects project and role from the client folder ----------------------

def _at(monkeypatch, path):
    from airlock.server.tools import session as sess
    monkeypatch.setattr(sess, "workspace", lambda: Path(path))


def test_open_detects_clean_and_dirty_folder(tmp_path, monkeypatch):
    server, ctx, pp = _server(tmp_path)
    _at(monkeypatch, pp.clean / "src")
    out = _call(server, "project_open")
    assert out.splitlines()[0] == f"detected: project demo, role clean (from {pp.clean / 'src'})"
    assert ctx.session.role == "clean" and str(pp.dirty) not in out and "app.exe" not in out
    server, ctx, pp = _server(tmp_path / "b")
    _at(monkeypatch, pp.root)
    out = _call(server, "project_open")
    assert out.startswith("detected: project demo, role dirty") and ctx.session.role == "dirty"


def test_open_outside_lists_projects(tmp_path, monkeypatch):
    server, ctx, _ = _server(tmp_path)
    _at(monkeypatch, tmp_path / "elsewhere")
    out = _call(server, "project_open")
    assert out.startswith("error need_name:") and out.endswith("projects: demo.") and "\n" not in out
    assert _call(server, "project_open", {"name": "demo"}).startswith("error need_role:")
    assert ctx.session.role == "unbound"
    assert _call(server, "project_open", {"name": "demo", "role": "dirty"}).startswith("session dirty")


def test_open_dirty_from_clean_folder_refused(tmp_path, monkeypatch):
    server, ctx, pp = _server(tmp_path)
    make_project(tmp_path / "projects", "other")
    _at(monkeypatch, pp.clean)
    for args in ({"role": "dirty"}, {"name": "demo", "role": "dirty"}, {"name": "other", "role": "dirty"}):
        out = _call(server, "project_open", args)
        assert out.startswith("error wrong_folder:") and "\n" not in out, out
    assert ctx.session.role == "unbound"


def test_open_clean_from_dirty_folder_allowed(tmp_path, monkeypatch):
    server, ctx, pp = _server(tmp_path)
    _at(monkeypatch, pp.dirty)
    out = _call(server, "project_open", {"role": "clean"})
    assert out.splitlines()[0] == "detected: project demo, role clean" and str(pp.dirty) not in out
    assert ctx.session.role == "clean"


def test_workspace_order(tmp_path, monkeypatch):
    from airlock.server import elicit
    from airlock.server.tools import session as sess
    monkeypatch.setattr(elicit, "client_roots", lambda timeout=2.0: ["http://x/y", (tmp_path / "r").as_uri()])
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path / "env"))
    assert sess.workspace() == tmp_path / "r"
    monkeypatch.setattr(elicit, "client_roots", lambda timeout=2.0: [])
    assert sess.workspace() == tmp_path / "env"
    monkeypatch.delenv("CLAUDE_PROJECT_DIR")
    assert sess.workspace() == Path.cwd()


# -- project_set_clean: the clean folder is a manifest key ---------------------------------

def _dirty_session(tmp_path):
    server, ctx, pp = _server(tmp_path)
    P.write_clean_deny_rules(pp)
    ctx.session = roles.SessionState(roles.DIRTY, pp)
    return server, ctx, pp


def test_clean_folder_defaults_to_root_clean_and_bad_values_fall_back(tmp_path):
    pp = make_project(tmp_path)
    assert pp.clean == pp.root / "clean" and pp.specs == pp.clean / "specs"
    for bad in ("rel/dir", 5, ""):
        man = P.read_manifest(pp.manifest)
        man["clean_dir"] = bad
        P.write_manifest(pp.manifest, man)
        assert pp.clean == pp.root / "clean"
    pp.manifest.write_text("{ not json", "utf-8")
    assert pp.clean == pp.root / "clean"


def test_set_clean_moves_specs_and_rules_and_follows_in_detection(tmp_path, monkeypatch):
    server, ctx, pp = _dirty_session(tmp_path)
    old, new = pp.clean, tmp_path / "elsewhere" / "impl"
    out = _call(server, "project_set_clean", {"path": str(new)})
    assert out == f"clean folder of demo: {new.resolve()} (moved from {old})"
    assert not old.exists() and (new / "specs" / "one.md").read_text() == "x"
    assert P.read_manifest(pp.manifest)["clean_dir"] == str(new.resolve())
    assert ctx.session.project.clean == new.resolve() and ctx.session.project.specs == new.resolve() / "specs"
    cs = json.loads((new / ".claude" / "settings.json").read_text("utf-8"))
    assert any(str(pp.dirty.resolve()).replace("\\", "/") in r for r in cs["permissions"]["deny"])
    hook_args = cs["hooks"]["PreToolUse"][0]["hooks"][0]["args"]      # the guard derives its denies from these
    assert str(pp.dirty.resolve()) in hook_args
    assert P.deny_rules_current(pp, [ctx.config.data_dir], [])
    assert _call(server, "project_set_clean", {"path": str(new)}) == f"clean folder of demo is already {new.resolve()}."
    server2, ctx2, _ = _server(tmp_path)           # a fresh session on the same project
    _at(monkeypatch, new / "src")
    out = _call(server2, "project_open")
    assert out.splitlines()[0] == f"detected: project demo, role clean (from {new / 'src'})"
    assert ctx2.session.role == "clean" and "Specs: 1 published" in out
    assert _call(server2, "projects") == "demo | specs 1"


def test_set_clean_into_an_empty_folder_and_creates_when_old_is_missing(tmp_path):
    server, ctx, pp = _dirty_session(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _call(server, "project_set_clean", {"path": str(empty)}).startswith("clean folder of demo:")
    assert (empty / "specs" / "one.md").is_file()
    shutil_rm = __import__("shutil").rmtree
    shutil_rm(empty)
    other = tmp_path / "other"
    assert _call(server, "project_set_clean", {"path": str(other)}).startswith("clean folder of demo:")
    assert other.is_dir() and pp.clean == other.resolve()


def test_set_clean_refusals_change_nothing(tmp_path):
    server, ctx, pp = _dirty_session(tmp_path)
    src = tmp_path / "program"
    src.mkdir()
    man = P.read_manifest(pp.manifest)
    man["source"]["path"] = str(src)
    P.write_manifest(pp.manifest, man)
    full = tmp_path / "full"
    full.mkdir()
    (full / "f.txt").write_text("1")
    before = pp.manifest.read_bytes()
    cases = {"rel/dir": "bad_path", str(pp.dirty / "x"): "overlaps", str(pp.root / "mine"): "overlaps",
             str(src / "x"): "overlaps", str(tmp_path): "overlaps", str(pp.clean / "sub"): "overlaps",
             str(ctx.config.data_dir / "c"): "overlaps", str(full): "not_empty",
             str(tmp_path / "projects"): "overlaps", str(tmp_path / "projects" / "demo2" / "c"): None}
    make_project(tmp_path / "projects", "demo2")
    for path, code in cases.items():
        if code is None:
            continue
        out = _call(server, "project_set_clean", {"path": path})
        assert out.startswith(f"error {code}:") and "\n" not in out, (path, out)
    out = _call(server, "project_set_clean", {"path": str(tmp_path / "projects" / "demo2" / "c")})
    assert out.startswith("error overlaps:")
    assert pp.manifest.read_bytes() == before and (pp.clean / "specs" / "one.md").is_file()


def test_set_clean_is_dirty_only(tmp_path):
    server, ctx, pp = _server(tmp_path)
    args = {"path": str(tmp_path / "x")}
    assert _call(server, "project_set_clean", args).startswith("error unbound:")
    ctx.session = roles.SessionState(roles.CLEAN, pp)
    assert _call(server, "project_set_clean", args).startswith("error wrong_role:")
    assert not (tmp_path / "x").exists() and "clean_dir" not in P.read_manifest(pp.manifest)


def test_project_create_with_clean_folder(tmp_path, fake_scan):
    ctx = make_ctx(tmp_path)
    bad = pc.project_create(ctx, str(fake_scan), name="cc", option="A", clean=str(fake_scan / "impl"))
    assert bad.startswith("error overlaps:") and not (tmp_path / "projects" / "cc").exists()
    want = tmp_path / "impl"
    out = pc.project_create(ctx, str(fake_scan), name="cc", option="A", clean=str(want))
    root = tmp_path / "projects" / "cc"
    assert f"deny rules for the clean folder written in {want.resolve()}" in out
    assert P.read_manifest(root / P.MANIFEST_NAME)["clean_dir"] == str(want.resolve())
    assert (want / "specs").is_dir() and not (root / "clean").exists()
    assert (want / ".claude" / "settings.json").is_file()


def test_set_clean_back_to_the_default_drops_the_key(tmp_path):
    server, ctx, pp = _dirty_session(tmp_path)
    assert _call(server, "project_set_clean", {"path": str(tmp_path / "away")}).startswith("clean folder")
    assert "clean_dir" in P.read_manifest(pp.manifest)
    assert _call(server, "project_set_clean", {"path": str(pp.default_clean)}).startswith("clean folder")
    assert "clean_dir" not in P.read_manifest(pp.manifest)
    assert pp.clean == pp.default_clean and (pp.clean / "specs" / "one.md").is_file()
    assert _call(server, "project_set_clean", {"path": str(pp.root / "other")}).startswith("error overlaps:")
    assert _call(server, "project_set_clean", {"path": str(pp.dirty / "x")}).startswith("error overlaps:")


def test_set_clean_rename_failure_changes_nothing(tmp_path, monkeypatch):
    from airlock.server.tools import clean_dir as cd
    server, ctx, pp = _dirty_session(tmp_path)
    before = pp.manifest.read_bytes()
    def deny(a, b):
        raise PermissionError(13, "in use")
    monkeypatch.setattr(cd.os, "rename", deny)
    new = tmp_path / "away"
    out = _call(server, "project_set_clean", {"path": str(new)})
    assert out.startswith("error move_failed:") and "\n" not in out
    assert (pp.clean / "specs" / "one.md").is_file() and not new.exists()
    assert pp.manifest.read_bytes() == before


def test_set_clean_copies_across_volumes(tmp_path, monkeypatch):
    import errno
    from airlock.server.tools import clean_dir as cd
    server, ctx, pp = _dirty_session(tmp_path)
    old = pp.clean
    def exdev(a, b):
        raise OSError(errno.EXDEV, "cross-device")
    monkeypatch.setattr(cd.os, "rename", exdev)
    new = tmp_path / "away"
    out = _call(server, "project_set_clean", {"path": str(new)})
    assert out.startswith("clean folder of demo:") and "not fully removed" not in out
    assert (new / "specs" / "one.md").read_text() == "x" and not old.exists()
    assert P.read_manifest(pp.manifest)["clean_dir"] == str(new.resolve())
