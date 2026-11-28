"""Session tools: projects (list) and project_open (bind the session to project + role)."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

from airlock.projects import ProjectPaths, count_specs, find_project, list_projects, summarize
from airlock.server import elicit, projectmap, roles
from airlock.server.budget import fit_lines
from airlock.server.context import ServerContext
from airlock.server.registry import tool


def redacted(ctx: ServerContext) -> bool:
    """Clean session or clean profile: no paths into dirty, no binary names."""
    return ctx.session.role in (roles.CLEAN, roles.UNBOUND) or ctx.config.is_clean


def dirty_lines(pp: ProjectPaths) -> list[str]:
    s = summarize(pp)
    state = f"binaries: {s.ready} ready, {s.queued} queued" + (f", {s.errors} failed" if s.errors else "")
    return [f"session dirty for {pp.name}: write notes and scratch files only under {pp.dirty}",
            state]


OPEN_MAP_BUDGET = 1500   # tokens of the map that project_open adds


def ensure_deny_rules(ctx: ServerContext, pp: ProjectPaths) -> None:
    """Old projects: write the deny rules again when one is missing (read back from the files)."""
    from pathlib import Path
    from airlock import logs
    from airlock.projects import codex_trusted, deny_rules_current, write_clean_deny_rules
    try:
        src = (projectmap.load_manifest(pp).get("source") or {}).get("path")
        dirs = [ctx.config.data_dir, *([Path(src)] if src else [])]
        files = [ctx.config.source] if ctx.config.source else []
        if not deny_rules_current(pp, dirs, files) or codex_trusted(pp.clean) is False:
            for line in write_clean_deny_rules(pp, deny_dirs=dirs, deny_files=files):
                if line.startswith("deny rules not applied"):
                    logs.project_log(pp.logs).warning("%s", line)
    except Exception as e:  # noqa: BLE001  an extra; the session must open
        logs.project_log(pp.logs).warning("deny rules for %s not refreshed: %s", pp.name, e)


def dirty_open_text(ctx: ServerContext, pp: ProjectPaths) -> str:
    """Session line + the first map sections (Purpose, Binaries, Features).

    Also, once per open: the clean map is rendered again through the filter (``write_maps``) and the
    deny rules of an old project are refreshed."""
    ensure_deny_rules(ctx, pp)
    head = dirty_lines(pp)
    try:
        st = ctx.indexer.store(pp.name)
        man = projectmap.load_manifest(pp)
        projectmap.write_maps(pp, st, man, mermaid=bool(ctx.config.defaults.get("mermaid")))
        body = projectmap.render_dirty(pp, st, only=projectmap.FIRST_SECTIONS, heading=False, man=man)
    except Exception as e:  # noqa: BLE001  the map is an extra; the session line is enough
        return "\n".join(head + [f"(project map unavailable: {e})"])
    text = fit_lines(body, OPEN_MAP_BUDGET, "prose", tool="overview", args={})[0]
    return "\n".join(head) + "\n" + text


def clean_open_text(ctx: ServerContext, pp: ProjectPaths) -> str:
    """Clean files only: the index (dirty data) is never opened in a clean session (DESIGN 9)."""
    try:
        body = "\n".join(projectmap.render_clean(pp, None))
    except Exception:  # noqa: BLE001  the map is an extra; no error text from files goes to the agent
        body = "(project map unavailable)"
    return clean_line(pp) + "\n" + body


def clean_line(pp: ProjectPaths) -> str:
    return (f"session clean for {pp.name}: write the implementation under {pp.clean}; "
            f"Specs: {count_specs(pp)} published in {pp.specs}")


@tool("projects", "List the projects with their state; call it first to choose one for "
                  "project_open.")
def projects(ctx: ServerContext) -> str:
    root = ctx.config.projects_root
    names = list_projects(root)
    if not names:
        return "no projects"
    hide = redacted(ctx)
    out = []
    for n in names:
        pp = find_project(root, n)
        if pp is None:
            continue
        if hide:
            out.append(f"{n} | specs {count_specs(pp)}")
            continue
        s = summarize(pp)
        bins = f"{s.ready} ready/{s.queued} queued" + (f"/{s.errors} failed" if s.errors else "")
        out.append(f"{n} | root {s.root_exe} | binaries {bins} | specs {count_specs(pp)} | {pp.root}")
    return "\n".join(out)


def workspace() -> Path | None:
    """The folder the client runs in: first MCP root (file URI), else CLAUDE_PROJECT_DIR, else the cwd."""
    for uri in elicit.client_roots():
        u = urlparse(uri)
        if u.scheme == "file":
            path = url2pathname(unquote(u.path))
            if u.netloc and u.netloc != "localhost":
                path = f"//{u.netloc}{unquote(u.path)}"
            return Path(path)
    env = os.environ.get("CLAUDE_PROJECT_DIR", "").strip()
    return Path(env) if env else Path.cwd()


def _key(p: Path) -> Path:
    try:
        p = p.resolve()
    except OSError:
        p = p.absolute()
    return Path(os.path.normcase(str(p)))


def _inside(p: Path, base: Path) -> bool:
    return p == base or base in p.parents


def detect(ctx: ServerContext, ws: Path | None) -> tuple[ProjectPaths, str] | None:
    """(project, role) for a workspace in a clean folder (clean) or elsewhere in a project (dirty)."""
    if ws is None:
        return None
    w = _key(ws)
    root = ctx.config.projects_root
    for n in list_projects(root):
        pp = find_project(root, n)
        if pp is None:
            continue
        if _inside(w, _key(pp.clean)):
            return pp, roles.CLEAN
        if _inside(w, _key(pp.root)):
            return pp, roles.DIRTY
    return None


@tool("project_open", "Bind this session to a project as dirty (analysis) or clean "
                      "(implementation), name and role default to the client folder; it cannot be "
                      "changed afterwards.")
def project_open(ctx: ServerContext, name: str = "", role: str = "") -> str:
    role = role.strip().lower()
    name = name.strip()
    if role and role not in (roles.DIRTY, roles.CLEAN):
        return f"error bad_role: role '{role}' is not dirty or clean."
    if ctx.session.role != roles.UNBOUND:
        return roles.role_locked(ctx.session)
    root = ctx.config.projects_root
    ws = workspace()
    det = detect(ctx, ws)
    from_name = from_role = False
    if name:
        pp = find_project(root, name)
        if pp is None:
            return (f"error not_found: no project '{name}' "
                    f"(have: {', '.join(list_projects(root)) or 'none'}).")
    elif det is not None:
        pp, from_name = det[0], True
    else:
        names = list_projects(root)
        return (f"error need_name: the client folder {ws} is in no project folder. "
                f"projects: {', '.join(names) if names else 'none'}.")
    if not role:
        if det is None or det[0].name != pp.name:
            here = (f"the client folder {ws} is in no project folder" if det is None
                    else f"the client folder is in a folder of project {det[0].name}")
            return f"error need_role: role is dirty or clean; {here}."
        role, from_role = det[1], True
    if role == roles.DIRTY and det is not None and det[1] == roles.CLEAN:
        return (f"error wrong_folder: the client runs in the clean folder {ws}; "
                "a dirty session needs a client started outside clean folders.")
    err = ctx.bind_session(role, pp)
    if err:
        return err
    out = clean_open_text(ctx, pp) if role == roles.CLEAN else dirty_open_text(ctx, pp)
    if from_name or from_role:
        where = f" (from {ws})" if det is not None and det[1] == roles.CLEAN else ""
        out = f"detected: project {pp.name}, role {role}{where}\n" + out
    return out
