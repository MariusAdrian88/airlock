"""project_create: make a project folder from a scanned program (DESIGN 5.0).

Allowed only in an unbound session (registry gating); success binds it as dirty. Needs a name (TODO: MCP
elicitation when the client supports it), then an option from the scan table.
"""

from __future__ import annotations

import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from airlock.projects import (
    MANIFEST_VERSION, artifact_from_scan, manifest_lock, new_manifest, project_paths, read_manifest,
    slugify, write_clean_deny_rules, write_manifest,
)
from airlock.server.context import ServerContext
from airlock.server.indexer import IndexerError
from airlock.server.registry import tool
from airlock.server.estimate import priors
from airlock.server.scan import render_scan, scan_program
from airlock.server.tools.clean_dir import check_target, move_clean
from airlock.server.tools.session import dirty_lines

_MB = 1 << 20


def _csv(s: str) -> list[str]:
    return [x.strip().replace("\\", "/") for x in (s or "").split(",") if x.strip()]


def _match(files, token: str):
    t = token.lower()
    exact = [f for f in files if f.rel_path.lower() == t]
    if exact:
        return exact[0]
    byname = [f for f in files if Path(f.rel_path).name.lower() == t]
    return byname[0] if len(byname) == 1 else None


STALE_STAGING_S = 3600   # a staging folder this old belongs to a process that died


def _remove_stale_staging(parent: Path) -> None:
    cutoff = time.time() - STALE_STAGING_S
    try:
        entries = list(os.scandir(parent))
    except OSError:
        return
    for e in entries:
        try:
            if e.name.startswith(".airlock-create-") and e.is_dir() and e.stat().st_mtime < cutoff:
                shutil.rmtree(e.path, ignore_errors=True)
        except OSError:
            continue


@tool("project_create", "Create a project folder for a program: scan it, pick an option "
                        "(A-D) from the table, and queue the chosen files for analysis.")
def project_create(ctx: ServerContext, path: str, name: str = "", option: str = "",
                   add: str = "", remove: str = "", clean: str = "") -> str:
    if not name.strip():
        # TODO: ask the user through MCP elicitation when the client supports it.
        return "error need_name: the project name comes from the user."
    cfg = ctx.config
    if ctx.profile_role and ctx.profile_role != "dirty":
        return f"error wrong_role: this server was started with --profile {ctx.profile_role}."
    slug = slugify(name)
    pp = project_paths(cfg.projects_root, slug, create=False)
    if pp.root.exists():
        return f"error exists: project '{slug}' already exists at {pp.root}."
    oh, spc = priors(cfg.defaults)
    try:
        scan = scan_program(Path(path).expanduser(), None, spc, oh)
    except FileNotFoundError:
        return f"error not_found: {path} does not exist."
    keys = [o.key for o in scan.options]
    if not keys:
        return f"error no_binaries: no analysable executable found under {path}."
    if not option.strip():
        span = keys[0] if len(keys) == 1 else f"{keys[0]}..{keys[-1]}"
        return "\n".join([*render_scan(scan),
                          f"option={span} picks the files (recommended {scan.recommended}); "
                          "add= and remove= take comma lists"])
    key = option.strip().upper()
    opt = next((o for o in scan.options if o.key == key), None)
    if opt is None:
        return f"error bad_option: option '{option}' is not offered (options: {', '.join(keys)})."

    selected = list(opt.files)
    have = {f.rel_path for f in selected}
    for tok in _csv(add):
        f = _match(scan.files, tok)
        if f is None:
            return f"error bad_file: '{tok}' is not a file of the scan (add=)."
        if f.rel_path not in have:
            selected.append(f)
            have.add(f.rel_path)
    for tok in _csv(remove):
        f = _match(selected, tok)
        if f is None:
            return f"error bad_file: '{tok}' is not in the selection (remove=)."
        selected = [x for x in selected if x.rel_path != f.rel_path]
    pes = [f for f in selected if f.kind == "pe"]
    if not pes:
        return "error no_binaries: the selection has no executable."
    root_f = next((f for f in pes if f.rel_path == scan.root_exe), None) \
        or next((f for f in pes if not f.is_dll), pes[0])
    clean_new = None
    if clean.strip():
        clean_new, err = check_target(ctx, pp, clean, scan.root)
        if err:
            return err

    man = new_manifest(slug)
    man.update({
        "version": MANIFEST_VERSION,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": {"path": str(scan.root), "root_exe": root_f.rel_path},
        "scan": {"recommended": scan.recommended,
                 "options": [{"key": o.key, "label": o.label, "files": len(o.files),
                              "code_bytes": o.code_size, "est_seconds": round(o.est_seconds)}
                             for o in scan.options]},
        "selected_option": key, "add": _csv(add), "remove": _csv(remove),
    })
    try:
        pp.root.parent.mkdir(parents=True, exist_ok=True)
        _remove_stale_staging(pp.root.parent)
        with TemporaryDirectory(dir=pp.root.parent, prefix=".airlock-create-") as tmp:
            staged = project_paths(Path(tmp), slug, create=False).ensure()
            files = []
            for f in sorted(selected, key=lambda x: x.rel_path.lower()):
                sha = artifact_from_scan(scan.root, f.rel_path, staged)
                files.append({"path": f.rel_path, "group": f.group, "kind": f.kind, "size": f.size,
                              "code_size": f.code_size, "est_funcs": f.est_funcs, "sha256": sha,
                              "state": "queued", **({"managed": True} if f.managed else {})})
            man["files"] = files
            write_manifest(staged.manifest, man)
            try:
                staged.root.rename(pp.root)
            except OSError:
                if pp.root.exists():
                    return f"error exists: project '{slug}' already exists at {pp.root}."
                raise
    except OSError as e:
        return f"error create_failed: could not create project '{slug}': {e}"
    cfg = ctx.config
    clean_err = None
    if clean_new is not None:
        clean_err, deny_failed = move_clean(ctx, pp, clean_new)
        if clean_err:
            clean_err += f" The project was created with the default clean folder {pp.clean}."
    else:
        deny = write_clean_deny_rules(
            pp, deny_dirs=[cfg.data_dir, scan.root], deny_files=[cfg.source] if cfg.source else [])
        deny_failed = [x for x in deny if x.startswith("deny rules not applied")]
    if clean_err:
        deny_failed = [clean_err]
        write_clean_deny_rules(
            pp, deny_dirs=[cfg.data_dir, scan.root], deny_files=[cfg.source] if cfg.source else [])

    # Every selected PE file goes on the analysis queue (the indexer updates the manifest states).
    try:
        ctx.indexer.enqueue(slug, files)
    except IndexerError as e:
        with manifest_lock(pp.manifest):
            man = read_manifest(pp.manifest)
            for entry in man["files"]:
                if entry["path"] == root_f.rel_path:
                    entry.update(error=e.message, state="error")
                    break
            write_manifest(pp.manifest, man)
    try:
        states = {f["path"]: f.get("state", "queued") for f in read_manifest(pp.manifest)["files"]}
    except (OSError, ValueError, KeyError):
        states = {}
    root_note = states.get(root_f.rel_path, "queued")

    code = sum(f.code_size for f in selected)
    rest = len(pes) - 1
    bound = ctx.bind_session("dirty", pp)
    return "\n".join([
        f"project {slug} created at {pp.root}",
        f"option {key}: {len(selected)} files ({len(pes)} executables), {code / _MB:.1f} MB code",
        f"root {root_f.rel_path}: {root_note}; {rest} other executables{_state_counts(pes, root_f, states)}",
        *(deny_failed or [f"deny rules for the clean folder written in {pp.clean}"]),
        *(["session bound dirty by project_create; the role is locked for this session", *dirty_lines(pp)]
          if bound is None else [bound]),
    ])


def _state_counts(pes: list, root_f, states: dict[str, str]) -> str:
    """` (1 importing, 2 queued)`: the states of the other executables (the queue may already have
    started the first file, so "queued" alone is not the whole picture). Empty for none."""
    counts: dict[str, int] = {}
    for f in pes:
        if f.rel_path != root_f.rel_path:
            st = states.get(f.rel_path, "queued")
            counts[st] = counts.get(st, 0) + 1
    return f" ({', '.join(f'{n} {s}' for s, n in counts.items())})" if counts else ""
