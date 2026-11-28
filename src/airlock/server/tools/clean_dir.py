"""project_set_clean: move a project's clean folder to another place (DESIGN 9).

The folder is the manifest key ``clean_dir`` (absolute path); without it ``<root>\\clean`` applies. Dirty
session only (the tool is not ``clean_safe``). The checks and the move are shared with project_create (clean=).
"""

from __future__ import annotations

import errno
import os
import shutil
from pathlib import Path

from airlock.projects import (
    ProjectPaths, find_project, list_projects, manifest_lock, read_manifest, write_clean_deny_rules,
    write_manifest,
)
from airlock.server import roles
from airlock.server.context import ServerContext
from airlock.server.registry import tool
from airlock.server.tools.session import _inside, _key


def _related(a: Path, b: Path) -> bool:
    ka, kb = _key(a), _key(b)
    return _inside(ka, kb) or _inside(kb, ka)


def check_target(ctx: ServerContext, pp: ProjectPaths, raw: str, source: Path | None = None
                 ) -> tuple[Path | None, str | None]:
    """(resolved target, None) or (None, one-line error). Nothing is changed."""
    text = (raw or "").strip()
    if not text:
        return None, "error bad_path: the clean folder path is empty."
    p = Path(text).expanduser()
    if not p.is_absolute():
        return None, f"error bad_path: '{text}' is not an absolute path."
    try:
        new = p.resolve()
    except OSError as e:
        return None, f"error bad_path: cannot resolve '{text}': {e}."
    cfg = ctx.config
    if _key(new) == _key(pp.clean):
        return new, None
    if _key(new) != _key(pp.default_clean) and _related(new, pp.root):
        return None, f"error overlaps: {new} is inside or contains the project folder {pp.root}."
    if _related(new, pp.clean):
        return None, f"error overlaps: {new} is inside or contains the current clean folder {pp.clean}."
    if source is not None and _related(new, source):
        return None, f"error overlaps: {new} is inside or contains the program folder {source}."
    if _related(new, cfg.data_dir):
        return None, f"error overlaps: {new} is inside or contains the airlock data folder {cfg.data_dir}."
    if _inside(_key(cfg.projects_root), _key(new)):
        return None, f"error overlaps: {new} contains the projects folder {cfg.projects_root}."
    for n in list_projects(cfg.projects_root):
        other = find_project(cfg.projects_root, n)
        if other is None or other.name == pp.name:
            continue
        if _related(new, other.root) or _related(new, other.clean):
            return None, f"error overlaps: {new} is inside or contains project {other.name}."
    if new.exists():
        if not new.is_dir():
            return None, f"error bad_path: {new} exists and is not a folder."
        try:
            if any(new.iterdir()):
                return None, f"error not_empty: {new} is not empty."
        except OSError as e:
            return None, f"error bad_path: cannot read {new}: {e}."
    return new, None


def _manifest_source(pp: ProjectPaths) -> Path | None:
    try:
        src = (read_manifest(pp.manifest).get("source") or {}).get("path")
    except (OSError, ValueError, AttributeError):
        return None
    return Path(src) if src else None


def _other_volume(e: OSError) -> bool:
    return e.errno == errno.EXDEV or getattr(e, "winerror", None) == 17     # ERROR_NOT_SAME_DEVICE


def _set_key(pp: ProjectPaths, man: dict, new: Path) -> None:
    if _key(new) == _key(pp.default_clean):
        man.pop("clean_dir", None)            # the default needs no key
    else:
        man["clean_dir"] = str(new)
    write_manifest(pp.manifest, man)


def move_clean(ctx: ServerContext, pp: ProjectPaths, new: Path) -> tuple[str | None, list[str]]:
    """Move the clean folder to ``new`` (already checked), save ``clean_dir`` (removed when ``new`` is
    the default), rewrite the deny rules. Returns (error line or None, problem lines as data).

    Same volume: ``os.rename`` (atomic), then the manifest; a manifest failure renames it back.
    Other volume: copy, then the manifest, then delete the old folder (best effort; a failed delete is
    reported and the new folder stays the clean folder). Any other rename error (folder in use, access
    denied) changes nothing: no partial copy is ever made by a fallback."""
    old = pp.clean
    if _key(new) == _key(old):
        return None, []
    notes: list[str] = []
    try:
        with manifest_lock(pp.manifest):
            man = read_manifest(pp.manifest)
            if not old.exists():
                try:
                    new.mkdir(parents=True, exist_ok=True)
                    _set_key(pp, man, new)
                except OSError as e:
                    return f"error manifest_failed: the manifest was not saved ({e}); nothing changed.", []
            else:
                emptied = new.exists()
                try:
                    if emptied:
                        new.rmdir()
                    new.parent.mkdir(parents=True, exist_ok=True)
                except OSError as e:
                    return f"error move_failed: could not move {old} to {new}: {e}.", []
                copied = False
                try:
                    os.rename(old, new)
                except OSError as e:
                    if not _other_volume(e):
                        if emptied:
                            new.mkdir(exist_ok=True)
                        return f"error move_failed: could not move {old} to {new}: {e}.", []
                    try:
                        shutil.copytree(old, new, symlinks=True)
                    except (OSError, shutil.Error) as e2:
                        shutil.rmtree(new, ignore_errors=True)
                        if emptied:
                            new.mkdir(exist_ok=True)
                        return f"error move_failed: could not copy {old} to {new}: {e2}.", []
                    copied = True
                try:
                    _set_key(pp, man, new)
                except OSError as e:
                    if copied:
                        shutil.rmtree(new, ignore_errors=True)
                        return f"error manifest_failed: the manifest was not saved ({e}); nothing changed.", []
                    try:
                        os.rename(new, old)
                    except OSError:
                        return (f"error manifest_failed: the manifest was not saved ({e}); the clean "
                                f"folder stays at {new}."), []
                    return f"error manifest_failed: the manifest was not saved ({e}); nothing changed.", []
                if copied:
                    try:
                        shutil.rmtree(old)
                    except OSError as e:
                        notes.append(f"old clean folder {old} not fully removed: {e}")
    except (OSError, ValueError) as e:
        return f"error manifest_failed: cannot read the project manifest: {e}.", []
    src = _manifest_source(pp)
    dirs = [ctx.config.data_dir, *([src] if src else [])]
    files = [ctx.config.source] if ctx.config.source else []
    deny = write_clean_deny_rules(pp, deny_dirs=dirs, deny_files=files)
    return None, [*notes, *(x for x in deny if x.startswith("deny rules not applied"))]


@tool("project_set_clean", "Move the clean folder of the open project to an absolute path that is "
                           "empty or does not exist yet.")
def project_set_clean(ctx: ServerContext, path: str) -> str:
    if ctx.session.role != roles.DIRTY or ctx.session.project is None:
        return roles.unbound_error()
    pp = ctx.session.project
    old = pp.clean
    new, err = check_target(ctx, pp, path, _manifest_source(pp))
    if err:
        return err
    assert new is not None
    if _key(new) == _key(old):
        return f"clean folder of {pp.name} is already {old}."
    err, deny = move_clean(ctx, pp, new)
    if err:
        return err
    return "\n".join([f"clean folder of {pp.name}: {pp.clean} (moved from {old})", *deny])
