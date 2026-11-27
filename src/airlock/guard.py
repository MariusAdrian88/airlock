"""``airlock guard``: Claude Code PreToolUse hook for a clean folder (DESIGN 9).

Reads the hook JSON on stdin, exits 2 with a reason on stderr when a Bash/PowerShell command
mentions a denied path or a file tool (Read, Grep, Glob, Edit, Write) reaches one. Anything else
exits 0. It narrows what a shell can touch; it cannot close it (a command can build a path at run
time). Imports only the standard library: it starts on every tool call.
"""

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
import sys
from pathlib import Path
from typing import Sequence

SHELLS = {"bash", "powershell"}
FILE_KEYS = ("file_path", "path", "notebook_path")
_SPLIT = re.compile(r"""[\s"'`;|&<>(),=]+""")
_DRIVE = re.compile(r"[a-z]:/[^\s\"'`;|&<>()]*", re.I)
_MSYS = re.compile(r"^/(?:mnt/)?([a-z])(?=/|$)", re.I)
_UNC_ADMIN = re.compile(r"^//[^/]+/([a-z])\$(?=/|$)", re.I)
_SHORT = re.compile(r"~\d")


def _fold(s: str, fold: bool) -> str:
    return s.lower() if fold else s


def norm(p: str, cwd: str = "", fold: bool = True) -> str:
    """One comparable form: forward slashes, no long-path prefix, UNC admin share and msys
    (``/d/x``, ``/mnt/d/x``) turned into ``d:/x``, ``..`` and ``.`` resolved against ``cwd``."""
    s = p.strip().replace("\\", "/")
    if s.startswith("//?/") or s.startswith("//./"):
        s = s[4:]
    if s.lower().startswith("unc/"):
        s = "//" + s[4:]
    m = _UNC_ADMIN.match(s)
    if m:
        s = m.group(1) + ":" + s[m.end():]
    elif (m := _MSYS.match(s)) and not re.match(r"^[a-z]:", s, re.I):
        s = m.group(1) + ":" + s[m.end():]
    if not (re.match(r"^[a-z]:", s, re.I) or s.startswith("//") or s.startswith("/")) and cwd:
        s = norm(cwd, "", False) + "/" + s
    s = re.sub(r"/{2,}", "/", s) if not s.startswith("//") else "//" + re.sub(r"/{2,}", "/", s[2:])
    return _fold(posixpath.normpath(s), fold)


def _long(token: str) -> str:
    """8.3 short names (``PROGRA~1``): the long form when the path exists, else unchanged."""
    if _SHORT.search(token):
        try:
            return str(Path(token).resolve())
        except OSError:
            pass
    return token


class Rules:
    def __init__(self, dirs: Sequence[str] = (), files: Sequence[str] = (), fold: bool = True) -> None:
        self.fold = fold
        self.dirs = [norm(d, "", fold) for d in dirs]
        self.files = [norm(f, "", fold) for f in files]

    def _hit(self, p: str) -> str | None:
        """The denied path that ``p`` (normalized, absolute) is, or lies inside."""
        for d in self.dirs:
            if p == d or p.startswith(d + "/"):
                return d
        for f in self.files:
            if p == f:
                return f
        return None

    def _ancestor_of(self, p: str) -> str | None:
        for d in (*self.dirs, *self.files):
            if d.startswith(p.rstrip("/") + "/"):
                return d
        return None

    def check_path(self, raw: str, cwd: str, ancestors: bool = False) -> str | None:
        if not raw or not raw.strip():
            return None
        p = norm(_long(raw), cwd, self.fold)
        if re.search(r"[*?]", p):
            for d in (*self.dirs, *self.files):
                if fnmatch.fnmatchcase(d, p) or fnmatch.fnmatchcase(d + "/x", p):
                    return d
            return None
        return self._hit(p) or (self._ancestor_of(p) if ancestors else None)

    def check_command(self, cmd: str, cwd: str) -> str | None:
        text = _fold(cmd.replace("\\", "/"), self.fold)
        for d in (*self.dirs, *self.files):
            variants = (d, "/" + d[0] + d[2:], "/mnt/" + d[0] + d[2:]) if d[1:2] == ":" else (d,)
            if any(v in text for v in variants):
                return d
        for m in _DRIVE.finditer(text):
            hit = self.check_path(m.group(0), cwd)
            if hit:
                return hit
        for tok in _SPLIT.split(cmd):
            if "/" in tok or "\\" in tok or ".." in tok or _SHORT.search(tok) or re.search(r"[*?]", tok):
                hit = self.check_path(re.sub(r"^-[A-Za-z]+:", "", tok), cwd)    # -Path:..\x
                if hit:
                    return hit
        return None

    def check(self, event: dict) -> str | None:
        name = str(event.get("tool_name", ""))
        inp = event.get("tool_input") or {}
        cwd = str(event.get("cwd") or "")
        if not isinstance(inp, dict):
            return None
        if name.lower() in SHELLS:
            return self.check_command(str(inp.get("command", "")), cwd)
        hit = None
        for k in FILE_KEYS:
            v = inp.get(k)
            if isinstance(v, str):
                hit = hit or self.check_path(v, cwd, ancestors=name in ("Grep", "Glob"))
        pat = inp.get("pattern")
        if name == "Glob" and isinstance(pat, str) and re.match(r"([A-Za-z]:|[/\\])", pat):
            hit = hit or self.check_path(pat, cwd)
        return hit


def run(dirs: Sequence[str], files: Sequence[str], stdin: str, fold: bool | None = None, stderr=None) -> int:
    """0 allow, 2 block (reason on stderr). Fails closed: unreadable input, a missing ``tool_input`` and
    any internal error all block; the guard never exits 1 (a non-blocking code in the hooks contract)."""
    stderr = stderr or sys.stderr
    try:
        event = json.loads(stdin)
        if not isinstance(event, dict) or not isinstance(event.get("tool_input"), dict):
            raise ValueError("no tool_input object")
        hit = Rules(dirs, files, sys.platform == "win32" if fold is None else fold).check(event)
    except Exception as e:  # noqa: BLE001  a security control: anything it cannot judge is blocked
        print(f"airlock guard: blocked, hook input could not be checked ({type(e).__name__}: {e}).", file=stderr)
        return 2
    if hit:
        print(f"airlock guard: blocked, {event.get('tool_name')} reaches denied path {hit}. "
              f"A clean session reads only the published specs.", file=stderr)
        return 2
    return 0
