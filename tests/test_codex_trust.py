"""Codex trust for the clean folder (the user's Codex config, CODEX_HOME)."""
import json
import os
import threading
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from airlock import projects as P


@pytest.fixture
def codex(tmp_path, monkeypatch):
    home = tmp_path / "codexhome"
    home.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(home))
    return home / "config.toml"


def _pp(tmp_path):
    return P.project_paths(tmp_path / "projects", "Demo", create=True)


def test_concurrent_codex_trust_updates(tmp_path, codex, monkeypatch):
    codex.write_bytes(b'model = "example"\n')
    first_read = threading.Event()
    second_read = threading.Event()
    original_read_bytes = Path.read_bytes

    def synchronize_reads(path):
        contents = original_read_bytes(path)
        if path == codex:
            if first_read.is_set():
                second_read.set()
            else:
                first_read.set()
                second_read.wait(timeout=1)
        return contents

    monkeypatch.setattr(Path, "read_bytes", synchronize_reads)
    with ThreadPoolExecutor(max_workers=2) as workers:
        first = workers.submit(P.ensure_codex_trust, tmp_path / "first")
        assert first_read.wait(timeout=5)
        second = workers.submit(P.ensure_codex_trust, tmp_path / "second")
        assert first.result(timeout=5) == second.result(timeout=5) == str(codex)
    config_data = tomllib.loads(codex.read_text(encoding="utf-8"))
    assert config_data["model"] == "example"
    assert P.codex_trusted(tmp_path / "first") and P.codex_trusted(tmp_path / "second")


def test_entry_added_once_with_codex_key_format(tmp_path, codex):
    codex.write_bytes(b'model = "x"\r\n# note\r\n[windows]\r\nsandbox = "elevated"\r\n')
    pp = _pp(tmp_path)
    P.write_clean_deny_rules(pp)
    P.write_clean_deny_rules(pp)
    text = codex.read_bytes().decode()
    key = str(pp.clean.resolve()).lower()
    assert text.startswith('model = "x"\r\n# note\r\n[windows]\r\nsandbox = "elevated"\r\n')
    assert text.count(f"[projects.'{key}']") == 1 and text.count("trust_level") == 1
    assert P.CODEX_TRUST_MARK in text and str(pp.dirty.resolve()).lower() not in text
    assert P.codex_trusted(pp.clean) is True


def test_existing_untrusted_entry_is_set_in_place(tmp_path, codex):
    pp = _pp(tmp_path)
    key = str(pp.clean.resolve()).lower()
    codex.write_bytes(f"[projects.'{key}']\ntrust_level = \"untrusted\"\n[other]\na = 1\n".encode())
    linked = tmp_path / "linked.toml"
    os.link(codex, linked)
    assert P.codex_trusted(pp.clean) is False
    P.ensure_codex_trust(pp.clean)
    assert codex.read_text("utf-8") == f"[projects.'{key}']\ntrust_level = \"trusted\"\n[other]\na = 1\n"
    assert linked.read_bytes() == codex.read_bytes()


def test_trusting_the_parent_does_not_count(tmp_path, codex):
    pp = _pp(tmp_path)
    codex.write_bytes(f"[projects.'{str(pp.root).lower()}']\ntrust_level = \"trusted\"\n".encode())
    assert P.codex_trusted(pp.clean) is False


def test_apostrophe_in_clean_path_produces_valid_toml(tmp_path, codex):
    pp = _pp(tmp_path / "owner's workspace")
    before = b'\xef\xbb\xbfmodel = "custom"\r\n'
    codex.write_bytes(before)
    P.ensure_codex_trust(pp.clean)
    contents = codex.read_bytes()
    assert contents.startswith(before)
    projects = tomllib.loads(contents.decode("utf-8-sig"))["projects"]
    assert len(projects) == 1
    key, settings = next(iter(projects.items()))
    assert key.replace("\\", "/") == pp.clean.resolve().as_posix().lower()
    assert settings == {"trust_level": "trusted"}
    assert P.codex_trusted(pp.clean) is True
    assert P.ensure_codex_trust(pp.clean) is None and codex.read_bytes() == contents


def test_escaped_project_table_is_updated_in_place(tmp_path, codex):
    pp = _pp(tmp_path / "owner's workspace")
    key = str(pp.clean.resolve()).lower()
    before = f'[projects.{json.dumps(key)}]\n"trust_level" = "untrusted" # note\nextra = true\n'
    codex.write_bytes(before.encode())
    P.ensure_codex_trust(pp.clean)
    after = codex.read_bytes().decode()
    assert after == before.replace('"untrusted"', '"trusted"')
    assert P.codex_trusted(pp.clean) is True


def test_invalid_global_toml_is_preserved_and_reported(tmp_path, codex):
    from airlock import doctor
    pp = _pp(tmp_path)
    before = b'model = "missing end quote\n'
    codex.write_bytes(before)
    out = P.write_clean_deny_rules(pp)
    assert codex.read_bytes() == before
    assert any(str(codex) in line and "TOML" in line for line in out)
    cfg = type("C", (), {"projects_root": tmp_path / "projects"})()
    checks = []
    doctor._codex_trust_checks(cfg, True, checks.append)
    assert [c.status for c in checks] == ["WARN"] and "TOML" in checks[0].detail
    assert codex.read_bytes() == before


def test_no_codex_home_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "missing"))
    P.write_clean_deny_rules(_pp(tmp_path))
    assert not (tmp_path / "missing").exists()


def test_doctor_warns_and_fix_trusts(tmp_path, monkeypatch):
    from airlock import doctor
    pp = _pp(tmp_path)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "later"))
    P.write_clean_deny_rules(pp)
    (tmp_path / "later").mkdir()
    cfg = type("C", (), {"projects_root": tmp_path / "projects"})()
    checks = []
    doctor._codex_trust_checks(cfg, False, checks.append)
    assert [c.status for c in checks] == ["WARN"] and "doctor --fix" in checks[0].detail
    checks.clear()
    doctor._codex_trust_checks(cfg, True, checks.append)
    assert [c.status for c in checks] == ["FIXED"] and P.codex_trusted(pp.clean) is True
    checks.clear()
    doctor._codex_trust_checks(cfg, False, checks.append)
    assert checks == []


@pytest.fixture(scope="module")
def _module_codex_home():
    return os.environ.get("CODEX_HOME")


def test_module_fixture_sees_isolated_codex_home(_module_codex_home):
    assert _module_codex_home
    assert Path(_module_codex_home) != Path.home() / ".codex"
    assert not Path(_module_codex_home).exists()
