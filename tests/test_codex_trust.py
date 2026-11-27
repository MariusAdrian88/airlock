"""Codex trust for the clean folder (the user's Codex config, CODEX_HOME)."""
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
    assert P.codex_trusted(pp.clean) is False
    P.ensure_codex_trust(pp.clean)
    assert codex.read_text("utf-8") == f"[projects.'{key}']\ntrust_level = \"trusted\"\n[other]\na = 1\n"


def test_trusting_the_parent_does_not_count(tmp_path, codex):
    pp = _pp(tmp_path)
    codex.write_bytes(f"[projects.'{str(pp.root).lower()}']\ntrust_level = \"trusted\"\n".encode())
    assert P.codex_trusted(pp.clean) is False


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
