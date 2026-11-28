"""Feature index: API/string tables, derivation (depth-2 callers, runtime exclusion, cross-binary),
coverage, agent features surviving re-derivation, schema v3 migration. Synthetic rows, invented names."""

from __future__ import annotations

import pytest

from airlock.index import store as store_mod
from airlock.index.store import Store
from airlock.projects import ProjectPaths
from airlock.server import features as fx


def fn(entry, name, state="auto", thunk=0, ns=None):
    return {"entry": entry, "name": name, "name_state": state, "is_thunk": thunk, "size": 0x20,
            "namespace": ns}


def build(st: Store):
    """Returns ids: app.exe (feature code), lib.dll (exports LibRead), msvcrt_rt.dll (runtime)."""
    app = st.upsert_binary("aa" * 32, "app.exe", pointer_size=4)
    lib = st.upsert_binary("bb" * 32, "lib.dll", pointer_size=4)
    rt = st.upsert_binary("cc" * 32, "msvcrt_rt.dll", pointer_size=4)
    st.insert_functions(app, [
        fn(0x401000, "WinMain", "user"),
        fn(0x401100, "FUN_a"), fn(0x401200, "FUN_b"), fn(0x401300, "FUN_c"), fn(0x401400, "FUN_d"),
        fn(0x401500, "FUN_cfg"), fn(0x401600, "FUN_reg"), fn(0x401700, "FUN_filter"),
        fn(0x401900, "FUN_g"),
        fn(0x401800, "ReadFile", "library", thunk=1), fn(0x401810, "LibRead", "library", thunk=1),
        fn(0x401A00, "FUN_gl"),
    ])
    st.insert_imports(app, [("KERNEL32.DLL", "ReadFile", None, 0x402000),
                            ("ADVAPI32.DLL", "RegOpenKeyExA", None, 0x402010),
                            ("lib.dll", "LibRead", None, 0x402020),
                            ("OPENGL32.DLL", "glBegin", None, 0x402030)])
    st.insert_strings(app, [(0x403000, "ascii", "settings.cfg"),
                            (0x403100, "ascii", "Brew Project (*.blg)|*.blg|All files|*.*"),
                            (0x403200, "ascii", "hello")])
    st.insert_edges(app, [
        (0x401104, 0x401800, "call"),          # FUN_a -> ReadFile thunk (seed: file-io)
        (0x401204, 0x401100, "call"),          # FUN_b -> FUN_a   depth 1
        (0x401304, 0x401200, "call"),          # FUN_c -> FUN_b   depth 2
        (0x401404, 0x401300, "call"),          # FUN_d -> FUN_c   depth 3: not included
        (0x401804, 0x402000, "jump"),          # thunk -> slot
        (0x401504, 0x403000, "read"),          # FUN_cfg refs "settings.cfg"
        (0x401604, 0x402010, "call_ind"),      # FUN_reg -> RegOpenKeyExA slot (config)
        (0x401704, 0x403100, "read"),          # FUN_filter refs the filter string
        (0x401904, 0x401810, "call"),          # FUN_g -> LibRead thunk
        (0x401814, 0x402020, "jump"),
        (0x401A04, 0x402030, "call_ind"),      # FUN_gl -> glBegin (graphics)
    ])
    st.link_edges(app)
    st.insert_functions(lib, [fn(0x1000, "FUN_lr"), fn(0x1100, "Impl")])
    st.insert_exports(lib, [("LibRead", 1, 0x1000)])
    st.insert_imports(lib, [("KERNEL32.DLL", "ReadFile", None, 0x2000)])
    st.insert_functions(lib, [fn(0x1200, "ReadFile", "library", thunk=1)])
    st.insert_edges(lib, [(0x1004, 0x1200, "call")])
    st.link_edges(lib)
    st.insert_functions(rt, [fn(0x500, "FUN_rt"), fn(0x600, "fopen", "library", thunk=1)])
    st.insert_edges(rt, [(0x504, 0x600, "call")])
    st.link_edges(rt)
    st.link_cross_binary(app, [lib, rt])
    return app, lib, rt


@pytest.fixture
def st(tmp_path):
    s = Store(tmp_path / "i.sqlite")
    yield s
    s.close()


def entries(st, key):
    """{(binary name, function name): (reason, depth)}"""
    names = {b.id: b.name for b in st.list_binaries()}
    return {(names[r["binary_id"]], r["name"]): (r["reason"], r["depth"]) for r in st.feature_entries(key)}


# -- tables -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("api,key", [
    ("CreateFileA", "file-io"), ("CreateFileW", "file-io"), ("ReadFile", "file-io"),
    ("__imp_WriteFile", "file-io"), ("_wfopen", "file-io"), ("fopen", "file-io"),
    ("CFile::Open", "file-io"), ("CreateFileMappingW", "file-io"), ("MapViewOfFile", "file-io"),
    ("GetOpenFileNameA", "file-io"), ("RegOpenKeyExA", "config"), ("RegSetValueExW", "config"),
    ("GetPrivateProfileStringA", "config"), ("WritePrivateProfileStringW", "config"),
    ("socket", "network"), ("connect", "network"), ("WSAStartup", "network"),
    ("InternetOpenA", "network"), ("WinHttpOpen", "network"), ("DeviceIoControl", "hardware"),
    ("SetupDiGetClassDevsW", "hardware"), ("HidD_GetAttributes", "hardware"),
    ("LoadLibraryA", "plugins"), ("GetProcAddress", "plugins"), ("CoCreateInstance", "plugins"),
    ("CreateWindowExW", "ui-window"), ("DialogBoxParamA", "ui-dialog"),
    ("CreateDialogIndirectParamW", "ui-dialog"), ("MessageBoxA", "ui-dialog"),
    ("LoadMenuA", "ui-menu"), ("TrackPopupMenu", "ui-menu"), ("wglCreateContext", "graphics"),
    ("glBegin", "graphics"), ("BitBlt", "ui-draw"), ("StretchBlt", "ui-draw"), ("TextOutA", "ui-draw"),
    ("GetKeyState", "ui-input"), ("SetTimer", "ui-input"), ("CDC::TextOut", "ui-draw"),
    ("CWnd::OnPaint", "ui-window"), ("CMenu::LoadMenu", "ui-menu"), ("GdiplusStartup", "graphics"),
    ("Direct3DCreate9", "graphics"), ("ChooseColorA", "ui-dialog"), ("CryptAcquireContextA", "licensing"),
    ("BCryptOpenAlgorithmProvider", "licensing"), ("GetSystemTime", "licensing"),
    ("CreateObject", "scripting"), ("_RegOpenKeyExA@20", "config"),
])
def test_api_table(api, key):
    assert fx.api_feature(api) == key


@pytest.mark.parametrize("name", ["global_counter", "RegisterWindowMessageA", "main", "", None])
def test_api_table_negative(name):
    assert fx.api_feature(name) is None


def test_string_patterns():
    rx = {"blg": fx._ext_regex("blg")}
    sf = fx.string_features
    assert "file-io" in sf("Docs (*.txt)|*.txt|All|*.*")
    assert "file-io" in sf("C:\\Temp\\out.dat")
    assert "config" in sf("Software\\Acme\\Brew")
    assert "config" in sf("brew.ini")
    assert "network" in sf("http://example.invalid/x")
    assert "network" in sf("COM3")
    assert "hardware" in sf("\\\\.\\Brewdev0")
    assert "plugins" in sf("plugins\\x.dll")
    assert "scripting" in sf("run.vbs")
    assert "graphics" in sf("logo.png")
    assert "licensing" in sf("Enter your serial number")
    assert "data-format:blg" in sf("Brew (*.blg)", rx) and "data-format:blg" in sf("x.BLG", rx)
    assert "data-format:blg" not in sf("blgx.blgx", rx)
    assert sf("hi") == [] and sf("hello world") == []


# -- derivation ---------------------------------------------------------------------------------------

def test_derive_imports_strings_and_callers(st):
    app, lib, rt = build(st)
    counts = fx.derive(st, runtime_ids={rt}, data_exts=["blg", "zzz"])
    fio = entries(st, "file-io")
    assert fio[("app.exe", "FUN_a")] == ("calls ReadFile", 0)
    assert fio[("app.exe", "FUN_b")] == ("caller of FUN_a", 1)
    assert fio[("app.exe", "FUN_c")] == ("caller of FUN_b", 2)
    assert ("app.exe", "FUN_d") not in fio                     # depth 3
    assert fio[("app.exe", "FUN_filter")][0].startswith('refs "Brew Project')
    assert fio[("lib.dll", "FUN_lr")] == ("calls ReadFile", 0)
    assert fio[("app.exe", "FUN_g")] == ("caller of FUN_lr", 1)  # across binaries (import thunk)
    assert ("app.exe", "ReadFile") not in fio                  # thunks are never entry points
    assert entries(st, "config")[("app.exe", "FUN_reg")] == ("calls RegOpenKeyExA", 0)
    assert ("app.exe", "FUN_cfg") in entries(st, "config")
    assert ("app.exe", "FUN_gl") in entries(st, "graphics")
    assert counts["file-io"] == len(fio)
    ev = {r["name"]: r["evidence"] for r in st.feature_entries("file-io")}
    assert ev["FUN_c"] == "calls ReadFile"                       # callers inherit the seed's evidence


def test_runtime_binaries_excluded(st):
    app, lib, rt = build(st)
    fx.derive(st, runtime_ids={rt})
    assert not any(b == "msvcrt_rt.dll" for b, _ in entries(st, "file-io"))
    fx.derive(st, runtime_ids=set())
    assert ("msvcrt_rt.dll", "FUN_rt") in entries(st, "file-io")


def test_same_name_runtime_does_not_hide_application_features(st, tmp_path):
    app, lib, rt = build(st)
    st.upsert_binary("cc" * 32, "lib.dll", pointer_size=4)
    pp = ProjectPaths(tmp_path, "demo")
    runtime = {"path": "vendor/lib.dll", "group": "runtime", "sha256": "cc" * 32}
    manifest = {"files": [runtime, {"path": "own/lib.dll", "group": "core", "sha256": "bb" * 32}]}
    fx.derive_project(pp, st, manifest)
    assert ("lib.dll", "FUN_lr") in entries(st, "file-io")
    assert ("lib.dll", "FUN_rt") not in entries(st, "file-io")
    del runtime["sha256"]
    assert fx.manifest_inputs(pp, st, manifest)[0] == set()
    runtime["path"] = "legacy/APP.EXE"
    assert fx.manifest_inputs(pp, st, manifest)[0] == {app}


def test_data_format_feature_from_manifest_extensions(st):
    app, lib, rt = build(st)
    counts = fx.derive(st, runtime_ids={rt}, data_exts=["blg", "zzz"])
    assert "data-format:blg" in counts and "data-format:zzz" not in counts   # zzz not in strings
    assert ("app.exe", "FUN_filter") in entries(st, "data-format:blg")
    assert st.get_feature("data-format:blg")["title"] == "Data format .blg"


def test_coverage_counts_named_functions(st):
    app, lib, rt = build(st)
    fx.derive(st, runtime_ids={rt})
    row = next(r for r in fx.stats(st) if r["key"] == "file-io")
    assert row["named"] == 0 and row["n"] >= 5
    with st.db:
        st.db.execute("UPDATE function SET name='read_cfg', name_state='user' WHERE name='FUN_a'")
        st.db.execute("UPDATE function SET name_state='user' WHERE name='FUN_b'")
    row2 = next(r for r in fx.stats(st) if r["key"] == "file-io")
    assert row2["named"] == 2 and row2["n"] == row["n"]
    assert fx.coverage(row2["n"], row2["named"]).startswith("named 2 of ")
    assert fx.coverage(0, 0) == "named 0 of 0"
    # a rename never changes the entry points: re-deriving gives the same keys and names resolve live
    fx.derive(st, runtime_ids={rt})
    assert entries(st, "file-io")[("app.exe", "read_cfg")][0] == "calls ReadFile"


def test_stable_keys_and_order(st):
    app, lib, rt = build(st)
    fx.derive(st, runtime_ids={rt}, data_exts=["blg"])
    keys = [r["key"] for r in fx.stats(st)]
    assert keys == sorted(keys, key=fx.feature_order)
    assert keys[0] == "file-io" and keys[-1] == "data-format:blg"
    assert set(keys) <= set(fx.FEATURES) | {"data-format:blg"}


def test_agent_feature_survives_rederive(st):
    app, lib, rt = build(st)
    fx.derive(st, runtime_ids={rt})
    st.define_feature("open-project-file", "Open a project file", "io, formats", "t")
    st.add_feature_entries("open-project-file", app, [("ram", 0x401000, "agent: Open a project file")])
    st.define_feature("config", "Settings (refined)", "", "t")           # refine an auto feature
    st.add_feature_entries("config", app, [("ram", 0x401000, "agent: entry")])
    before = fx.derive(st, runtime_ids={rt})
    f = st.get_feature("open-project-file")
    assert f["source"] == "agent" and f["topics"] == "io, formats"
    assert entries(st, "open-project-file") == {("app.exe", "WinMain"): ("agent: Open a project file", 0)}
    cfg = st.get_feature("config")
    assert cfg["source"] == "agent" and cfg["title"] == "Settings (refined)"
    assert ("app.exe", "WinMain") in entries(st, "config")                  # agent entry kept
    assert ("app.exe", "FUN_reg") in entries(st, "config")                  # auto entries refreshed
    assert before["config"] == len(entries(st, "config")) - 1
    fx.derive(st, runtime_ids={rt})
    assert len(entries(st, "config")) == before["config"] + 1               # idempotent


def test_clear_binary_data_drops_its_entries(st):
    app, lib, rt = build(st)
    fx.derive(st, runtime_ids={rt})
    st.clear_binary_data(lib)
    assert not any(b == "lib.dll" for b, _ in entries(st, "file-io"))


def test_hub_functions_are_not_expanded(st):
    app, lib, rt = build(st)
    callers = [fn(0x420000 + i * 0x40, f"FUN_hub{i}") for i in range(fx.MAX_FANIN + 5)]
    st.insert_functions(app, callers)
    st.insert_edges(app, [(0x420004 + i * 0x40, 0x401100, "call") for i in range(len(callers))])
    st.link_edges(app)
    fx.derive(st, runtime_ids={rt})
    fio = entries(st, "file-io")
    assert ("app.exe", "FUN_hub0") not in fio and ("app.exe", "FUN_a") in fio


# -- schema v3 ------------------------------------------------------------------------------------------

def test_migration_v2_to_v3(tmp_path):
    p = tmp_path / "old.sqlite"
    s = Store(p)
    b = s.upsert_binary("ab" * 32, "app.exe")
    with s.db:
        s.db.execute("DROP TABLE feature_entry")
        s.db.execute("DROP TABLE feature")
        s.set_meta("schema_version", "2")
    s.close()
    s = Store(p)
    assert s.schema_version == store_mod.SCHEMA_VERSION
    s.define_feature("k", "T", "", "t")
    s.add_feature_entries("k", b, [("ram", 0x10, "r")])
    assert s.feature_stats()[0]["n"] == 1
    assert s.get_binary_by_id(b).name == "app.exe"
    s.close()


# -- ui split, library functions are not seeds ----------------------------------------------------------

def build_ui(st: Store):
    """app.dll: one caller per UI API family, an MFC-named caller and a function only the MFC one calls."""
    b = st.upsert_binary("aa" * 32, "app.dll", pointer_size=4)
    apis = [("CreateWindowExA", "ui-window"), ("DialogBoxParamA", "ui-dialog"), ("LoadMenuA", "ui-menu"),
            ("BitBlt", "ui-draw"), ("GetKeyState", "ui-input"), ("MessageBoxA", "ui-dialog"),
            ("glBegin", "graphics")]
    st.insert_functions(b, [fn(0x1000 + i * 0x100, f"user_{k}") for i, (_a, k) in enumerate(apis)]
                        + [fn(0x3000, "OnPaint", ns="CWnd"), fn(0x3100, "helper"), fn(0x3200, "_crt_x")])
    st.insert_imports(b, [("USER32.DLL", a, None, 0x8000 + i * 0x10) for i, (a, _k) in enumerate(apis)])
    st.insert_edges(b, [(0x1000 + i * 0x100 + 4, 0x8000 + i * 0x10, "call_ind") for i in range(len(apis))]
                    + [(0x3004, 0x8000, "call_ind"),      # MFC-named OnPaint calls CreateWindowEx
                       (0x3104, 0x8010, "call_ind"),      # helper calls DialogBoxParam ...
                       (0x3204, 0x3100, "call"),          # ... and is only called from a CRT function
                       (0x3008, 0x3100, "call")])         # ... and from the MFC function
    st.link_edges(b)
    return b


def test_ui_split_seeds_and_library_not_seeds(st, capsys):
    b = build_ui(st)
    counts = fx.derive(st, runtime_ids=set())
    assert "ui" not in counts
    got = {k: {n for (_b, n) in entries(st, k)} for k in counts}
    assert got["ui-window"] == {"user_ui-window"}              # OnPaint (MFC name) is not a seed
    assert got["ui-dialog"] == {"user_ui-dialog"}              # helper: only library callers -> library
    assert got["ui-menu"] == {"user_ui-menu"} and got["ui-draw"] == {"user_ui-draw"}
    assert got["ui-input"] == {"user_ui-input"} and got["graphics"] == {"user_graphics"}
    assert all(r[1] == 0 for k in ("ui-window", "ui-dialog") for r in entries(st, k).values())
    for k in ("ui-window", "ui-dialog", "ui-menu", "ui-draw", "ui-input", "graphics"):
        assert fx.feature_title(k) and k in fx.FEATURES
    with capsys.disabled():
        print("\n[features] " + ", ".join(f"{k}={counts[k]}" for k in sorted(counts)))
    assert fx.dropped(st) == {}


def test_cap_still_applies_per_split_feature(st, monkeypatch):
    monkeypatch.setattr(fx, "MAX_ENTRIES", 3)
    b = st.upsert_binary("aa" * 32, "big.dll", pointer_size=4)
    st.insert_functions(b, [fn(0x1000 + i * 0x100, f"f{i}") for i in range(6)])
    st.insert_imports(b, [("USER32.DLL", "SetTimer", None, 0x8000)])
    st.insert_edges(b, [(0x1000 + i * 0x100 + 4, 0x8000, "call_ind") for i in range(6)])
    st.link_edges(b)
    assert fx.derive(st, runtime_ids=set())["ui-input"] == 3
    assert fx.dropped(st) == {"ui-input": 3}


# -- weak (ubiquitous) seeds, ui-controls, capped lists ----------------------------------------------------

@pytest.mark.parametrize("name,want", [
    ("CreateWindowExA", ("ui-window", False)), ("DefWindowProcA", ("ui-window", False)),
    ("RegisterClassA", ("ui-window", False)), ("LoadStringA", ("ui-window", True)),
    ("SendMessageA", ("ui-controls", True)), ("GetWindowTextW", ("ui-controls", True)),
    ("ShowWindow", ("ui-controls", True)), ("GetDlgItem", ("ui-dialog", True)),
    ("DialogBoxParamA", ("ui-dialog", False)), ("GetDC", ("ui-draw", True)), ("BitBlt", ("ui-draw", False)),
    ("CWnd::CreateEx", ("ui-window", False)), ("CWnd::DestroyWindow", ("ui-window", False)),
    ("CWnd::~CWnd", ("ui-window", True)), ("CWnd::FromHandle", ("ui-window", True)),
    ("CWnd::ShowWindow", ("ui-controls", True)), ("CWnd::GetWindowTextA", ("ui-controls", True)),
    ("CDialog::~CDialog", ("ui-dialog", True)), ("CDialog::OnInitDialog", ("ui-dialog", False)),
    ("CView::~CView", ("ui-window", True)), ("CView::OnInitialUpdate", ("ui-window", False)),
    ("ReadFile", ("file-io", False)), ("FUN_x", None), ("CWnd", None),
])
def test_api_class(name, want):
    assert fx.api_class(name) == want


def build_weak(st: Store):
    """strong_fn calls CreateWindowEx, weak_fn calls SendMessage; each has a caller (depth 1)."""
    b = st.upsert_binary("aa" * 32, "app.dll", pointer_size=4)
    st.insert_functions(b, [fn(0x1000, "strong_fn"), fn(0x1100, "weak_fn"), fn(0x1200, "strong_up"),
                            fn(0x1300, "weak_up"), fn(0x1400, "both_fn"), fn(0x1500, "both_up")])
    st.insert_imports(b, [("USER32.DLL", "CreateWindowExA", None, 0x8000),
                          ("USER32.DLL", "SendMessageA", None, 0x8010)])
    st.insert_edges(b, [(0x1004, 0x8000, "call_ind"), (0x1104, 0x8010, "call_ind"),
                        (0x1204, 0x1000, "call"), (0x1304, 0x1100, "call"),
                        (0x1404, 0x8000, "call_ind"), (0x1408, 0x8010, "call_ind"), (0x1504, 0x1400, "call")])
    st.link_edges(b)
    return b


def test_weak_seeds_do_not_expand(st):
    build_weak(st)
    counts = fx.derive(st, runtime_ids=set())
    win = {n: v for (_b, n), v in entries(st, "ui-window").items()}
    ctl = {n: v for (_b, n), v in entries(st, "ui-controls").items()}
    assert set(win) == {"strong_fn", "strong_up", "both_fn", "both_up"}
    assert win["strong_fn"][1] == 0 and win["strong_up"][1] == 1 and win["both_up"][1] == 1
    assert set(ctl) == {"weak_fn", "both_fn"}                      # weak_up is not listed
    assert counts["ui-window"] == 4 and counts["ui-controls"] == 2


def test_strong_seeds_rank_before_weak_when_capped(st, monkeypatch):
    monkeypatch.setattr(fx, "MAX_ENTRIES", 2)
    b = st.upsert_binary("aa" * 32, "app.dll", pointer_size=4)
    st.insert_functions(b, [fn(0x1000 + i * 0x100, f"w{i}") for i in range(4)] + [fn(0x2000, "s")])
    st.insert_imports(b, [("USER32.DLL", "LoadStringA", None, 0x8000), ("USER32.DLL", "CreateWindowExA", None, 0x8010)])
    st.insert_edges(b, [(0x1000 + i * 0x100 + 4, 0x8000, "call_ind") for i in range(4)] + [(0x2004, 0x8010, "call_ind")])
    st.link_edges(b)
    assert fx.derive(st, runtime_ids=set())["ui-window"] == 2
    assert ("app.dll", "s") in entries(st, "ui-window")             # the strong seed survives the cap
    assert fx.dropped(st) == {"ui-window": 3}


def test_size_text_capped_says_total_and_ranked():
    r = {"seeds": 5, "n": 10}
    assert fx.size_text(r) == "seeds 5, total 10"
    t = fx.size_text(r, 7)
    assert "total at least 17" in t and "ranked top 10 listed" in t and f"cap {fx.MAX_ENTRIES}" in t


def test_features_version_stale_until_derived(st):
    assert fx.stale(st)
    build_weak(st)
    fx.derive(st, runtime_ids=set())
    assert not fx.stale(st)
    with st.db:
        st.set_meta(fx.FEATURES_VERSION_META, str(fx.FEATURES_VERSION - 1))
    assert fx.stale(st)


def test_extended_mfc_classes_are_library():
    assert fx.lib_family("COleControlSite::Foo", None, "auto") is None
    assert fx.lib_family("Foo", "COleControlSite", "auto") == "MFC"
    assert fx.lib_family("Foo", "CMainFrame", "auto") is None


@pytest.mark.parametrize("name,want", [
    ("_malloc", "CRT"), ("__strlen_sse2", "CRT"), ("_stricmp", "CRT"), ("_beginthreadex", "CRT"),
    ("_wfopen", "CRT"), ("_fclose_nolock", "CRT"), ("_crtSomething", "CRT"), ("__ftol2", "CRT"),
    ("_do_work", None), ("_parse_config", None), ("__helper", None), ("_init_widget", None),
    ("_update_view", None), ("__thiscall_wrap", None),     # the program's own underscore names
])
def test_crt_underscore_names_need_a_known_crt_stem(name, want):
    assert fx.lib_family(name, None, "auto") == want
    assert fx.lib_family(name, None, "library") == (want or "lib")      # a Function ID hit stays library
