"""Shared pytest setup.

`--binary=<exe>` (or `--xbin=<folder>`) enables the `ghidra` integration tests, which drive
the real worker (JVM + Ghidra, minutes for the first analysis). Without either they are skipped.

Write it as `--binary=<exe>` (with the equals sign). With `--binary <exe>` pytest does not
yet know the option takes a value, so it treats <exe> as a test path, derives the rootdir
and ini file from the exe's folder, and never loads pyproject.toml or this conftest:
hence "unrecognized arguments: --binary".
"""

from __future__ import annotations

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--binary", action="store", default=None,
                     help="path to a PE file for the Ghidra integration tests (-m ghidra)")


    parser.addoption("--xbin", action="store", default=None,
                     help="folder with an exe and a DLL it imports (cross-binary Ghidra test); "
                          "pass with = like --binary")
    parser.addoption("--realdata", action="store_true", default=False,
                     help="run the real-data suite (-m realdata): downloads pinned open-source targets "
                          "and runs real Ghidra on them (tests/realdata/README.md)")
    parser.addoption("--realdata-cache", action="store", default=None,
                     help="folder for the downloads of the real-data suite "
                          "(default: <airlock data dir>/realdata)")


@pytest.hookimpl(tryfirst=True)
def pytest_cmdline_main(config: pytest.Config) -> None:
    # Ghidra integration runs start a JVM per worker and share Ghidra projects: run them serially.
    if (config.getoption("--binary") or config.getoption("--xbin") or config.getoption("--realdata")) and hasattr(config.option, "numprocesses"):
        config.option.numprocesses = 0
        config.option.dist = "no"


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "ghidra: needs a Ghidra install and --binary <exe>")
    config.addinivalue_line("markers", "realdata: downloads open-source targets and runs real Ghidra; needs --realdata")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if config.getoption("--binary") or config.getoption("--xbin"):
        return  # tests lacking their own option skip through their fixture
    skip = pytest.mark.skip(reason="needs --binary <exe> or --xbin <folder> (Ghidra integration test)")
    for item in items:
        if "ghidra" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def binary_path(request: pytest.FixtureRequest) -> str:
    path = request.config.getoption("--binary")
    if not path:
        pytest.skip("needs --binary <exe>")
    return path


@pytest.fixture(scope="session")
def xbin_dir(request: pytest.FixtureRequest) -> str:
    path = request.config.getoption("--xbin")
    if not path:
        pytest.skip("needs --xbin=<folder with an exe and a DLL it imports>")
    return path


@pytest.fixture(scope="session", autouse=True)
def _isolated_codex_home(tmp_path_factory):
    """Never let a test write into the user's real Codex config (project trust entries).

    Session scope so module/session fixtures are covered too. The folder does not exist,
    so ``codex_user_config()`` returns None and nothing is written.
    """
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("CODEX_HOME", str(tmp_path_factory.mktemp("codex_home_unused") / "none"))
        yield
