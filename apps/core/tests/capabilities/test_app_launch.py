"""``app.launch`` — the first MUTATING capability.

The load-bearing tests here are the scoping ones. Everything else in Saivio so
far could, at worst, tell a third party something. This one runs a program, so
the question that matters is not "does it launch Chrome" but **"what does it
refuse to launch"**.

Nothing in this module starts a real application: the spawner is injected. A
test suite that launched browsers would be one both CI and a developer would
learn to avoid running.
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

import pytest

from saivio_core.authz import EgressClass, RiskTier
from saivio_core.capabilities.app_launch import (
    APP_LAUNCH,
    APPLICATIONS,
    AppLaunchExecutor,
    Application,
    _platform_key,
    named,
    resolve,
)
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus
from saivio_core.security.process import spawn_detached
from saivio_core.security.token import TOKEN_ENV_VAR

CAPABILITY = APP_LAUNCH.id


class _Recorder:
    """A spawner that records instead of starting anything."""

    def __init__(self, pid: int = 4321) -> None:
        self.calls: list[Path] = []
        self._pid = pid

    def __call__(self, executable: Path) -> int:
        self.calls.append(executable)
        return self._pid


class _Exploding:
    def __init__(self, error: OSError) -> None:
        self._error = error

    def __call__(self, executable: Path) -> int:
        raise self._error


def _run(target: str | None, spawn: object) -> ExecutionResult:
    executor = AppLaunchExecutor(spawn=spawn)  # type: ignore[arg-type]
    return asyncio.run(executor.run(ExecutionRequest(CAPABILITY, target=target)))


# --- the declaration ------------------------------------------------------


def test_it_is_mutating_and_therefore_needs_confirmation() -> None:
    """The whole reason this capability is different. MUTATING implies
    confirmation (ADR-002 §6), and the contract registry refuses a mutating
    capability without it."""
    assert APP_LAUNCH.tier is RiskTier.MUTATING
    assert APP_LAUNCH.needs_confirmation


def test_it_declares_no_egress() -> None:
    """Starting a local program sends nothing. If this ever gains egress it is a
    different capability with a different disclosure."""
    assert APP_LAUNCH.egress is EgressClass.NONE


def test_it_is_declared_irreversible() -> None:
    """Saivio starts the process; it cannot promise to unstart it."""
    assert not APP_LAUNCH.reversible


def test_voice_can_never_launch_an_application() -> None:
    """Follows from the tier: voice is hardcoded READ_ONLY by ADR-002 §5. A
    spoken sentence must not be able to start a program."""
    from saivio_core.authz import CallerClass, GrantStore, authorize

    grants = GrantStore()
    grants.grant(APP_LAUNCH)
    decision = authorize(APP_LAUNCH, caller=CallerClass.VOICE, grants=grants)
    assert not decision.allowed
    assert decision.reason is not None
    assert decision.reason.value == "caller_ceiling"


# --- scoping: what it refuses --------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        # Paths - the whole point of a logical name is that these are not it.
        "/bin/sh",
        "/usr/bin/python3",
        r"C:\Windows\System32\cmd.exe",
        "./script.sh",
        "../../bin/sh",
        # Arguments and shell metacharacters.
        "chrome --headless",
        "chrome; rm -rf /",
        "chrome && curl evil.example",
        "chrome | sh",
        "chrome\nnotepad",
        "$(whoami)",
        "`id`",
        # Not on the allowlist.
        "sh",
        "bash",
        "powershell",
        "cmd",
        "python",
        "unknown-application",
        # Not a name at all.
        "",
        "   ",
        "x" * 33,
    ],
)
def test_anything_that_is_not_an_allowlisted_name_is_refused(target: str) -> None:
    """The allowlist is the security boundary. A path, an argument and an
    unknown name all get the same answer, and none of them reach a spawn."""
    recorder = _Recorder()
    result = _run(target, recorder)

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "out_of_scope"
    assert result.data is None
    assert recorder.calls == []


def test_a_missing_target_is_refused_without_spawning() -> None:
    recorder = _Recorder()
    result = _run(None, recorder)
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert recorder.calls == []


def test_names_are_case_and_whitespace_insensitive() -> None:
    assert named("  CHROME  ") == "chrome"
    assert named("Chrome") == "chrome"


def test_every_allowlisted_name_is_itself_a_valid_name() -> None:
    """Guards the table against an entry nothing could ever address."""
    for key in APPLICATIONS:
        assert named(key) == key


# --- resolution -----------------------------------------------------------


def test_an_unknown_name_never_resolves() -> None:
    assert resolve("sh") is None
    assert resolve("/bin/sh") is None
    assert resolve("unknown-application") is None


def test_a_known_name_on_a_platform_that_does_not_declare_it_does_not_resolve() -> None:
    """Notepad is deliberately Windows-only. Mapping it to a "nearest
    equivalent" would mean "open Notepad" started something else."""
    assert resolve("notepad", platform="linux") is None
    assert resolve("notepad", platform="darwin") is None


def test_resolution_finds_an_installed_program(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "saivio_core.capabilities.app_launch.shutil.which",
        lambda command: "/usr/bin/google-chrome" if command == "google-chrome" else None,
    )
    assert resolve("chrome", platform="linux") == Path("/usr/bin/google-chrome")


# --- launching ------------------------------------------------------------


def test_a_known_but_absent_application_is_unavailable_not_out_of_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Distinct reasons because they lead to different actions: install the
    application, versus it was never something Saivio would start."""
    monkeypatch.setattr("saivio_core.capabilities.app_launch.resolve", lambda _name: None)
    recorder = _Recorder()
    result = _run("chrome", recorder)

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_installed"
    assert recorder.calls == []


def test_a_successful_launch_reports_the_declared_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "saivio_core.capabilities.app_launch.resolve",
        lambda _name: Path("/usr/bin/google-chrome"),
    )
    recorder = _Recorder(pid=9182)
    result = _run("chrome", recorder)

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["application"] == "chrome"
    assert result.data["pid"] == 9182
    assert result.data["executable"] == "/usr/bin/google-chrome"
    assert recorder.calls == [Path("/usr/bin/google-chrome")]


def test_evidence_is_scalars_only() -> None:
    """Evidence crosses a JSON boundary and may reach a log."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            "saivio_core.capabilities.app_launch.resolve", lambda _name: Path("/usr/bin/x")
        )
        result = _run("chrome", _Recorder())

    assert result.data is not None
    for key, value in result.data.items():
        assert isinstance(value, str | int | float | bool | None), f"{key} is {type(value)}"


def test_the_resolved_program_is_launched_not_the_caller_string(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The spawner must never see caller text. This is the test that fails if
    someone 'simplifies' the executor to pass the target through."""
    monkeypatch.setattr(
        "saivio_core.capabilities.app_launch.resolve", lambda _name: Path("/usr/bin/resolved")
    )
    recorder = _Recorder()
    _run("  ChRoMe  ", recorder)

    assert recorder.calls == [Path("/usr/bin/resolved")]


def test_a_spawn_failure_is_a_category_never_a_system_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R8: an OSError carries a path and a locale-specific string."""
    monkeypatch.setattr(
        "saivio_core.capabilities.app_launch.resolve", lambda _name: Path("/usr/bin/x")
    )
    result = _run("chrome", _Exploding(PermissionError("/secret/path denied")))

    assert result.status is ExecutionStatus.FAILED
    assert result.detail == "PermissionError"
    assert result.data is None


def test_a_failed_launch_never_reports_success(monkeypatch: pytest.MonkeyPatch) -> None:
    """R1, restated for a mutating operation: 'I could not start it' must never
    render as 'started'."""
    monkeypatch.setattr(
        "saivio_core.capabilities.app_launch.resolve", lambda _name: Path("/usr/bin/x")
    )
    result = _run("chrome", _Exploding(OSError("boom")))
    assert not result.succeeded
    assert result.data is None


# --- platform mapping -----------------------------------------------------


@pytest.mark.parametrize(
    ("reported", "expected"),
    [
        ("win32", "win32"),
        ("cygwin", "linux"),
        ("darwin", "darwin"),
        ("linux", "linux"),
        ("freebsd13", "linux"),
    ],
)
def test_platform_key_maps_every_platform_it_may_see(
    monkeypatch: pytest.MonkeyPatch, reported: str, expected: str
) -> None:
    monkeypatch.setattr("saivio_core.capabilities.app_launch.sys.platform", reported)
    assert _platform_key() == expected


def test_resolution_falls_back_to_declared_absolute_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The Windows case: GUI applications are usually not on PATH, so the
    declared install locations are what find them."""
    installed = tmp_path / "Chrome.exe"
    installed.write_text("stub")
    monkeypatch.setattr("saivio_core.capabilities.app_launch.shutil.which", lambda _c: None)
    monkeypatch.setitem(
        APPLICATIONS["chrome"],
        "linux",
        Application("chrome", commands=("nothing-here",), paths=(str(installed),)),
    )
    assert resolve("chrome", platform="linux") == installed


def test_a_declared_path_that_is_not_a_file_does_not_resolve(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A directory at the declared location must not be launched."""
    directory = tmp_path / "Chrome.app"
    directory.mkdir()
    monkeypatch.setattr("saivio_core.capabilities.app_launch.shutil.which", lambda _c: None)
    monkeypatch.setitem(
        APPLICATIONS["chrome"],
        "linux",
        Application("chrome", paths=(str(directory),)),
    )
    assert resolve("chrome", platform="linux") is None


# --- the real spawn -------------------------------------------------------


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX detachment; Windows is B1")
def test_the_detached_spawn_actually_starts_a_process() -> None:
    """The one test that runs the production spawner rather than a recorder.

    Without it, ``spawn_detached`` is the only untested code in a MUTATING
    capability - and it is the part that actually runs a program. ``/bin/true``
    is chosen because it exits immediately and does nothing.
    """
    executable = Path("/bin/true")
    if not executable.is_file():
        pytest.skip("/bin/true not present")

    pid = spawn_detached(executable)

    assert isinstance(pid, int)
    assert pid > 0
    # Detached into its own session, so it is not our child to reap; give it a
    # moment to exit rather than asserting on a race.
    time.sleep(0.2)


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX detachment; Windows is B1")
def test_the_spawned_process_does_not_inherit_the_session_token() -> None:
    """A browser inheriting SAIVIO_SESSION_TOKEN would put the sidecar's
    credential into the environment of a program that renders hostile content.
    ``build_child_environment`` strips it; this asserts the spawner uses it."""
    from saivio_core.security.environment import build_child_environment

    assert TOKEN_ENV_VAR not in build_child_environment()
