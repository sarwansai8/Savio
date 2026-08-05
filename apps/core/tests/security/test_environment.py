"""Tests for environment isolation (ADR-001 sections 5.1 and 6.3).

Covers test-plan rows A3 and A4. A4 is the important one: it spawns a real
child process and inspects the environment that child actually received.
Asserting on the dictionary we constructed would only prove our own arithmetic;
the guarantee is about what the operating system handed to the child.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from saivio_core.security import (
    ChildEnvironmentError,
    bootstrap_session_token,
    build_child_environment,
    generate_token,
    run_child,
    scrub_token,
)
from saivio_core.security.token import TOKEN_ENV_VAR, TokenMissingError

# Prints the child's own environment, one KEY=VALUE per line.
_DUMP_ENV = "import os;print('\\n'.join(f'{k}={v}' for k, v in os.environ.items()))"


def _child_environment(**kwargs: object) -> dict[str, str]:
    """Run a real child through the sanctioned launcher and return its env."""
    result = run_child(
        [sys.executable, "-c", _DUMP_ENV],
        cwd=Path.cwd(),
        **kwargs,  # type: ignore[arg-type]
    )
    assert result.succeeded, result.stderr
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


# --- scrubbing (A3) --------------------------------------------------------


def test_scrub_removes_the_credential() -> None:
    env = {TOKEN_ENV_VAR: generate_token(), "PATH": "/usr/bin"}
    scrub_token(env)
    assert TOKEN_ENV_VAR not in env
    assert env["PATH"] == "/usr/bin"


def test_scrub_is_idempotent() -> None:
    """Startup ordering changes must not turn this into a spurious failure."""
    env: dict[str, str] = {}
    scrub_token(env)
    scrub_token(env)
    assert TOKEN_ENV_VAR not in env


def test_bootstrap_loads_and_scrubs_in_one_step() -> None:
    secret = generate_token()
    env = {TOKEN_ENV_VAR: secret}
    token = bootstrap_session_token(env)
    assert token.verify(secret)
    assert TOKEN_ENV_VAR not in env


def test_bootstrap_leaves_environment_untouched_on_failure() -> None:
    env = {"PATH": "/usr/bin"}
    with pytest.raises(TokenMissingError):
        bootstrap_session_token(env)
    assert env == {"PATH": "/usr/bin"}


def test_bootstrap_scrubs_the_real_process_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The default path operates on os.environ, not just a passed dict."""
    monkeypatch.setenv(TOKEN_ENV_VAR, generate_token())
    bootstrap_session_token()
    assert TOKEN_ENV_VAR not in os.environ


# --- constructed child environments ----------------------------------------


def test_child_environment_excludes_the_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(TOKEN_ENV_VAR, generate_token())
    assert TOKEN_ENV_VAR not in build_child_environment()


def test_child_environment_excludes_unlisted_variables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Allowlist, not denylist: a variable added later is absent by default."""
    monkeypatch.setenv("SAIVIO_SOME_FUTURE_SETTING", "value")
    assert "SAIVIO_SOME_FUTURE_SETTING" not in build_child_environment()


def test_child_environment_excludes_proxy_variables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A scanner inheriting a proxy would route traffic the user did not
    consent to - and proxies capture loopback traffic on some setups."""
    monkeypatch.setenv("HTTPS_PROXY", "http://corp.proxy:8080")
    assert "HTTPS_PROXY" not in build_child_environment()


def test_child_environment_keeps_allowlisted_variables() -> None:
    parent = {"PATH": "/usr/bin", "LANG": "en_GB.UTF-8", "SECRET_THING": "x"}
    child = build_child_environment(parent=parent)
    assert child["PATH"] == "/usr/bin"
    assert child["LANG"] == "en_GB.UTF-8"
    assert "SECRET_THING" not in child


def test_explicit_extra_values_are_passed() -> None:
    child = build_child_environment(parent={}, extra={"SEMGREP_RULES": "/rules"})
    assert child["SEMGREP_RULES"] == "/rules"


def test_passing_the_credential_as_extra_is_refused() -> None:
    """A caller doing this has a bug; correcting it silently would hide it."""
    with pytest.raises(ChildEnvironmentError):
        build_child_environment(parent={}, extra={TOKEN_ENV_VAR: "anything"})


def test_passing_a_proxy_as_extra_is_refused() -> None:
    with pytest.raises(ChildEnvironmentError):
        build_child_environment(parent={}, extra={"HTTP_PROXY": "http://x"})


# --- A4: the guarantee, observed in a real child ---------------------------


def test_real_child_process_does_not_receive_the_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = generate_token()
    monkeypatch.setenv(TOKEN_ENV_VAR, secret)

    child_env = _child_environment()

    assert TOKEN_ENV_VAR not in child_env
    assert secret not in child_env.values()
    # The value must not appear under *any* name, in case it were copied.
    assert not [v for v in child_env.values() if secret in v]


def test_unsanitised_spawn_would_have_leaked_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Proves the control is load-bearing rather than incidentally satisfied.

    Without this, the A4 assertion above would still pass on a platform that
    happened not to inherit environments, and we would never know.
    """
    secret = generate_token()
    monkeypatch.setenv(TOKEN_ENV_VAR, secret)

    leaked = subprocess.run(  # noqa: S603 - deliberately unsanitised, for contrast
        [sys.executable, "-c", _DUMP_ENV],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )

    assert f"{TOKEN_ENV_VAR}={secret}" in leaked.stdout


# --- launcher behaviour ----------------------------------------------------


def test_argv_as_string_is_rejected() -> None:
    """A string would be read character by character on POSIX, and invites
    building command lines by concatenation.

    Note that ``str`` satisfies ``Sequence[str]``, so the type checker cannot
    catch this - which is exactly why the runtime guard exists.
    """
    with pytest.raises(ValueError, match="non-empty sequence"):
        run_child("echo hello", cwd=Path.cwd())


def test_empty_argv_is_rejected() -> None:
    with pytest.raises(ValueError, match="non-empty sequence"):
        run_child([], cwd=Path.cwd())


def test_timeout_is_reported_as_an_outcome_not_an_exception() -> None:
    """A timed-out scan is inconclusive, never clean (R1). Callers must handle
    it as data; an exception is easier to swallow than a field is to ignore."""
    result = run_child(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        cwd=Path.cwd(),
        timeout=0.5,
    )
    assert result.timed_out
    assert not result.succeeded


def test_nonzero_exit_is_not_success() -> None:
    result = run_child([sys.executable, "-c", "raise SystemExit(3)"], cwd=Path.cwd())
    assert result.returncode == 3
    assert not result.succeeded
    assert not result.timed_out


def test_successful_child_reports_success() -> None:
    result = run_child([sys.executable, "-c", "print('ok')"], cwd=Path.cwd())
    assert result.succeeded
    assert result.stdout.strip() == "ok"
