"""Proves the architectural rule is enforced, not merely documented (R3).

ADR-001 section 6.3 requires every child process to receive a constructed
environment. That is enforced by banning direct ``subprocess`` use outside the
sanctioned launcher - but a lint rule nobody has watched fail is indistinguishable
from a comment. These tests run ruff against synthetic sources and assert on the
outcome.

Ruff is invoked through our own launcher, which incidentally exercises it.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

from saivio_core.security import run_child

CORE_ROOT = Path(__file__).resolve().parents[2]

_BANNED_SOURCE = "import subprocess\n\nsubprocess.run(['echo', 'hi'], check=False)\n"


def _ruff_check(source: str, filename: str) -> tuple[int, str]:
    """Lint ``source`` as though it were saved at ``filename``.

    ``--stdin-filename`` matters: per-file ignores are path-based, so the path
    we claim decides whether the exemption applies.
    """
    result = run_child(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--no-cache",
            "--stdin-filename",
            filename,
            "-",
        ],
        cwd=CORE_ROOT,
        stdin_data=source,
    )
    return result.returncode, result.stdout + result.stderr


@pytest.fixture(autouse=True)
def _require_ruff() -> None:
    if shutil.which("ruff") is None and not (CORE_ROOT / "pyproject.toml").exists():
        pytest.skip("ruff unavailable")


def test_direct_subprocess_use_is_rejected_by_lint() -> None:
    """The rule fires for an ordinary module."""
    code, output = _ruff_check(_BANNED_SOURCE, "src/saivio_core/some_future_module.py")
    assert code != 0
    assert "TID251" in output


def test_the_sanctioned_launcher_is_exempt() -> None:
    """Positive control. Without this, a rule that banned the import
    everywhere would look identical to a correctly scoped one."""
    _code, output = _ruff_check(_BANNED_SOURCE, "src/saivio_core/security/process.py")
    assert "TID251" not in output, output


def test_os_system_is_rejected_by_lint() -> None:
    code, output = _ruff_check("import os\n\nos.system('echo hi')\n", "src/x.py")
    assert code != 0
    assert "TID251" in output


def test_os_popen_is_rejected_by_lint() -> None:
    code, output = _ruff_check("import os\n\nos.popen('echo hi')\n", "src/x.py")
    assert code != 0
    assert "TID251" in output


def test_the_rule_names_the_alternative() -> None:
    """A ban that does not say what to use instead gets worked around."""
    _, output = _ruff_check(_BANNED_SOURCE, "src/saivio_core/some_future_module.py")
    assert "run_child" in output
