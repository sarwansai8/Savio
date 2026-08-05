"""Foundation tests.

These exist to prove the gate pipeline works before anything depends on it.
A gate that has never been observed failing is a gate nobody has tested.
"""

from __future__ import annotations

import re

import saivio_core

_SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def test_package_exposes_version() -> None:
    assert saivio_core.__version__ == "0.1.0"


def test_version_is_well_formed() -> None:
    """Packaging reads this string directly, so a malformed value breaks builds.

    Hatch resolves the distribution version from this module, which makes it the
    single source of truth - there is no second copy in pyproject.toml to drift
    from, only a format to hold to.
    """
    assert _SEMVER.match(saivio_core.__version__)


def test_public_surface_is_declared() -> None:
    """``__all__`` is the contract. Anything absent from it is internal."""
    assert saivio_core.__all__ == ["__version__"]
