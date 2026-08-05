"""Environment isolation for the sidecar and its children.

Implements ADR-001 section 5.1 (credential destruction) and section 6.3
(sidecar-to-child trust boundary).

Why this module exists
----------------------
The sidecar's job is to run other programs - scanners, analysers, transcribers -
whose input is attacker-controlled by definition. On both Windows and POSIX a
child process inherits its parent's environment by default. Without the
controls here, remote code execution inside any scanner would hand the attacker
the root-of-trust credential, and the security engine would become the
escalation path.

Two independent controls, deliberately not one:

1. **Scrub** - the credential is removed from the process environment
   immediately after loading, so there is nothing to inherit.
2. **Construct** - child environments are built from an allowlist rather than
   filtered from the parent, so a variable added later is absent by default
   instead of leaking by default.

The second is what actually holds. The first would be sufficient only if no
code ever reintroduced the value, which is not a property anyone can maintain
by attention alone.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable, Mapping, MutableMapping
from dataclasses import dataclass

from saivio_core.security.token import (
    TOKEN_ENV_VAR,
    SecurityBootstrapError,
    SessionToken,
    load_token,
)

__all__ = [
    "CHILD_ENV_ALLOWLIST",
    "CHILD_ENV_GRANTS",
    "ChildEnvironmentError",
    "EnvGrant",
    "bootstrap_session_token",
    "build_child_environment",
    "scrub_token",
]


@dataclass(frozen=True, slots=True)
class EnvGrant:
    """Justification for letting one variable cross into a child process.

    The allowlist is derived from these records rather than written alongside
    them, so a variable cannot be added without stating why it exists, why it
    is safe to expose, and which children need it. Undocumented "temporary"
    additions are the way an allowlist decays into an inherited environment.
    """

    why: str
    safe_because: str
    required_by: str


#: Every variable a child may receive, with its justification (R1 audit).
#:
#: Two standing rules for anything added here:
#:   * it must not carry a credential, a token, or a path the user has not
#:     already granted the child access to;
#:   * "a tool complained without it" is a symptom, not a justification -
#:     record *which* tool and *what* it could not do.
CHILD_ENV_GRANTS: Mapping[str, EnvGrant] = {
    "PATH": EnvGrant(
        why="Locates the executable and any helper binaries it invokes.",
        safe_because="Contains directory paths, not secrets, and the child "
        "runs as the same user who already controls them.",
        required_by="Every child. Without it, execution fails at spawn.",
    ),
    "PATHEXT": EnvGrant(
        why="Windows resolves extensionless commands through this list.",
        safe_because="A fixed list of file extensions.",
        required_by="Every Windows child; PATH lookup is incomplete without it.",
    ),
    "SystemRoot": EnvGrant(
        why="Windows loads core DLLs and initialises Winsock relative to it.",
        safe_because="A fixed system path, readable by every process anyway.",
        required_by="Every Windows child. Its absence surfaces later as "
        "unrelated socket errors, which is why it is set defensively below.",
    ),
    "SystemDrive": EnvGrant(
        why="Some Windows tooling composes paths from it.",
        safe_because="A drive letter.",
        required_by="Windows children that resolve system paths themselves.",
    ),
    "windir": EnvGrant(
        why="Legacy equivalent of SystemRoot, still consulted by some tools.",
        safe_because="A fixed system path.",
        required_by="Older Windows tooling.",
    ),
    "NUMBER_OF_PROCESSORS": EnvGrant(
        why="Scanners size their worker pools from it.",
        safe_because="An integer describing the machine, not the user.",
        required_by="trivy and semgrep, which otherwise default to one worker.",
    ),
    "PROCESSOR_ARCHITECTURE": EnvGrant(
        why="Selects the correct native binary or ruleset.",
        safe_because="An architecture identifier.",
        required_by="Tools shipping per-architecture components.",
    ),
    "LANG": EnvGrant(
        why="Determines the encoding a child uses for its output.",
        safe_because="A locale identifier.",
        required_by="semgrep and gitleaks; without it their output may be "
        "decoded as ASCII and mangle non-English findings.",
    ),
    "LC_ALL": EnvGrant(
        why="Overrides LANG where a tool respects only the POSIX variable.",
        safe_because="A locale identifier.",
        required_by="POSIX tooling.",
    ),
    "LC_CTYPE": EnvGrant(
        why="Character classification for tools that read it specifically.",
        safe_because="A locale identifier.",
        required_by="POSIX tooling on macOS in particular.",
    ),
    "TZ": EnvGrant(
        why="Timestamps in findings should match the user's clock.",
        safe_because="A timezone name; coarser than data the child already sees.",
        required_by="Any child emitting timestamps into a report.",
    ),
    "TMPDIR": EnvGrant(
        why="Scratch space for intermediates larger than memory.",
        safe_because="A directory path the child could otherwise derive.",
        required_by="trivy, which unpacks archives to disk.",
    ),
    "TEMP": EnvGrant(
        why="Windows spelling of TMPDIR.",
        safe_because="As TMPDIR.",
        required_by="Windows children.",
    ),
    "TMP": EnvGrant(
        why="Second Windows spelling; some tools read only this one.",
        safe_because="As TMPDIR.",
        required_by="Windows children.",
    ),
    "HOME": EnvGrant(
        why="POSIX tools locate their own configuration and caches under it.",
        safe_because="Grants no access the child does not already have - it "
        "runs as the user and can read the home directory regardless. Noted "
        "explicitly because it does expose the *location* of user config, "
        "including credential files for unrelated tools.",
        required_by="semgrep, which caches downloaded rules under it.",
    ),
}

#: Derived, never written by hand. Adding a name here is impossible without a
#: corresponding justification above.
CHILD_ENV_ALLOWLIST: frozenset[str] = frozenset(CHILD_ENV_GRANTS)

#: Never passed to a child even if explicitly requested. The credential is the
#: obvious one; proxy variables matter because a scanner inheriting them may
#: route traffic through a corporate proxy the user did not consent to.
CHILD_ENV_DENYLIST: frozenset[str] = frozenset(
    {
        TOKEN_ENV_VAR,
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    }
)


class ChildEnvironmentError(SecurityBootstrapError):
    """A child environment was requested that would leak a protected value."""


def scrub_token(env: MutableMapping[str, str]) -> None:
    """Remove the credential from ``env`` in place.

    Idempotent: scrubbing an already-scrubbed environment is not an error, so
    startup ordering changes cannot turn this into a spurious failure.
    """
    env.pop(TOKEN_ENV_VAR, None)


def bootstrap_session_token(
    env: MutableMapping[str, str] | None = None,
) -> SessionToken:
    """Load the credential and remove it from the environment, in one step.

    Loading and scrubbing are a single operation because separating them
    creates a window in which the value is both loaded and still inheritable -
    and a caller who forgets the second call leaves the escalation path open
    with no visible symptom.

    Raises whatever ``load_token`` raises. The environment is left untouched on
    failure, since the process is about to exit anyway (ADR-001 section 5.2).
    """
    target = os.environ if env is None else env
    token = load_token(target)
    scrub_token(target)
    return token


def build_child_environment(
    *,
    parent: Mapping[str, str] | None = None,
    extra: Mapping[str, str] | None = None,
    allow: Iterable[str] = CHILD_ENV_ALLOWLIST,
) -> dict[str, str]:
    """Construct an environment for a child process from an allowlist.

    Nothing is inherited implicitly. ``extra`` adds explicitly-chosen values -
    a scanner's config path, for instance - and is subject to the same
    denylist, so a caller cannot reintroduce the credential by accident or by
    a mistaken refactor.

    Raises ``ChildEnvironmentError`` rather than silently dropping a denied
    key: a caller trying to pass the credential to a child has a bug that
    should stop the operation, not be quietly corrected.
    """
    source = os.environ if parent is None else parent
    allowed = frozenset(allow) - CHILD_ENV_DENYLIST

    child = {key: source[key] for key in allowed if key in source}

    if extra:
        denied = sorted(set(extra) & CHILD_ENV_DENYLIST)
        if denied:
            raise ChildEnvironmentError(
                f"Refusing to pass protected variable(s) to a child process: {', '.join(denied)}."
            )
        child.update(extra)

    # Belt and braces: even if the allowlist or denylist were edited wrongly,
    # the credential never reaches a child.
    child.pop(TOKEN_ENV_VAR, None)

    if sys.platform == "win32" and "SystemRoot" not in child and "SystemRoot" in source:
        # Windows processes fail to initialise networking without SystemRoot,
        # in ways that surface as unrelated errors much later.
        child["SystemRoot"] = source["SystemRoot"]

    return child
