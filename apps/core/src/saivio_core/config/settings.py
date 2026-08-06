"""Typed configuration, loaded once from the environment (closes C3).

Two scopes, and the distinction is the important part
-----------------------------------------------------
**Core configuration** is what the process needs to run at all. Missing or
malformed core configuration raises at load, before a socket exists - the same
fail-closed posture as a missing session token.

**Capability configuration** is what one capability needs. Missing capability
configuration does **not** stop the process. It makes that capability
unavailable, and every other capability keeps working.

That distinction matters more than it looks. Treating a vendor API key as
required would make one third-party account a hard dependency of the entire
operating system: no VirusTotal key, no file hashing, no anything. A local-first
assistant that refuses to boot because a cloud service was not configured has the
dependency exactly backwards.

The consequence is a rule for capability authors: absent configuration is
reported as ``ExecutionStatus.UNAVAILABLE``, which already means "a precondition
the caller can fix". It is never ``FAILED``, and it is never a silent success
with an empty answer (R1).

Why environment variables and nothing else, for now
----------------------------------------------------
No file format, no layering, no hot reload. C3 was deferred precisely so the
knobs would be discovered rather than guessed, and exactly one consumer exists.
A config file becomes worth adding when a user needs to set something they
cannot set in the environment; adding it now would mean inventing a schema for
settings nobody has asked for.

Environment reading is confined to this module, enforced by ruff's banned-api
rule rather than by convention - the same mechanism that keeps ``subprocess``
behind ``run_child``. A scattered ``os.getenv`` is how a secret ends up read in
one place, logged in another, and never registered for redaction.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field

from saivio_core.config.secret import Secret

__all__ = [
    "ENV_PREFIX",
    "CapabilitySettings",
    "ConfigError",
    "Settings",
    "load_settings",
]

#: Every setting this project reads is namespaced, so a variable set for some
#: other program cannot be picked up by accident.
ENV_PREFIX = "SAIVIO_"

#: Read but deliberately not stored here: the session token is bootstrapped by
#: ``security.environment`` and scrubbed immediately (ADR-001 §5.1). Holding a
#: second copy in a long-lived settings object would defeat the scrubbing.
_EXCLUDED = frozenset({"SAIVIO_TOKEN"})


class ConfigError(Exception):
    """Configuration is present but unusable.

    Raised only for *core* configuration. A capability whose settings are absent
    is unavailable, not fatal - see the module docstring.
    """


@dataclass(frozen=True, slots=True)
class CapabilitySettings:
    """Settings for one capability, and whether it can run at all.

    ``available`` exists so a capability can be asked "could you run?" without
    anyone having to catch an exception to find out. An absent API key is an
    ordinary, expected state - most users will not have configured most vendors -
    so it is a value, not an error.
    """

    capability_id: str
    secret: Secret | None = None
    endpoint: str | None = None
    timeout_seconds: float | None = None

    @property
    def available(self) -> bool:
        """Whether the capability has what it needs to attempt an operation."""
        return self.secret is not None

    @property
    def unavailable_reason(self) -> str | None:
        """A short, stable category for an ``ExecutionResult`` detail.

        Never prose and never the setting's value - it travels into telemetry and
        into a response body (R8).
        """
        return None if self.available else "not_configured"


@dataclass(frozen=True, slots=True)
class Settings:
    """Everything the process was configured with.

    Immutable and loaded once. A mutable settings object is global mutable state
    by another name: any import could reconfigure the boundary at any time, which
    is the same reason there is no global logger.
    """

    capabilities: Mapping[str, CapabilitySettings] = field(default_factory=dict)

    def for_capability(self, capability_id: str) -> CapabilitySettings:
        """Settings for one capability, or an unconfigured placeholder.

        Never raises and never returns ``None``. A caller that has to handle both
        "no settings object" and "settings with nothing in it" will eventually
        handle only one of them.
        """
        existing = self.capabilities.get(capability_id)
        if existing is not None:
            return existing
        return CapabilitySettings(capability_id=capability_id)

    def protect_all_in(self, sink: object) -> int:
        """Register every secret with a ``SecretRegistry``.

        Called once at startup, before anything can log. Returns the count so a
        caller can assert that registration actually happened rather than
        assuming it - the failure mode is silent, and it is the failure mode that
        puts a key in a log file.
        """
        registered = 0
        for settings in self.capabilities.values():
            if settings.secret is not None:
                settings.secret.protect_in(sink)
                registered += 1
        return registered


def _env_key(capability_id: str, suffix: str) -> str:
    """``url.reputation.domain`` + ``API_KEY`` -> ``SAIVIO_URL_REPUTATION_DOMAIN_API_KEY``."""
    normalised = capability_id.upper().replace(".", "_").replace("-", "_")
    return f"{ENV_PREFIX}{normalised}_{suffix}"


def _read_timeout(raw: str, key: str) -> float:
    try:
        value = float(raw)
    except ValueError as error:
        raise ConfigError(f"{key} must be a number, got {raw!r}") from error
    if value <= 0:
        raise ConfigError(f"{key} must be positive, got {value}")
    return value


def load_settings(
    capability_ids: tuple[str, ...],
    env: Mapping[str, str] | None = None,
) -> Settings:
    """Read configuration for the given capabilities.

    ``env`` is passed in rather than always read from ``os.environ`` so this stays
    a pure function - the same reasoning as ``load_token``. It is the single
    decision point for what this process was configured with, and it must be
    testable without mutating global state.

    A malformed value raises; an absent one does not. "You set the timeout to
    ``banana``" is a mistake worth stopping for. "You have not configured
    VirusTotal" is Tuesday.
    """
    source = os.environ if env is None else env
    capabilities: dict[str, CapabilitySettings] = {}

    for capability_id in capability_ids:
        key_name = _env_key(capability_id, "API_KEY")
        endpoint_name = _env_key(capability_id, "ENDPOINT")
        timeout_name = _env_key(capability_id, "TIMEOUT")

        if key_name in _EXCLUDED:  # pragma: no cover - defensive
            raise ConfigError(f"{key_name} is reserved and cannot be a capability setting")

        raw_key = source.get(key_name)
        secret: Secret | None = None
        if raw_key is not None:
            stripped = raw_key.strip()
            if not stripped:
                # An empty value is a broken deployment, not an absent one: it
                # means something set the variable and produced nothing.
                raise ConfigError(f"{key_name} is set but empty")
            if stripped != raw_key:
                # Same reasoning as the session token: a stray newline means the
                # thing that set this is wrong, and silently trimming hides it
                # until it surfaces as an authentication failure against a vendor.
                raise ConfigError(f"{key_name} has leading or trailing whitespace")
            secret = Secret(stripped, name=key_name)

        raw_timeout = source.get(timeout_name)
        timeout = _read_timeout(raw_timeout, timeout_name) if raw_timeout else None

        endpoint = source.get(endpoint_name)
        if endpoint is not None and not endpoint.startswith("https://"):
            # Downgrading a credentialed call to plaintext must be impossible by
            # configuration. An override exists for pointing at a test server;
            # it is not reachable by setting a variable to "http://".
            raise ConfigError(f"{endpoint_name} must be an https:// URL")

        capabilities[capability_id] = CapabilitySettings(
            capability_id=capability_id,
            secret=secret,
            endpoint=endpoint,
            timeout_seconds=timeout,
        )

    return Settings(capabilities=capabilities)
