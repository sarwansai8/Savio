"""Configuration and secrets (closes C3).

The only module permitted to read the environment. Enforced by ruff's banned-api
rule rather than by convention, because a scattered ``os.getenv`` is how a secret
gets read in one place, logged in another, and never registered for redaction.
"""

from __future__ import annotations

from saivio_core.config.secret import REDACTED_SECRET, Secret
from saivio_core.config.settings import (
    ENV_PREFIX,
    CapabilitySettings,
    ConfigError,
    Settings,
    load_settings,
)

__all__ = [
    "ENV_PREFIX",
    "REDACTED_SECRET",
    "CapabilitySettings",
    "ConfigError",
    "Secret",
    "Settings",
    "load_settings",
]
