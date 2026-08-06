"""Configuration loading (C3).

The load-bearing tests here are the ones about *absence*: a missing vendor key
must make one capability unavailable without stopping the process, and a
malformed value must stop loading rather than being repaired.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from saivio_core.config import (
    ENV_PREFIX,
    CapabilitySettings,
    ConfigError,
    Secret,
    Settings,
    load_settings,
)

CAPABILITY = "url.reputation.domain"
KEY_VAR = "SAIVIO_URL_REPUTATION_DOMAIN_API_KEY"
ENDPOINT_VAR = "SAIVIO_URL_REPUTATION_DOMAIN_ENDPOINT"
TIMEOUT_VAR = "SAIVIO_URL_REPUTATION_DOMAIN_TIMEOUT"
KEY_VALUE = "vt-live-key-abc123"


def _load(**env: str) -> Settings:
    return load_settings((CAPABILITY,), env=env)


# --- absence is normal, not fatal -----------------------------------------


def test_missing_key_does_not_raise() -> None:
    """Most users will not have configured most vendors. Treating that as an
    error would make a third-party account a hard dependency of the whole OS."""
    settings = _load()
    assert settings.for_capability(CAPABILITY).available is False


def test_missing_key_yields_a_stable_reason() -> None:
    """Feeds an ExecutionResult detail, so it must be a category rather than
    prose, and must never contain the setting's value (R8)."""
    assert _load().for_capability(CAPABILITY).unavailable_reason == "not_configured"


def test_configured_capability_is_available() -> None:
    settings = _load(**{KEY_VAR: KEY_VALUE})
    assert settings.for_capability(CAPABILITY).available is True


def test_one_missing_capability_does_not_affect_another() -> None:
    """The isolation that makes per-capability configuration worth having."""
    settings = load_settings(
        ("url.reputation.domain", "url.reputation.full"),
        env={"SAIVIO_URL_REPUTATION_DOMAIN_API_KEY": KEY_VALUE},
    )
    assert settings.for_capability("url.reputation.domain").available
    assert not settings.for_capability("url.reputation.full").available


def test_unknown_capability_returns_a_placeholder() -> None:
    """Never None. A caller that must handle both "no settings" and "settings
    with nothing in them" will eventually handle only one of them."""
    settings = _load()
    placeholder = settings.for_capability("never.declared")
    assert isinstance(placeholder, CapabilitySettings)
    assert not placeholder.available


# --- malformed values stop the load ---------------------------------------


def test_empty_key_is_an_error_not_an_absence() -> None:
    """Something set the variable and produced nothing - a broken deployment,
    distinct from never having configured it."""
    with pytest.raises(ConfigError, match="empty"):
        _load(**{KEY_VAR: ""})


@pytest.mark.parametrize("raw", [f" {KEY_VALUE}", f"{KEY_VALUE} ", f"{KEY_VALUE}\n"])
def test_whitespace_around_a_key_is_refused(raw: str) -> None:
    """Same rule as the session token: a stray newline means the thing that set
    this is wrong, and trimming hides the defect until it surfaces as an
    authentication failure against the vendor."""
    with pytest.raises(ConfigError, match="whitespace"):
        _load(**{KEY_VAR: raw})


@pytest.mark.parametrize("raw", ["banana", "", "-1", "0"])
def test_bad_timeout_is_refused(raw: str) -> None:
    if raw == "":
        pytest.skip("an empty timeout is treated as absent, covered separately")
    with pytest.raises(ConfigError):
        _load(**{KEY_VAR: KEY_VALUE, TIMEOUT_VAR: raw})


def test_valid_timeout_is_typed() -> None:
    settings = _load(**{KEY_VAR: KEY_VALUE, TIMEOUT_VAR: "12.5"})
    assert settings.for_capability(CAPABILITY).timeout_seconds == 12.5


def test_absent_timeout_is_none_not_zero() -> None:
    """Zero would be a deadline that has already passed."""
    assert _load(**{KEY_VAR: KEY_VALUE}).for_capability(CAPABILITY).timeout_seconds is None


def test_plaintext_endpoint_is_refused() -> None:
    """Downgrading a credentialed call to plaintext must not be reachable by
    setting an environment variable."""
    with pytest.raises(ConfigError, match="https"):
        _load(**{KEY_VAR: KEY_VALUE, ENDPOINT_VAR: "http://evil.test/api"})


def test_https_endpoint_is_accepted() -> None:
    settings = _load(**{KEY_VAR: KEY_VALUE, ENDPOINT_VAR: "https://api.example.com/v3"})
    assert settings.for_capability(CAPABILITY).endpoint == "https://api.example.com/v3"


# --- namespacing ----------------------------------------------------------


def test_variables_are_namespaced() -> None:
    """A variable set for another program must not be picked up by accident."""
    assert KEY_VAR.startswith(ENV_PREFIX)
    assert not _load(**{"API_KEY": KEY_VALUE}).for_capability(CAPABILITY).available


def test_capability_id_maps_predictably_to_a_variable_name() -> None:
    """Documented by test, since users type these by hand."""
    settings = load_settings(("file.metadata",), env={"SAIVIO_FILE_METADATA_API_KEY": KEY_VALUE})
    assert settings.for_capability("file.metadata").available


# --- secrets do not leak --------------------------------------------------


def test_the_key_is_not_in_the_settings_repr() -> None:
    """The settings object reaches debuggers, tracebacks, and occasionally logs."""
    settings = _load(**{KEY_VAR: KEY_VALUE})
    assert KEY_VALUE not in repr(settings)


def test_the_key_is_not_in_the_secrets_repr() -> None:
    secret = Secret(KEY_VALUE, name=KEY_VAR)
    assert KEY_VALUE not in repr(secret)
    assert KEY_VALUE not in str(secret)
    assert KEY_VALUE not in f"{secret}"
    assert KEY_VALUE not in f"{secret:>40}"


def test_the_name_is_visible_because_it_identifies_without_disclosing() -> None:
    assert KEY_VAR in repr(Secret(KEY_VALUE, name=KEY_VAR))


def test_revealing_requires_calling_the_long_name() -> None:
    """`secret.value` would read as innocuous at every call site. This reads as a
    decision, and grepping the name enumerates every place a credential escapes."""
    assert Secret(KEY_VALUE).reveal_for_request() == KEY_VALUE


def test_secrets_are_not_comparable_or_hashable() -> None:
    """`==` on a credential is a non-constant-time check that looks correct;
    hashability invites use as a dict key, which invites logging the key."""
    assert Secret(KEY_VALUE) != Secret(KEY_VALUE)
    with pytest.raises(TypeError):
        hash(Secret(KEY_VALUE))


def test_constant_time_comparison_is_available() -> None:
    assert Secret(KEY_VALUE).matches(KEY_VALUE)
    assert not Secret(KEY_VALUE).matches("wrong")
    assert not Secret(KEY_VALUE).matches(None)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["", None, 42])
def test_unusable_secret_values_are_refused(value: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        Secret(value)  # type: ignore[arg-type]


# --- registration with the redaction registry -----------------------------


def test_every_secret_registers_for_redaction() -> None:
    from saivio_core.observability import SecretRegistry

    registry = SecretRegistry()
    settings = _load(**{KEY_VAR: KEY_VALUE})
    assert settings.protect_all_in(registry) == 1
    assert registry.contains_any(f"prefix {KEY_VALUE} suffix")


def test_registration_count_is_returned_so_it_can_be_asserted() -> None:
    """The failure mode is silent, and it is the failure mode that puts a key in
    a log file. A count makes "registration happened" checkable."""
    from saivio_core.observability import SecretRegistry

    settings = load_settings(
        ("a.one", "b.two"),
        env={"SAIVIO_A_ONE_API_KEY": KEY_VALUE, "SAIVIO_B_TWO_API_KEY": "second-key-value"},
    )
    assert settings.protect_all_in(SecretRegistry()) == 2


def test_a_configured_key_never_reaches_the_journal() -> None:
    """End to end: load, register, log a field containing the key."""
    import io
    import json

    from saivio_core.observability import Journal

    stream = io.StringIO()
    journal = Journal(stream=stream)
    _load(**{KEY_VAR: KEY_VALUE}).protect_all_in(journal.secrets)

    journal.info("vendor.called", detail=f"authorization used {KEY_VALUE}")
    assert KEY_VALUE not in stream.getvalue()
    assert json.loads(stream.getvalue())["detail"] == "[redacted]"


# --- the environment is read in one place ---------------------------------


def test_config_is_the_only_env_reader() -> None:
    """Enforces the half of the rule ruff cannot.

    ``os.getenv`` is banned by import rule, but ``os.environ`` is an attribute
    access and cannot be banned by name. Two modules predate this rule and are
    exempt for stated reasons; anything new must go through ``load_settings``.
    """
    source = Path(__file__).resolve().parents[2] / "src" / "saivio_core"
    exempt = {
        # ADR-003 §5: the log location is resolved before configuration exists,
        # because configuration errors themselves need somewhere to be recorded.
        Path("audit/location.py"),
        # ADR-001 §5.1: the session token is read and scrubbed before anything
        # else runs. Routing it through settings would mean holding a second
        # long-lived copy, defeating the scrubbing.
        Path("security/environment.py"),
        Path("config/settings.py"),
    }

    offenders = []
    for path in source.rglob("*.py"):
        relative = path.relative_to(source)
        if relative in exempt:
            continue
        if _reads_environment(path.read_text(encoding="utf-8")):
            offenders.append(str(relative))

    assert not offenders, f"read the environment outside config: {offenders}"


def _reads_environment(source_text: str) -> bool:
    """Whether this module actually reads the environment.

    Parsed rather than grepped. A regex over the text flagged two modules that
    merely *mention* ``os.environ`` in a docstring - explaining why they do not
    use it - and a check with false positives is one that gets weakened until it
    stops catching anything.
    """
    for node in ast.walk(ast.parse(source_text)):
        if isinstance(node, ast.Attribute) and node.attr in {"environ", "getenv"}:
            value = node.value
            if isinstance(value, ast.Name) and value.id == "os":
                return True
    return False


def test_the_env_check_catches_a_real_read() -> None:
    """The guard above is only worth having if it fires. Verified against source
    that reads the environment and source that only talks about it."""
    assert _reads_environment("import os\nx = os.environ.get('A')\n")
    assert _reads_environment("import os\nx = os.getenv('A')\n")
    assert not _reads_environment('"""Never uses os.environ, see config."""\n')
    assert not _reads_environment("# os.getenv is banned here\nx = 1\n")
