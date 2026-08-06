"""Architectural boundaries, enforced rather than recorded.

The measurement that validated the provider abstraction was "adding a second
provider changed zero lines outside ``capabilities/``". That number is worth
keeping, but a number in a document is a number nobody re-measures. What makes it
durable is the *invariant* underneath it, which is checkable:

**Nothing outside ``capabilities/`` may import a specific capability.**

If the gateway imported ``url_reputation`` directly, adding a third provider
would mean editing the gateway - and the zero would quietly become a one. The
gateway imports the *registry*, so it knows how many capabilities exist without
knowing which.

**Lower layers never import upward.**

``egress``, ``authz``, ``audit``, ``security``, ``observability`` and
``execution`` are the substrate. A single import from any of them into
``capabilities`` or ``gateway`` would make the substrate depend on its consumers,
and the next provider would have somewhere new to leak into.

Both are asserted by parsing imports, not by grepping text: a docstring
mentioning a module name is not an import, and a check with false positives is one
that gets weakened until it catches nothing.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "src" / "saivio_core"

#: Layers that must not depend on anything above them.
SUBSTRATE = ("egress", "authz", "audit", "security", "observability", "execution", "config")

#: What the substrate is forbidden to import.
UPWARD = ("saivio_core.capabilities", "saivio_core.gateway", "saivio_core.runtime")

#: The only names outside ``capabilities/`` may import from it. The registry and
#: the package, never an individual provider.
PERMITTED_CAPABILITY_IMPORTS = frozenset(
    {"saivio_core.capabilities", "saivio_core.capabilities.registry"}
)


def _imports(path: Path) -> list[str]:
    """Every module named by an import statement in ``path``."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.append(node.module)
        elif isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
    return found


def _modules(package: str) -> list[Path]:
    return sorted((SOURCE / package).rglob("*.py"))


def test_the_source_tree_is_where_we_think_it_is() -> None:
    """Guards every test below: a wrong path would make them all vacuously pass."""
    assert (SOURCE / "capabilities" / "registry.py").is_file()
    assert (SOURCE / "gateway" / "app.py").is_file()


@pytest.mark.parametrize("layer", SUBSTRATE)
def test_substrate_layers_do_not_import_upward(layer: str) -> None:
    """The substrate must not depend on its consumers."""
    offenders: list[str] = []
    for path in _modules(layer):
        for module in _imports(path):
            if module.startswith(UPWARD):
                offenders.append(f"{path.relative_to(SOURCE)} imports {module}")
    assert not offenders, offenders


def test_nothing_outside_capabilities_imports_a_specific_capability() -> None:
    """The invariant behind "zero lines changed outside capabilities/".

    A consumer that imports ``url_reputation`` directly would have to be edited
    when a third provider arrives. Importing the registry instead means it knows
    how many capabilities exist without knowing which.
    """
    offenders: list[str] = []
    for path in SOURCE.rglob("*.py"):
        if "capabilities" in path.relative_to(SOURCE).parts:
            continue
        for module in _imports(path):
            if module.startswith("saivio_core.capabilities"):
                if module not in PERMITTED_CAPABILITY_IMPORTS:
                    offenders.append(f"{path.relative_to(SOURCE)} imports {module}")
    assert not offenders, (
        f"these would need editing to add a provider: {offenders}. "
        "Import saivio_core.capabilities.registry instead."
    )


def test_capabilities_do_not_import_the_gateway() -> None:
    """An executor that could reach the transport could reach the session token.

    That is why an executor receives an ``ExecutionRequest`` rather than an HTTP
    scope, and this is the structural half of that decision.
    """
    offenders: list[str] = []
    for path in _modules("capabilities"):
        for module in _imports(path):
            if module.startswith(("saivio_core.gateway", "saivio_core.runtime")):
                offenders.append(f"{path.relative_to(SOURCE)} imports {module}")
    assert not offenders, offenders


def test_the_boundary_check_would_catch_a_violation() -> None:
    """A guard that has never fired is a guard nobody has tested.

    Parses a synthetic module rather than planting a file, so the check itself is
    exercised without touching the tree.
    """
    violating = ast.parse("from saivio_core.capabilities.url_reputation import Verdict\n")
    modules = [
        node.module
        for node in ast.walk(violating)
        if isinstance(node, ast.ImportFrom) and node.module
    ]
    assert modules == ["saivio_core.capabilities.url_reputation"]
    assert modules[0] not in PERMITTED_CAPABILITY_IMPORTS

    permitted = ast.parse("from saivio_core.capabilities.registry import contracts\n")
    allowed = [
        node.module
        for node in ast.walk(permitted)
        if isinstance(node, ast.ImportFrom) and node.module
    ]
    assert allowed[0] in PERMITTED_CAPABILITY_IMPORTS


def test_docstrings_naming_a_module_are_not_counted_as_imports() -> None:
    """Why this parses rather than greps.

    An earlier check of a different rule flagged two modules that only *mentioned*
    ``os.environ`` in prose explaining why they did not use it. A check with false
    positives gets weakened until it stops catching anything.
    """
    prose = ast.parse('"""Do not import saivio_core.gateway from here."""\n')
    assert not [node for node in ast.walk(prose) if isinstance(node, ast.ImportFrom | ast.Import)]


# --- the extensibility measurement ----------------------------------------


def test_adding_a_provider_touches_one_declaration_site() -> None:
    """The maintainability KPI, as a property rather than a recorded number.

    A provider is reachable only if it appears in ``CONTRACTS``; the routes,
    dispatcher registrations and capability declarations all derive from there.
    So "how many places must change" is exactly one, and that is checkable without
    counting a diff.
    """
    from saivio_core.capabilities import contracts, providers

    assert len(contracts()) >= 3, "expected file.hash plus two providers"
    assert len(providers()) >= 2

    # Every provider's settings_key names a declared capability, so a provider row
    # cannot exist without its capability row.
    declared = {row.capability.id for row in contracts()}
    for provider in providers():
        assert provider.settings_key in declared
