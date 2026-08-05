"""Capability registry (ADR-002 section 3.4).

Declaration is mandatory: a route without a descriptor fails startup rather
than inheriting a default. A default would mean the most dangerous capability
someone adds next year silently receives the safest classification, and the
symptom would be that everything works.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from saivio_core.authz.capability import Capability, CapabilityError

__all__ = ["CapabilityRegistry", "UndeclaredCapabilityError"]


class UndeclaredCapabilityError(CapabilityError):
    """A route reached the boundary without declaring what it can do."""


def _key(method: str, path: str) -> str:
    return f"{method.upper()} {path}"


class CapabilityRegistry:
    """Maps ``METHOD /path`` to the capability that route exercises."""

    __slots__ = ("_by_route",)

    def __init__(self) -> None:
        self._by_route: dict[str, Capability] = {}

    def declare(self, method: str, path: str, capability: Capability) -> None:
        key = _key(method, path)
        existing = self._by_route.get(key)
        if existing is not None and existing != capability:
            # Silently replacing would let a later import weaken an earlier
            # declaration, and the last import to run would decide security.
            raise CapabilityError(
                f"{key} is already declared as {existing.id!r}; refusing to "
                f"redeclare it as {capability.id!r}."
            )
        self._by_route[key] = capability

    def find(self, method: str, path: str) -> Capability | None:
        return self._by_route.get(_key(method, path))

    def require(self, method: str, path: str) -> Capability:
        capability = self.find(method, path)
        if capability is None:
            raise UndeclaredCapabilityError(f"{_key(method, path)} declares no capability.")
        return capability

    def validate_complete(self, routes: Iterable[tuple[str, str]]) -> None:
        """Raise unless every route has a declaration. Called at startup.

        Reports all missing routes at once: fixing them one restart at a time
        is how a developer learns to distrust the check.
        """
        missing = sorted({_key(m, p) for m, p in routes} - set(self._by_route))
        if missing:
            raise UndeclaredCapabilityError(
                "Routes without a capability declaration: " + ", ".join(missing)
            )

    @property
    def declarations(self) -> Mapping[str, Capability]:
        return dict(self._by_route)
