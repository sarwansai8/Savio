"""Saivio core - the local-first sidecar behind the assistant.

The public surface is deliberately tiny at this stage. Everything with
consequences - the security boundary, the evidence contract, risk tiering -
is a T3 change under ``docs/02_architecture/ENGINEERING.md`` and arrives
behind a ratified ADR, not incrementally.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
