"""Capabilities: what Saivio can actually do.

One module per capability, each declaring its own ``Capability`` descriptor next
to the executor that implements it. Co-location is required by ADR-002 §3: a
descriptor kept in a central table drifts from the code it describes, and the
drift is invisible until a capability is doing more than it declares.

Nothing here imports the gateway. A capability that could reach the transport
could reach the session token, and an executor receives an ``ExecutionRequest``
rather than an HTTP scope for exactly that reason.
"""

from __future__ import annotations

from saivio_core.capabilities.file_hash import (
    FILE_HASH_CAPABILITY,
    FileHashExecutor,
    HashOutcome,
)
from saivio_core.capabilities.registry import (
    CapabilityContractError,
    build_dispatcher,
    contracts,
    providers,
)

__all__ = [
    "FILE_HASH_CAPABILITY",
    "CapabilityContractError",
    "FileHashExecutor",
    "HashOutcome",
    "build_dispatcher",
    "contracts",
    "providers",
]
