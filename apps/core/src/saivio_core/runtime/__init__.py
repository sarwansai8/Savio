"""Process lifecycle and supervision (ADR-001 sections 5.2 and 5.5)."""

from __future__ import annotations

from saivio_core.runtime.lifecycle import Lifecycle, LifecycleError, SidecarState
from saivio_core.runtime.serve import run_sidecar
from saivio_core.runtime.supervision import (
    assign_to_kill_on_close_job,
    job_objects_supported,
    watch_for_parent_exit,
)

__all__ = [
    "Lifecycle",
    "LifecycleError",
    "SidecarState",
    "assign_to_kill_on_close_job",
    "job_objects_supported",
    "run_sidecar",
    "watch_for_parent_exit",
]
