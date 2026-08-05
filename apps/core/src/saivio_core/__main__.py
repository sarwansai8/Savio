"""Entry point: ``python -m saivio_core``.

Kept to almost nothing. Startup ordering is a security property and lives in
``runtime.serve``, where it is covered by tests; an entry point that did any of
that work itself would be an untested copy of it.
"""

from __future__ import annotations

import sys

from saivio_core.runtime import run_sidecar
from saivio_core.security import SecurityBootstrapError


def main() -> int:
    try:
        return run_sidecar()
    except SecurityBootstrapError as error:
        # stderr, not stdout: stdout carries the readiness handshake, and the
        # shell must not be able to mistake a failure for one.
        print(f"saivio: refusing to start: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
