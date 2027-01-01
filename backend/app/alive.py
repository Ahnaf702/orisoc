"""Says whether a service of OriSOC still works: python -m app.alive collector|detector|inputs

Only the standard library is used. The container engine asks several times a minute, and loading
the service itself for that takes seconds on a busy server, longer than the engine waits.
"""

import os
import sys
import time
from pathlib import Path


def limit(service: str) -> float:
    """Seconds without a sign of life after which the service counts as stopped."""
    if service == "detector":
        return float(os.environ.get("DETECTION_INTERVAL_SECONDS") or 60) * 3 + 60
    return {"collector": 60, "inputs": 90}[service]


def is_alive(service: str, folder: Path = Path("/tmp")) -> bool:  # noqa: S108  # private to the container
    try:
        return time.time() - (folder / f"{service}.ok").stat().st_mtime < limit(service)
    except FileNotFoundError:
        return False


if __name__ == "__main__":
    sys.exit(0 if is_alive(sys.argv[1]) else 1)
