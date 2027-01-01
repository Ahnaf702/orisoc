import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from app import alive
from app.siem import collector, detector
from app.siem.inputs import runner


@pytest.mark.parametrize("service", ["collector", "detector", "inputs"])
def test_a_service_without_a_recent_sign_is_not_alive(service: str, tmp_path: Path) -> None:
    assert not alive.is_alive(service, tmp_path)
    sign = tmp_path / f"{service}.ok"
    sign.touch()
    assert alive.is_alive(service, tmp_path)
    old = time.time() - alive.limit(service) - 1
    os.utime(sign, (old, old))
    assert not alive.is_alive(service, tmp_path)


def test_it_reads_the_files_that_the_services_write() -> None:
    files = {m.HEALTH_FILE.name for m in (collector, detector, runner)}
    assert files == {"collector.ok", "detector.ok", "inputs.ok"}


def test_it_loads_nothing_of_the_service() -> None:
    code = "import sys, app.alive; print(sum(m.startswith(('app.siem', 'pydantic', 'psycopg')) for m in sys.modules))"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)  # noqa: S603
    assert done.stdout.strip() == "0"
