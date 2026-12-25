"""Load the demo datasets once.

Usage: python -m app.cli.seed [dataset name]
Without a name it loads demo-telemetry and soc-demo, and only when SEED_SAMPLE_DATA is true.
"""

import logging
import sys

from app.api.deps import Services, build_services
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.services.ingestion import parse_events
from app.services.sample_data import DATASETS, Generator
from app.siem import demo

logger = logging.getLogger("seed")


def main(argv: list[str]) -> int:
    settings = get_settings()
    configure_logging(settings.log_level)
    if not argv and not settings.seed_sample_data:
        logger.info("seed_skipped", extra={"reason": "SEED_SAMPLE_DATA is false"})
        return 0
    services = build_services(settings)
    services.schemas.ensure_builtin()
    services.rules.ensure_builtin()
    return max(_load(services, name) for name in argv or ["demo-telemetry", demo.NAME])


def _load(services: Services, name: str) -> int:
    if name != demo.NAME and name not in DATASETS:
        known = [*DATASETS, demo.NAME]
        logger.error("unknown_dataset", extra={"dataset": name, "known": known})
        return 2
    origin = f"dataset:{name}"
    if services.ingestion.has_origin(origin):
        logger.info("seed_skipped", extra={"dataset": name, "reason": "already loaded"})
        return 0
    if name == demo.NAME:
        report = demo.load(services, "system")
    else:
        report = services.ingestion.ingest(
            parse_events(Generator(DATASETS[name]).events()), actor_email="system", origin=origin,
            file_format="generated", file_name=name, idempotency_key=origin,
        )  # fmt: skip
    logger.info(
        "seed_done",
        extra={"dataset": name, "accepted": report.accepted, "rejected": report.rejected},
    )
    return 0 if report.rejected == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
