"""All built-in parsers. Importing this package registers them, most specific first."""

from app.siem.parsers import banking, network  # isort: skip
from app.siem.parsers import applications, cloud, telemetry, windows  # isort: skip
from app.siem.parsers import linux  # isort: skip
from app.siem.parsers import generic  # isort: skip  # last: these accept almost anything
from app.siem.parsers.base import (
    REGISTRY,
    Envelope,
    Parsed,
    Parser,
    Record,
    open_envelope,
    parse_time,
)

__all__ = ["REGISTRY", "Envelope", "Parsed", "Parser", "Record", "applications", "banking", "cloud",
           "generic", "linux", "network", "open_envelope", "parse_time", "telemetry",
           "windows"]  # fmt: skip
