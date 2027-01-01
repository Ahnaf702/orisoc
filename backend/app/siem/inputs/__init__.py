"""Inputs that fetch: message queues, databases, files, APIs, threat feeds and inventories.

Usage: python -m app.siem.inputs           run the service
       python -m app.siem.inputs --check   exit with 0 when it is healthy

An input is a class with a settings model and one method, fetch(), which returns records and the
position to go on from. The position is stored after the records. When the service stops in
between, the same records come again with the same batch id, and ClickHouse ignores them.

Passwords are not in the settings. A setting such as password_file names a credential from the
console, or a file in SECRETS_DIR on the server.
"""

from app.siem.inputs import databases, feeds, files, infrastructure, queues, storage, web
from app.siem.inputs.base import INPUTS, Fetched, Input, InputError, Setup, register
from app.siem.inputs.service import InputData, InputInfo, InputService, LogEntry

__all__ = ["INPUTS", "Fetched", "Input", "InputData", "InputError", "InputInfo", "InputService",
           "LogEntry", "Setup", "databases", "feeds", "files", "infrastructure", "queues",
           "register", "storage", "web"]  # fmt: skip
