"""What every dataset gives back: a table that says where it comes from and why it is empty."""

import json
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

# Something is unknown when its source is missing. That is never the same as "nothing happened".
Status = str  # "ok", "nothing", "unknown", "denied", "failed"
NOTHING = "Nothing in this period."


@dataclass
class Table:
    id: str
    title: str
    columns: list[str]
    rows: list[list[Any]] = field(default_factory=list)
    total: int = 0  # all rows, also those that are not shown
    status: Status = "ok"
    note: str = ""
    source: str = ""  # where the rows come from, in words
    chart: str = ""  # bar or line: the first column and the first number

    def plain(self) -> dict[str, Any]:
        return {"id": self.id, "title": self.title, "columns": self.columns, "rows": [[plain(v) for v in r] for r in self.rows],
                "total": self.total, "status": self.status, "note": self.note, "source": self.source, "chart": self.chart}  # fmt: skip


def plain(value: Any) -> Any:
    """As JSON, with one way to write each thing, so that a sum over it stays the same."""
    if isinstance(value, datetime):
        at = value if value.tzinfo else value.replace(tzinfo=UTC)
        return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if at.year > 1971 else None
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Decimal):
        return round(float(value), 4)
    if isinstance(value, float):
        return round(value, 4)
    if isinstance(value, list | tuple | set):
        return [plain(v) for v in value]
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    return value


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
