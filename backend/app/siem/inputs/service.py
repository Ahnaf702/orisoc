"""The configuration of inputs."""

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from app.core.errors import BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres
from app.siem.inputs.base import INPUTS, ErrorKind


class InputData(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=80,
                                           pattern=r"^[A-Za-z0-9_ .:/()-]+$")]  # fmt: skip
    kind: str = Field(max_length=40)
    settings: dict[str, Any]
    is_enabled: bool = True
    # The entry of the integration catalog that this input was made from.
    integration: str = Field(default="", max_length=80, pattern=r"^[a-z0-9-]*$")


class InputInfo(InputData):
    id: UUID
    status: str
    error: str
    events: int
    last_run: datetime | None
    last_success: datetime | None
    last_data: datetime | None
    error_kind: str
    failures: int
    duration_ms: int
    updated_by: str
    updated_at: datetime


class TestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str = Field(max_length=40)
    settings: dict[str, Any]


class TestResult(BaseModel):
    id: UUID
    status: str
    result: dict[str, Any]


class LogEntry(BaseModel):
    ts: datetime
    subject: str
    kind: str
    message: str
    repeated: int


class InputService:
    def __init__(self, pg: Postgres) -> None:
        self.pg = pg

    # --- problems ---

    def log(self, subject: str, kind: ErrorKind, message: str) -> None:
        """The same problem within an hour is one entry with a counter."""
        updated = self.pg.run(
            "UPDATE integration_log SET ts = now(), repeated = repeated + 1 WHERE id = ("
            "SELECT id FROM integration_log WHERE subject = %s ORDER BY id DESC LIMIT 1) "
            "AND kind = %s AND message = %s AND ts > now() - interval '1 hour'",
            [subject, kind, message[:500]],
        )
        if not updated:
            self.pg.run(
                "INSERT INTO integration_log (subject, kind, message) VALUES (%s, %s, %s)",
                [subject, kind, message[:500]],
            )

    def problems(self, subject: str = "", limit: int = 200) -> list[LogEntry]:
        rows = self.pg.all(
            "SELECT ts, subject, kind, message, repeated FROM integration_log "
            "WHERE %(subject)s = '' OR subject = %(subject)s ORDER BY ts DESC LIMIT %(limit)s",
            {"subject": subject, "limit": limit},
        )
        return [LogEntry(**row) for row in rows]

    # --- connection tests ---

    def request_test(self, data: TestRequest, actor: str) -> UUID:
        settings = self.checked(InputData(name="test", kind=data.kind, settings=data.settings))
        self.pg.run("DELETE FROM input_tests WHERE created_at < now() - interval '1 hour'")
        row = self.pg.one(
            "INSERT INTO input_tests (kind, settings, requested_by) VALUES (%s, %s, %s) "
            "RETURNING id",
            [data.kind, Json(settings), actor],
        )
        return UUID(str((row or {})["id"]))

    def test_result(self, test_id: UUID) -> TestResult:
        row = self.pg.one("SELECT id, status, result FROM input_tests WHERE id = %s", [test_id])
        if row is None:
            raise NotFoundError("This test does not exist any more.")
        return TestResult(**row)

    # --- inputs ---

    @staticmethod
    def catalog() -> list[dict[str, Any]]:
        return [
            {"kind": k, "title": c.title, "delivers": c.delivers,
             "version": c.version, "schema": c.Settings.model_json_schema()}
            for k, c in INPUTS.items()
        ]  # fmt: skip

    @staticmethod
    def checked(data: InputData) -> dict[str, Any]:
        cls = INPUTS.get(data.kind)
        if cls is None:
            raise BadRequestError(f"There is no input of the kind {data.kind}.")
        try:
            return cls.Settings.model_validate(data.settings).model_dump(mode="json")
        except ValidationError as exc:
            errors = exc.errors(include_url=False, include_input=False)
            first = errors[0]
            where = ".".join(str(p) for p in first["loc"])
            raise BadRequestError(f"{where}: {first['msg']}") from exc

    def all(self) -> list[InputInfo]:
        rows = self.pg.all(
            "SELECT id, name, kind, settings, is_enabled, integration, status, error, error_kind, "
            "failures, duration_ms, events, last_run, last_success, last_data, updated_by, "
            "updated_at FROM inputs ORDER BY lower(name)"
        )
        return [InputInfo(**r) for r in rows]

    def save(self, data: InputData, actor: str, input_id: UUID | None = None) -> InputInfo:
        settings = self.checked(data)
        if input_id is None:
            row = self.pg.one(
                "INSERT INTO inputs (name, kind, settings, is_enabled, integration, updated_by) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                [data.name, data.kind, Json(settings), data.is_enabled, data.integration, actor],
            )
        else:
            current = next((i for i in self.all() if i.id == input_id), None)
            if current is None:
                raise NotFoundError("This input does not exist.")
            if current.kind != data.kind:
                raise ConflictError("The kind cannot change. Create a new input instead.")
            row = self.pg.one(
                "UPDATE inputs SET name = %s, settings = %s, is_enabled = %s, updated_by = %s, "
                "integration = %s, updated_at = now(), status = 'waiting', error = '', "
                "error_kind = '', failures = 0 WHERE id = %s RETURNING id",
                [data.name, Json(settings), data.is_enabled, actor, data.integration, input_id],
            )
        found = (row or {})["id"]
        return next(i for i in self.all() if i.id == found)

    def delete(self, input_id: UUID) -> str:
        row = self.pg.one("DELETE FROM inputs WHERE id = %s RETURNING name", [input_id])
        if row is None:
            raise NotFoundError("This input does not exist.")
        return str(row["name"])
