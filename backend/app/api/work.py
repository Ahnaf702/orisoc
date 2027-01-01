"""Playbooks, tasks, duty, handovers, service desks and questions to computers."""

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import Context, ServicesDep, require
from app.core.errors import AppError, BadRequestError, NotFoundError
from app.services.store import Change, Record, RecordName
from app.siem.alerts import AlertUpdate
from app.siem.casework import Roster, TaskInput, TaskUpdate
from app.siem.desks import Desk
from app.siem.endpoints import QUESTIONS, AskInput, EndpointConnection
from app.siem.playbook_library import DryRun, Example, dry_run
from app.siem.playbook_library import load as load_library
from app.siem.playbooks import Playbook, Run

router = APIRouter(tags=["work"])
ResponseReader = Annotated[Context, Depends(require("response:read"))]
Requester = Annotated[Context, Depends(require("response:request"))]
Approver = Annotated[Context, Depends(require("response:approve", proof=True))]
CaseReader = Annotated[Context, Depends(require("cases:read"))]
CaseWriter = Annotated[Context, Depends(require("cases:write"))]
AlertWriter = Annotated[Context, Depends(require("alerts:write"))]
Platform = Annotated[Context, Depends(require("tenants:manage", proof=True))]


# --- playbooks -----------------------------------------------------------------------------------


class PlaybookInput(BaseModel):
    name: RecordName
    playbook: Playbook
    version: int = Field(default=0, ge=0)


@router.get("/playbooks")
def playbooks(context: ResponseReader) -> dict[str, Any]:
    service = context.services.playbooks
    return {"paused": service.is_paused, "playbooks": service.store.all(), "runs": service.runs()}


@router.post("/playbooks", status_code=201)
def create_playbook(context: Requester, data: PlaybookInput) -> Record[Playbook]:
    made = context.services.playbooks.save(data.name, data.playbook, context.user.email)
    context.audit("playbook.create", resource=data.name)
    return made


@router.put("/playbooks/{record_id}")
def update_playbook(context: Requester, record_id: UUID, data: PlaybookInput) -> Record[Playbook]:
    made = context.services.playbooks.save(
        data.name, data.playbook, context.user.email, record_id, data.version)  # fmt: skip
    context.audit("playbook.update", resource=data.name, version=made.version)
    return made


@router.delete("/playbooks/{record_id}", status_code=204)
def delete_playbook(context: Approver, record_id: UUID) -> None:
    context.audit("playbook.delete", resource=context.services.playbooks.store.delete(
        record_id, context.user.email))  # fmt: skip


@router.get("/playbooks/library")
def playbook_library(context: ResponseReader) -> list[dict[str, Any]]:
    """Ready playbooks with their examples. Each of them was followed with its examples in a test."""
    known = {r.name.lower(): str(r.id) for r in context.services.playbooks.store.all()}
    return [
        {**item.model_dump(mode="json"), "installed": known.get(item.title.lower())}
        for item in load_library().values()
    ]


@router.post("/playbooks/library/{name}", status_code=201)
def take_playbook(context: Requester, name: str) -> Record[Playbook]:
    """A copy as a draft. A second person puts it into use, and its actions are simulations."""
    item = load_library().get(name)
    if item is None:
        raise NotFoundError("There is no ready playbook with this name.")
    made = context.services.playbooks.save(item.title, item.playbook, context.user.email)
    context.audit("playbook.create", resource=item.title, library=name)
    return made


class DryRunInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    playbook: Playbook
    example: Example


@router.post("/playbooks/dry-run")
def try_playbook(context: ResponseReader, data: DryRunInput) -> DryRun:
    """Where the playbook goes with these values and answers. Nothing is done."""
    return dry_run(data.playbook, data.example)


@router.get("/playbooks/{record_id}/webhook")
def playbook_webhook(context: Approver, record_id: UUID) -> dict[str, Any]:
    """How an outside system starts this playbook. The key signs, and is never sent."""
    service = context.services.playbooks
    found = service.store.get(record_id)
    context.audit("playbook.webhook_key", resource=found.name)
    return {"url": f"{context.services.settings.public_url.rstrip('/')}/api/v1/hooks/playbooks/{context.tenant}/{record_id}", "values": found.data.trigger.webhook,
            "key": service.hook_key(record_id), "signature": "hex(HMAC-SHA256(key, timestamp + '.' + body))",
            "headers": ["X-OriSOC-Timestamp", "X-OriSOC-Signature"]}  # fmt: skip


@router.post("/hooks/playbooks/{tenant}/{record_id}", status_code=202)
async def playbook_hook(request: Request, control: ServicesDep, tenant: str, record_id: UUID, x_orisoc_timestamp: Annotated[str, Header(max_length=20)],
                        x_orisoc_signature: Annotated[str, Header(max_length=128)]) -> dict[str, Any]:  # fmt: skip
    """Without a session: the signature says who it is, and it is good for five minutes and once."""
    body = await request.body()
    if len(body) > 20_000:
        raise BadRequestError("The content is too large.")
    services = await run_in_threadpool(control.platform.services, tenant)
    found: dict[str, Any] = await run_in_threadpool(
        services.playbooks.on_hook, record_id, body, x_orisoc_timestamp, x_orisoc_signature
    )
    return found


@router.get("/playbooks/{record_id}/history")
def playbook_history(context: ResponseReader, record_id: UUID) -> list[Change]:
    return context.services.playbooks.store.history(record_id)


@router.post("/playbooks/check")
def check_playbook(context: Requester, data: PlaybookInput) -> list[dict[str, Any]]:
    """What the steps of a draft could do here."""
    return context.services.playbooks.check(data.playbook)


class Version(BaseModel):
    version: int = Field(ge=1)


@router.post("/playbooks/{record_id}/publish")
def publish_playbook(context: Approver, record_id: UUID, data: Version) -> Record[Playbook]:
    """Puts a draft into use. Whoever wrote it cannot do this."""
    try:
        made = context.services.playbooks.publish(record_id, data.version, context.user.email)
    except AppError as exc:
        context.audit(
            "playbook.publish", resource=str(record_id), outcome="denied", error=exc.message
        )
        raise
    context.audit("playbook.publish", resource=made.name, version=made.version)
    return made


class Switch(BaseModel):
    paused: bool


@router.post("/playbooks/switch", status_code=204)
def switch_playbooks(context: Approver, data: Switch) -> None:
    """Stops everything that playbooks do, until somebody turns it on again."""
    context.services.playbooks.switch(context.user.email, paused=data.paused)
    context.audit("playbook.switch", resource="all", paused=data.paused)


class Start(BaseModel):
    case_id: UUID | None = None
    alert_id: UUID | None = None
    values: dict[str, str] = Field(default_factory=dict, max_length=20)


@router.post("/playbooks/{record_id}/start", status_code=201)
def start_playbook(context: Requester, record_id: UUID, data: Start) -> Run:
    services = context.services
    alert = services.alerts.get(data.alert_id) if data.alert_id else None
    if data.case_id:
        services.cases.get(data.case_id)
    run = services.playbooks.start(services.playbooks.store.get(record_id), context.user.email,
                                   alert=alert, case_id=data.case_id, values=data.values)  # fmt: skip
    if run is None:
        raise BadRequestError("This run exists already.")
    context.audit("playbook.start", resource=run.name, run=str(run.id), version=run.version)
    return run


@router.get("/playbooks/runs/{run_id}")
def read_run(context: ResponseReader, run_id: UUID) -> dict[str, Any]:
    found = context.services.playbooks.detail(run_id)
    step = found["run"].step
    if found["run"].status == "waiting" and found["definition"]["steps"][step]["type"] == "callback" and (
        "response:approve" in context.permissions
    ):  # fmt: skip
        base = context.services.settings.public_url.rstrip("/")
        token = context.services.playbooks.token(run_id, step)
        found["callback"] = (
            f"{base}/api/v1/hooks/playbooks/{context.tenant}/{run_id}/{step}/{token}"
        )
    return found


class Answer(BaseModel):
    step: str = Field(max_length=40)
    answer: str = Field(max_length=60)


@router.post("/playbooks/runs/{run_id}/answer")
def answer_run(context: Requester, run_id: UUID, data: Answer) -> Run:
    run = context.services.playbooks.answer(run_id, data.step, data.answer, context.user.email,
                                            is_approver="response:approve" in context.permissions)  # fmt: skip
    context.audit(
        "playbook.answer", resource=run.name, run=str(run_id), step=data.step, answer=data.answer
    )
    return run


class Stop(BaseModel):
    compensate: bool = False


@router.post("/playbooks/runs/{run_id}/stop")
def stop_run(context: Requester, run_id: UUID, data: Stop) -> Run:
    run = context.services.playbooks.stop(run_id, context.user.email, compensate=data.compensate)
    context.audit("playbook.stop", resource=run.name, run=str(run_id), compensate=data.compensate)
    return run


class Report(BaseModel):
    worked: bool
    text: str = Field(default="", max_length=2000)


@router.post("/hooks/playbooks/{tenant}/{run_id}/{step}/{token}")
def playbook_callback(
    control: ServicesDep, tenant: str, run_id: UUID, step: str, token: str, data: Report
) -> dict[str, Any]:  # fmt: skip
    """An outside system says how its part went. The address is valid for this one step."""
    return control.platform.services(tenant).playbooks.callback(
        run_id, step, token, worked=data.worked, text=data.text)  # fmt: skip


# --- tasks ---------------------------------------------------------------------------------------


@router.get("/cases/{case_id}/tasks")
def tasks(context: CaseReader, case_id: UUID) -> list[dict[str, Any]]:
    return context.services.work.tasks(case_id)


@router.post("/cases/{case_id}/tasks", status_code=201)
def add_task(context: CaseWriter, case_id: UUID, data: TaskInput) -> dict[str, Any]:
    return context.services.work.add_task(case_id, data, context.user.email)


@router.patch("/cases/{case_id}/tasks/{task_id}")
def update_task(
    context: CaseWriter, case_id: UUID, task_id: UUID, data: TaskUpdate
) -> dict[str, Any]:
    return context.services.work.update_task(case_id, task_id, data, context.user.email)


# --- duty and handover ---------------------------------------------------------------------------


class RosterInput(Roster):
    name: RecordName


@router.get("/duty")
def duty(context: CaseReader, at: datetime | None = None) -> dict[str, Any]:
    work = context.services.work
    return {"now": work.duty(at), "rosters": work.rosters.all(),
            "handovers": work.handovers(context.user.email)}  # fmt: skip


@router.post("/duty/rosters", status_code=201)
def create_roster(
    context: Annotated[Context, Depends(require("reports:write"))], data: RosterInput
) -> Record[Roster]:  # fmt: skip
    made = context.services.work.rosters.create(
        data.name, Roster(**data.model_dump(exclude={"name"})), context.user.email)  # fmt: skip
    context.audit("roster.create", resource=data.name)
    return made


@router.put("/duty/rosters/{record_id}")
def update_roster(
    context: Annotated[Context, Depends(require("reports:write"))], record_id: UUID, data: RosterInput
) -> Record[Roster]:  # fmt: skip
    made = context.services.work.rosters.update(
        record_id, data.name, Roster(**data.model_dump(exclude={"name"})), context.user.email)  # fmt: skip
    context.audit("roster.update", resource=data.name)
    return made


@router.post("/duty/preview")
def preview_roster(context: CaseReader, data: RosterInput) -> list[dict[str, Any]]:
    return context.services.work.preview(Roster(**data.model_dump(exclude={"name"})))


class HandoverInput(BaseModel):
    to: str = Field(min_length=3, max_length=254)
    summary: str = Field(min_length=3, max_length=10_000)


@router.post("/duty/handovers", status_code=201)
def hand_over(context: CaseWriter, data: HandoverInput) -> dict[str, Any]:
    people = {u.email for u in context.services.users.all(context.tenant)
              if u.is_active and "cases:write" in context.services.users.permissions(u)}  # fmt: skip
    if data.to not in people:
        raise BadRequestError("This person does not exist or cannot work on cases.")
    made = context.services.work.hand_over(data.to, data.summary, context.user.email)
    context.audit("handover.create", resource=data.to)
    return made


@router.post("/duty/handovers/{handover_id}/accept")
def accept_handover(context: CaseWriter, handover_id: UUID) -> dict[str, int]:
    moved = context.services.work.accept(handover_id, context.user.email)
    context.audit("handover.accept", resource=str(handover_id), cases=moved["cases"],
                  tasks=moved["tasks"])  # fmt: skip
    return moved


# --- many alerts at once -------------------------------------------------------------------------


class Bulk(BaseModel):
    ids: list[UUID] = Field(min_length=1, max_length=500)
    change: AlertUpdate


@router.post("/alerts/bulk")
def change_alerts(context: AlertWriter, data: Bulk) -> dict[str, Any]:
    """The same change for each alert. What did not work is named, and the others are changed."""
    services = context.services
    if data.change.assignee and not any(
        u.email == data.change.assignee
        and u.is_active
        and "alerts:write" in services.users.permissions(u)
        for u in services.users.all(context.tenant)
    ):
        raise BadRequestError("This person does not exist or cannot work on alerts.")
    if data.change.status in ("resolved", "false_positive") and not data.change.note.strip():
        raise BadRequestError("Say why, when you close several alerts at once.")
    changed, problems = 0, []
    for alert_id in dict.fromkeys(data.ids):
        try:
            services.alerts.update(alert_id, data.change, context.user.email)
            changed += 1
        except AppError as exc:
            problems.append({"id": alert_id, "problem": exc.message})
    context.audit("alert.bulk", resource=f"{changed} alerts", status=data.change.status,
                  assignee=data.change.assignee, ids=[str(i) for i in data.ids])  # fmt: skip
    return {"changed": changed, "problems": problems}


# --- service desks -------------------------------------------------------------------------------


class DeskInput(Desk):
    name: RecordName


@router.get("/desks")
def desks(context: CaseReader) -> list[dict[str, Any]]:
    may_see = "tenants:manage" in context.permissions
    return [r.model_dump() if may_see else {"id": r.id, "name": r.name, "data": {
        "kind": r.data.kind, "is_enabled": r.data.is_enabled}}
        for r in context.services.desks.desks.all()]  # fmt: skip


@router.post("/desks", status_code=201)
def create_desk(context: Platform, data: DeskInput) -> Record[Desk]:
    desk = Desk(**data.model_dump(exclude={"name"}))
    context.services.desks.check(desk)
    made = context.services.desks.desks.create(data.name, desk, context.user.email)
    context.audit(
        "desk.create", resource=data.name, address=desk.address, is_enabled=desk.is_enabled
    )
    return made


@router.put("/desks/{record_id}")
def update_desk(context: Platform, record_id: UUID, data: DeskInput) -> Record[Desk]:
    desk = Desk(**data.model_dump(exclude={"name"}))
    context.services.desks.check(desk)
    made = context.services.desks.desks.update(record_id, data.name, desk, context.user.email)
    context.audit(
        "desk.update", resource=data.name, address=desk.address, is_enabled=desk.is_enabled
    )
    return made


class LinkInput(BaseModel):
    desk: str = Field(min_length=1, max_length=120)
    external_id: str = Field(default="", max_length=80)


@router.get("/cases/{case_id}/tickets")
def tickets(context: CaseReader, case_id: UUID) -> list[dict[str, Any]]:
    return context.services.desks.links(case_id)


@router.post("/cases/{case_id}/tickets", status_code=201)
def link_ticket(context: CaseWriter, case_id: UUID, data: LinkInput) -> dict[str, Any]:
    made = context.services.desks.link(case_id, data.desk, context.user.email, data.external_id)
    context.audit("ticket.link", resource=data.desk, case=str(case_id), ticket=data.external_id)
    return made


class Settle(BaseModel):
    external_id: str = Field(default="", max_length=80)
    seen: bool = False


@router.post("/tickets/{link_id}/settle", status_code=204)
def settle_ticket(context: CaseWriter, link_id: UUID, data: Settle) -> None:
    context.services.desks.settle(
        link_id, context.user.email, external_id=data.external_id, seen=data.seen
    )
    context.audit("ticket.settle", resource=str(link_id), ticket=data.external_id, seen=data.seen)


# --- questions to computers ----------------------------------------------------------------------


class ConnectionInput(EndpointConnection):
    name: RecordName


@router.get("/endpoints")
def endpoints(context: Requester) -> dict[str, Any]:
    service = context.services.endpoints
    return {
        "questions": [{"name": n, "title": q.title, "sql": q.sql, "parameters": list(q.parameters)}
                      for n, q in QUESTIONS.items()],
        "connections": [{"id": r.id, "name": r.name, "is_enabled": r.data.is_enabled}
                        for r in service.connections.all()],
        "recent": service.recent(),
    }  # fmt: skip


@router.post("/endpoints/connections", status_code=201)
def create_connection(context: Platform, data: ConnectionInput) -> Record[EndpointConnection]:
    connection = EndpointConnection(**data.model_dump(exclude={"name"}))
    context.services.endpoints.check(connection)
    made = context.services.endpoints.connections.create(data.name, connection, context.user.email)
    context.audit(
        "endpoint.connection", resource=data.name, address=data.address, is_enabled=data.is_enabled
    )
    return made


@router.put("/endpoints/connections/{record_id}")
def update_connection(
    context: Platform, record_id: UUID, data: ConnectionInput
) -> Record[EndpointConnection]:  # fmt: skip
    connection = EndpointConnection(**data.model_dump(exclude={"name"}))
    context.services.endpoints.check(connection)
    made = context.services.endpoints.connections.update(
        record_id, data.name, connection, context.user.email)  # fmt: skip
    context.audit(
        "endpoint.connection", resource=data.name, address=data.address, is_enabled=data.is_enabled
    )
    return made


@router.post("/endpoints/ask", status_code=201)
def ask_computer(context: Requester, data: AskInput) -> dict[str, Any]:
    if data.case_id:
        context.services.cases.get(data.case_id)
    found = context.services.endpoints.ask(data, context.user.email)
    context.audit("endpoint.ask", resource=data.computer, question=data.question, parameters=data.parameters,
                  status=found["status"])  # fmt: skip
    if data.case_id:
        context.services.cases.record(
            data.case_id, "evidence", context.user.email,
            f"Asked {data.computer}: {QUESTIONS[data.question].title} ({found['row_count']} rows)",
            {"question": str(found["id"])})  # fmt: skip
    return found


@router.get("/endpoints/answers/{question_id}")
def read_answer(context: Requester, question_id: UUID) -> dict[str, Any]:
    return context.services.endpoints.get(question_id)
