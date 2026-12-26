"""Inputs that fetch logs, and routing rules.

Both can make the server connect to other addresses, so inputs and forwarding belong to the
administrators of the platform. They can set them up for every tenant."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.api.deps import Context, require
from app.core.errors import ForbiddenError
from app.siem.inputs import InputData, InputInfo, InputService
from app.siem.inputs.service import TestRequest, TestResult
from app.siem.routing import RoutingInput, RoutingRule

router = APIRouter(tags=["collection"])
Reader = Annotated[Context, Depends(require("sources:read"))]
Writer = Annotated[Context, Depends(require("sources:write"))]
PlatformAdmin = Annotated[Context, Depends(require("tenants:manage"))]


@router.get("/inputs/catalog")
def catalog(context: Reader) -> list[dict[str, Any]]:
    return InputService.catalog()


@router.get("/inputs")
def list_inputs(context: Reader) -> list[InputInfo]:
    return InputService(context.services.pg).all()


@router.post("/inputs", status_code=201)
def create_input(context: PlatformAdmin, data: InputData) -> InputInfo:
    saved = InputService(context.services.pg).save(data, context.user.email)
    context.audit("input.create", resource=saved.name, kind=saved.kind)
    return saved


class TestStarted(BaseModel):
    id: UUID


@router.post("/inputs/test", status_code=202)
def test_input(context: PlatformAdmin, data: TestRequest) -> TestStarted:
    """Connects once with these settings and reads a few records. Nothing is stored. The service
    "inputs" does it, because only it can reach the credentials and networks of the real input."""
    test_id = InputService(context.services.pg).request_test(data, context.user.email)
    context.audit("input.test", resource=data.kind)
    return TestStarted(id=test_id)


@router.get("/inputs/tests/{test_id}")
def test_result(context: PlatformAdmin, test_id: UUID) -> TestResult:
    return InputService(context.services.pg).test_result(test_id)


@router.put("/inputs/{input_id}")
def update_input(context: PlatformAdmin, input_id: UUID, data: InputData) -> InputInfo:
    saved = InputService(context.services.pg).save(data, context.user.email, input_id)
    context.audit("input.update", resource=saved.name, is_enabled=saved.is_enabled)
    return saved


@router.delete("/inputs/{input_id}", status_code=204)
def delete_input(context: PlatformAdmin, input_id: UUID) -> None:
    context.audit("input.delete", resource=InputService(context.services.pg).delete(input_id))


def _check_forward(context: Context, data: RoutingInput) -> None:
    if data.action == "forward" and "tenants:manage" not in context.permissions:
        raise ForbiddenError("Only administrators of the platform can forward events.")


@router.get("/routing")
def list_rules(context: Reader) -> list[RoutingRule]:
    return context.services.routing.all()


@router.post("/routing", status_code=201)
def create_rule(context: Writer, data: RoutingInput) -> RoutingRule:
    _check_forward(context, data)
    rule = context.services.routing.save(data, context.user.email)
    context.audit("routing.create", resource=rule.name, action_kind=rule.action, query=rule.query)
    return rule


@router.put("/routing/{rule_id}")
def update_rule(context: Writer, rule_id: UUID, data: RoutingInput) -> RoutingRule:
    _check_forward(context, data)
    rule = context.services.routing.save(data, context.user.email, rule_id)
    context.audit("routing.update", resource=rule.name, action_kind=rule.action, query=rule.query)
    return rule


@router.delete("/routing/{rule_id}", status_code=204)
def delete_rule(context: Writer, rule_id: UUID) -> None:
    context.audit("routing.delete", resource=context.services.routing.delete(rule_id))
