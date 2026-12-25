from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require
from app.siem.detections import GROUPABLE, Rule, RuleInput

router = APIRouter(prefix="/detections", tags=["detections"])
Reader = Annotated[Context, Depends(require("detections:read"))]
Writer = Annotated[Context, Depends(require("detections:write"))]


@router.get("")
def list_rules(context: Reader) -> list[Rule]:
    return context.services.rules.all()


@router.get("/fields")
def groupable_fields(context: Reader) -> list[str]:
    return list(GROUPABLE)


@router.post("", status_code=201)
def create_rule(context: Writer, data: RuleInput) -> Rule:
    rule = context.services.rules.create(data, context.user.email)
    context.audit("detection.create", resource=rule.name, rule=data.model_dump())
    return rule


@router.post("/test")
def try_rule(
    context: Reader, data: RuleInput, hours: Annotated[int, Query(ge=1, le=168)] = 24
) -> list[dict[str, Any]]:
    """What the rule would have found in the last hours. Creates no alerts."""
    return context.services.engine.preview(Rule(id=uuid4(), **data.model_dump()), hours)


@router.put("/{rule_id}")
def update_rule(context: Writer, rule_id: UUID, data: RuleInput) -> Rule:
    rule = context.services.rules.update(rule_id, data, context.user.email)
    context.audit("detection.update", resource=rule.name, rule=data.model_dump())
    return rule


@router.delete("/{rule_id}", status_code=204)
def delete_rule(context: Writer, rule_id: UUID) -> None:
    name = context.services.rules.delete(rule_id, context.user.email)
    context.audit("detection.delete", resource=name)
