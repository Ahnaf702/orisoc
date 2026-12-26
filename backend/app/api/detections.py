from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require
from app.siem import rulebook
from app.siem.detections import (
    GROUPABLE,
    Rule,
    RuleInput,
    RuleVersion,
    in_words,
    required_fields,
)

router = APIRouter(prefix="/detections", tags=["detections"])
Reader = Annotated[Context, Depends(require("detections:read"))]
Writer = Annotated[Context, Depends(require("detections:write"))]


class RuleInfo(Rule):
    """A rule, what it waits for in words, and the fields that a log source has to fill."""

    words: str
    required_fields: list[str]


@router.get("")
def list_rules(context: Reader) -> list[RuleInfo]:
    return [
        RuleInfo(
            **r.model_dump(), words=in_words(r.logic), required_fields=required_fields(r.logic)
        )
        for r in context.services.rules.all()
    ]


@router.get("/fields")
def groupable_fields(context: Reader) -> list[str]:
    return list(GROUPABLE)


@router.get("/coverage")
def coverage(context: Reader) -> dict[str, Any]:
    """ATT&CK techniques per tactic, with the number of enabled rules that look for each."""
    rules = [r for r in context.services.rules.all() if r.is_enabled]
    return {"tactics": rulebook.tactics(), "techniques": rulebook.coverage(rules)}


@router.get("/{rule_id}/history")
def rule_history(context: Reader, rule_id: UUID) -> list[RuleVersion]:
    return context.services.rules.history(rule_id)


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
