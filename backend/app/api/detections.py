from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require
from app.siem.detections import (
    GROUPABLE,
    Rule,
    RuleInput,
    RuleVersion,
    in_words,
    required_fields,
)
from app.siem.health import RuleHealth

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
    """ATT&CK techniques per tactic: how many enabled rules look for each, and whether these
    rules really get the events and fields that they need now."""
    return context.services.health.coverage()


@router.get("/health")
def rule_health(context: Reader) -> list[RuleHealth]:
    """For each rule: is it on, fed, evaluated, tested, and what is missing."""
    return context.services.health.rule_states()


@router.get("/latency")
def latency(context: Reader, hours: Annotated[int, Query(ge=1, le=168)] = 24) -> dict[str, Any]:
    """How long events take to each stage: median, 95th and 99th percentile, with the count."""
    return context.services.health.latency(hours)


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
