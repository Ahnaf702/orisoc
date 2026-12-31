"""Where messages go, what became of them, and the health of what they tell about."""

from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require
from app.siem.canary import Run
from app.siem.delivery import (
    Channel,
    ChannelInput,
    Notification,
    Route,
    RouteInput,
    Silence,
    SilenceInput,
)

router = APIRouter(tags=["messages"])
Reader = Annotated[Context, Depends(require("sources:read"))]
Writer = Annotated[Context, Depends(require("sources:write"))]


@router.get("/messages/settings")
def read_settings(context: Reader) -> dict[str, Any]:
    s = context.services
    return {"channels": s.delivery.channels(), "routes": s.delivery.routes(),
            "silences": s.delivery.silences(), "has_mail": s.delivery.has_mail,
            "server_webhook": bool(s.settings.alert_webhook_url.get_secret_value()),
            "figures": s.delivery.figures()}  # fmt: skip


@router.post("/messages/channels", status_code=201)
def create_channel(context: Writer, data: ChannelInput) -> list[Channel]:
    context.services.delivery.save_channel(data, context.user.email)
    context.audit("channel.create", resource=data.name, kind=data.kind,
                  recipients=data.recipients)  # fmt: skip
    return context.services.delivery.channels()


@router.put("/messages/channels/{channel_id}")
def update_channel(context: Writer, channel_id: UUID, data: ChannelInput) -> list[Channel]:
    context.services.delivery.save_channel(data, context.user.email, channel_id)
    context.audit("channel.update", resource=data.name, recipients=data.recipients,
                  is_enabled=data.is_enabled)  # fmt: skip
    return context.services.delivery.channels()


@router.delete("/messages/channels/{channel_id}", status_code=204)
def delete_channel(context: Writer, channel_id: UUID) -> None:
    """Its routes go too. The history stays."""
    context.services.delivery.delete_channel(channel_id)
    context.audit("channel.delete", resource=str(channel_id))


@router.post("/messages/channels/{channel_id}/test")
def test_channel(context: Writer, channel_id: UUID) -> Notification:
    found = context.services.delivery.test(channel_id, context.user.email)
    context.audit("channel.test", resource=found.channel,
                  outcome="success" if found.status == "accepted" else "failure")  # fmt: skip
    return found


@router.post("/messages/routes", status_code=201)
def create_route(context: Writer, data: RouteInput) -> list[Route]:
    context.services.delivery.add_route(data, context.user.email)
    context.audit("route.create", resource=data.topic, min_severity=data.min_severity,
                  owner=data.owner, channel=str(data.channel_id))  # fmt: skip
    return context.services.delivery.routes()


@router.delete("/messages/routes/{route_id}", status_code=204)
def delete_route(context: Writer, route_id: UUID) -> None:
    context.services.delivery.delete_route(route_id)
    context.audit("route.delete", resource=str(route_id))


@router.post("/messages/silences", status_code=201)
def create_silence(context: Writer, data: SilenceInput) -> list[Silence]:
    """A maintenance period. Messages are kept in the history, but not sent."""
    context.services.delivery.add_silence(data, context.user.email)
    context.audit("silence.create", resource=data.topic or "everything", reason=data.reason,
                  ends_at=data.ends_at.isoformat())  # fmt: skip
    return context.services.delivery.silences()


@router.delete("/messages/silences/{silence_id}", status_code=204)
def end_silence(context: Writer, silence_id: UUID) -> None:
    context.services.delivery.end_silence(silence_id)
    context.audit("silence.end", resource=str(silence_id))


@router.get("/messages")
def history(
    context: Reader,
    status: Literal["", "queued", "sending", "accepted", "failed", "unknown", "silenced"] = "",
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
) -> list[Notification]:
    return context.services.delivery.history(status, limit)


@router.post("/messages/{message_id}/again", status_code=202)
def send_again(context: Writer, message_id: UUID) -> None:
    context.services.delivery.again(message_id)
    context.audit("message.again", resource=str(message_id))


@router.get("/source-problems")
def source_problems(context: Reader) -> list[dict[str, Any]]:
    """Log sources that are silent or send something other than before. Open ones come first."""
    return [{**p.model_dump(), "text": p.text} for p in context.services.quality.recent()]


@router.get("/platform-check")
def platform_check(context: Reader) -> dict[str, Any]:
    """The test events that go through the whole way of a real one."""
    canary = context.services.canary
    runs: list[Run] = canary.history()
    return {"minutes": canary.settings.canary_minutes, "runs": runs}
