"""One figure for the state of security, with the reasons that make it up.

The figure starts at 100 and loses points for what is open now. It is a guide for the order of
work, not a measurement of safety: it knows nothing about systems that send no logs.
"""

from typing import TYPE_CHECKING

from pydantic import BaseModel

if TYPE_CHECKING:
    from app.siem.alerts import AlertService
    from app.siem.assets import AssetService
    from app.siem.behavior import BehaviorService
    from app.siem.sources import SourceService


class Reason(BaseModel):
    points: int
    text: str
    link: str


class Posture(BaseModel):
    score: int
    reasons: list[Reason]


# what: (points for each one, at most, text for one, text for several, page)
_PARTS: dict[str, tuple[int, int, str, str, str]] = {
    "critical_alerts": (10, 30, "open critical alert", "open critical alerts",
                        "/alerts?severity=critical"),
    "high_alerts": (2, 14, "open high alert", "open high alerts", "/alerts?severity=high"),
    "exploited": (5, 20, "open vulnerability that attackers use",
                  "open vulnerabilities that attackers use", "/inventory?vulnerable=1"),
    "critical_assets": (2, 10, "asset with a critical vulnerability",
                        "assets with critical vulnerabilities", "/inventory?vulnerable=1"),
    "risky_entities": (3, 12, "account or computer with a high risk score",
                       "accounts and computers with a high risk score", "/behavior"),
    "silent_sources": (3, 9, "log source went silent", "log sources went silent", "/sources"),
    "failing_rules": (2, 5, "detection rule that fails", "detection rules that fail",
                      "/detections"),
}  # fmt: skip


def posture(counts: dict[str, int]) -> Posture:
    reasons = []
    for name, (each, most, one, several, link) in _PARTS.items():
        count = counts.get(name, 0)
        if count:
            reasons.append(Reason(points=-min(most, each * count), link=link,
                                  text=f"{count} {one if count == 1 else several}"))  # fmt: skip
    return Posture(score=100 + sum(r.points for r in reasons), reasons=reasons)


def failing_rules(alerts: "AlertService") -> int:
    rows = alerts.db.query(
        f"SELECT count() FROM {alerts.db.app}.rule_state FINAL WHERE error != ''", account="rw"
    ).rows
    return int(rows[0][0])


def current(
    alerts: "AlertService", assets: "AssetService", behavior: "BehaviorService",
    sources: "SourceService",
) -> Posture:  # fmt: skip
    """The figure for what is open right now."""
    waiting, inventory = alerts.open_by_severity(), assets.posture()
    risky = [e for e in behavior.entities(days=2) if e["score"] >= 60]
    return posture({
        "critical_alerts": waiting.get("critical", 0), "high_alerts": waiting.get("high", 0),
        "exploited": inventory["exploited"], "critical_assets": inventory["critical_assets"],
        "risky_entities": len(risky),
        "silent_sources": sum(s.state == "silent" for s in sources.all()),
        "failing_rules": failing_rules(alerts),
    })  # fmt: skip
