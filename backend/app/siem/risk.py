"""How much an alert or an asset matters. Every point has a reason that people can read."""

from dataclasses import dataclass, field

_BASE = {"informational": 5, "low": 20, "medium": 45, "high": 65, "critical": 85}
CRITICALITY = {1: "low", 2: "normal", 3: "high", 4: "critical"}


@dataclass
class Risk:
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    def add(self, points: float, reason: str) -> None:
        points = round(points)
        if points:
            self.score += points
            self.reasons.append(f"{points:+d} {reason}")

    def limited(self) -> "Risk":
        self.score = max(0, min(100, self.score))
        return self


def alert_risk(
    severity: str, confidence: int, *, threat_score: int = 0, criticality: int = 2,
    asset: str = "", entity_risk: int = 0, exploited: bool = False,
) -> Risk:  # fmt: skip
    risk = Risk()
    risk.add(_BASE.get(severity, 5), f"severity {severity}")
    risk.add((confidence - 60) / 4, f"confidence of the rule {confidence}%")
    if threat_score:
        risk.add(threat_score / 10, f"threat intelligence score {threat_score}")
    if asset:
        risk.add((criticality - 2) * 8, f"{asset} has {CRITICALITY[criticality]} importance")
    if exploited:
        risk.add(10, f"{asset} has an open vulnerability that attackers use")
    risk.add(entity_risk / 10, f"unusual behavior, score {entity_risk}")
    return risk.limited()


def asset_risk(
    criticality: int, *, highest_cvss: float, open_vulnerabilities: int, exploited: int,
    open_alerts: int, worst_alert: int, entity_risk: int,
) -> Risk:  # fmt: skip
    risk = Risk()
    risk.add(criticality * 5, f"{CRITICALITY[criticality]} importance")
    worst = f"CVSS {highest_cvss:g}"
    risk.add(highest_cvss * 3, f"one open vulnerability, {worst}" if open_vulnerabilities == 1
             else f"worst of {open_vulnerabilities} open vulnerabilities, {worst}")  # fmt: skip
    if exploited:
        risk.add(15, f"{exploited} of them used by attackers")
    if open_alerts:
        risk.add(worst_alert * 0.3, f"{open_alerts} open alerts, highest risk {worst_alert}")
    risk.add(entity_risk / 5, f"unusual behavior, score {entity_risk}")
    return risk.limited()
