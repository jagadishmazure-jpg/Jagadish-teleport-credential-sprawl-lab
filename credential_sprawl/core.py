"""Credential sprawl scorer: fictional offline simulation. By Aventure Cloud.

Scores invented credentials for sprawl risk. No real secrets, no network.
"""
from dataclasses import dataclass

KINDS = {"ssh_key", "api_key", "password", "certificate", "token"}
GRADES = ("minimal", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Credential:
    id: str
    owner: str | None
    kind: str
    age_days: int
    last_used_days_ago: int | None
    environment: str = "dev"
    shared: bool = False
    never_expires: bool = False
    owner_active: bool = True

    def __post_init__(self):
        if not self.id or not self.id.strip():
            raise ValueError("credential id is required")
        if self.kind not in KINDS:
            raise ValueError(f"unknown credential kind: {self.kind!r}")
        if self.age_days < 0:
            raise ValueError("age_days cannot be negative")
        if self.last_used_days_ago is not None and self.last_used_days_ago < 0:
            raise ValueError("last_used_days_ago cannot be negative")


@dataclass(frozen=True)
class Scored:
    credential_id: str
    score: int
    grade: str
    findings: tuple


def grade_for(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 10:
        return "low"
    return "minimal"


def score_credential(cred: Credential) -> Scored:
    if cred is None:
        raise ValueError("credential is required")
    points = 0
    findings = []
    if not cred.owner or not cred.owner.strip():
        points += 30
        findings.append("no_owner")
    elif not cred.owner_active:
        points += 25
        findings.append("inactive_owner")
    if cred.shared:
        points += 20
        findings.append("shared_credential")
    if cred.never_expires:
        points += 20
        findings.append("never_expires")
    if cred.age_days > 365:
        points += 20
        findings.append("older_than_one_year")
    elif cred.age_days > 180:
        points += 10
        findings.append("older_than_six_months")
    elif cred.age_days > 90:
        points += 5
        findings.append("older_than_ninety_days")
    if cred.last_used_days_ago is None:
        points += 15
        findings.append("never_used")
    elif cred.last_used_days_ago > 180:
        points += 20
        findings.append("unused_over_six_months")
    elif cred.last_used_days_ago > 90:
        points += 10
        findings.append("unused_over_ninety_days")
    if cred.environment == "prod":
        points += 10
        findings.append("production_scope")
    points = min(points, 100)
    return Scored(cred.id, points, grade_for(points), tuple(findings))


_RECOMMENDATIONS = {
    "no_owner": "assign an owner or delete the credential",
    "inactive_owner": "transfer ownership or delete the credential",
    "shared_credential": "replace shared use with per-person short-lived certificates",
    "never_expires": "set an expiry or move to short-lived certificates",
    "never_used": "delete never-used credentials",
    "unused_over_six_months": "delete or re-justify stale credentials",
    "production_scope": "review production scope first",
}


def scan(credentials) -> dict:
    creds = list(credentials or [])
    ids = [c.id for c in creds]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate credential ids in inventory")
    scored = [score_credential(c) for c in creds]
    counts = {g: 0 for g in GRADES}
    for s in scored:
        counts[s.grade] += 1
    index = round(sum(s.score for s in scored) / len(scored), 1) if scored else 0.0
    seen = []
    for s in scored:
        for f in s.findings:
            rec = _RECOMMENDATIONS.get(f)
            if rec and rec not in seen:
                seen.append(rec)
    worst = sorted(scored, key=lambda s: (-s.score, s.credential_id))
    return {
        "total": len(scored),
        "sprawl_index": index,
        "grade_counts": counts,
        "worst_first": [s.credential_id for s in worst],
        "recommendations": seen,
        "scored": scored,
    }


def stale_credentials(credentials, threshold_days: int = 90) -> list:
    if threshold_days < 0:
        raise ValueError("threshold_days cannot be negative")
    return [
        c for c in (credentials or [])
        if c.last_used_days_ago is None or c.last_used_days_ago > threshold_days
    ]


def _sample():
    return [
        Credential("cred-001", None, "ssh_key", 800, 400, "prod", True, True),
        Credential("cred-002", "priya", "api_key", 200, 120, "prod", False, True),
        Credential("cred-003", "sam", "certificate", 10, 1, "dev", False, False),
        Credential("cred-004", "lee", "token", 30, None, "staging", False, False),
    ]


def run_demo() -> dict:
    report = scan(_sample())
    return {
        "credentials_scanned": report["total"],
        "sprawl_index": report["sprawl_index"],
        "grade_counts": report["grade_counts"],
        "worst_first": report["worst_first"],
        "recommendations": len(report["recommendations"]),
    }


def run_evaluation() -> list:
    sample = _sample()
    report = scan(sample)
    worst = score_credential(sample[0])
    clean = score_credential(sample[2])
    checks = [
        ("shared ownerless never-expiring prod key is critical", worst.grade == "critical"),
        ("fresh owned short-lived cert is minimal", clean.grade == "minimal" and clean.score == 0),
        ("worst credential sorts first", report["worst_first"][0] == "cred-001"),
        ("empty inventory index is zero", scan([])["sprawl_index"] == 0.0),
    ]
    try:
        Credential("x", "a", "magic_key", 1, 1)
        checks.append(("unknown kind rejected", False))
    except ValueError:
        checks.append(("unknown kind rejected", True))
    try:
        scan([sample[2], sample[2]])
        checks.append(("duplicate ids rejected", False))
    except ValueError:
        checks.append(("duplicate ids rejected", True))
    return checks
