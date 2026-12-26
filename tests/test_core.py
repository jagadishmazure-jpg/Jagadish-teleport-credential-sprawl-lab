import pytest

from credential_sprawl.core import (
    Credential, grade_for, run_demo, run_evaluation, scan, score_credential,
    stale_credentials,
)


def cred(**kw):
    base = dict(id="c1", owner="priya", kind="ssh_key", age_days=10,
                last_used_days_ago=1, environment="dev")
    base.update(kw)
    return Credential(**base)


def test_fresh_owned_credential_scores_zero():
    s = score_credential(cred())
    assert s.score == 0 and s.grade == "minimal" and s.findings == ()


def test_no_owner_is_high_risk_finding():
    s = score_credential(cred(owner=None))
    assert "no_owner" in s.findings and s.score >= 30


def test_blank_owner_treated_as_no_owner():
    assert "no_owner" in score_credential(cred(owner="  ")).findings


def test_inactive_owner_flagged():
    s = score_credential(cred(owner_active=False))
    assert "inactive_owner" in s.findings


def test_shared_and_never_expires_stack():
    s = score_credential(cred(shared=True, never_expires=True))
    assert s.score == 40 and s.grade == "medium"


def test_worst_case_is_critical_and_capped():
    s = score_credential(cred(owner=None, age_days=900, last_used_days_ago=500,
                              environment="prod", shared=True, never_expires=True))
    assert s.grade == "critical" and s.score == 100


def test_never_used_flagged():
    assert "never_used" in score_credential(cred(last_used_days_ago=None)).findings


def test_stale_unused_flagged():
    assert "unused_over_six_months" in score_credential(
        cred(age_days=400, last_used_days_ago=200)).findings


def test_production_scope_adds_points():
    assert score_credential(cred(environment="prod")).score == 10


def test_grade_boundaries():
    assert [grade_for(x) for x in (0, 10, 25, 45, 70)] == [
        "minimal", "low", "medium", "high", "critical"]


def test_unknown_kind_rejected():
    with pytest.raises(ValueError):
        cred(kind="magic_key")


def test_negative_age_rejected():
    with pytest.raises(ValueError):
        cred(age_days=-1)


def test_empty_id_rejected():
    with pytest.raises(ValueError):
        cred(id=" ")


def test_absent_credential_rejected():
    with pytest.raises(ValueError):
        score_credential(None)


def test_scan_empty_inventory():
    report = scan([])
    assert report["total"] == 0 and report["sprawl_index"] == 0.0


def test_scan_counts_and_worst_first():
    bad = cred(id="bad", owner=None, shared=True, never_expires=True,
               age_days=800, last_used_days_ago=400, environment="prod")
    report = scan([cred(id="good"), bad])
    assert report["worst_first"][0] == "bad"
    assert report["grade_counts"]["critical"] == 1
    assert report["grade_counts"]["minimal"] == 1


def test_scan_duplicate_ids_rejected():
    with pytest.raises(ValueError):
        scan([cred(), cred()])


def test_scan_recommendations_present_for_findings():
    report = scan([cred(owner=None, shared=True)])
    assert any("owner" in r for r in report["recommendations"])
    assert any("short-lived" in r for r in report["recommendations"])


def test_stale_credentials_filter():
    fresh = cred(id="fresh")
    stale = cred(id="stale", age_days=300, last_used_days_ago=200)
    never = cred(id="never", last_used_days_ago=None)
    ids = [c.id for c in stale_credentials([fresh, stale, never])]
    assert ids == ["stale", "never"]


def test_demo_and_evaluation_gate_pass():
    assert run_demo()["credentials_scanned"] == 4
    assert all(ok for _, ok in run_evaluation())
