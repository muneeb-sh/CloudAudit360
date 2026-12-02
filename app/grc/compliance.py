"""Control status evaluation and framework compliance scores."""

from __future__ import annotations

from collections import defaultdict

from sqlalchemy.orm import Session

from app.models import CheckControlMap, Control, ControlResult, Finding, Policy
from app.schemas import ComplianceScore


def evaluate_controls(db: Session, scan_id: int) -> list[ControlResult]:
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    # Prefer custom when custom and an external scanner both report the same check+asset
    by_key: dict[tuple[str, int | None], Finding] = {}
    for f in findings:
        key = (f.check_id, f.asset_id)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = f
        elif f.source == "custom" and existing.source != "custom":
            by_key[key] = f

    scored_findings = list(by_key.values())

    maps = db.query(CheckControlMap).all()
    control_checks: dict[int, set[str]] = defaultdict(set)
    for m in maps:
        control_checks[m.control_id].add(m.check_id)

    # Clear previous results for this scan
    db.query(ControlResult).filter(ControlResult.scan_id == scan_id).delete()

    results: list[ControlResult] = []
    all_controls = db.query(Control).all()
    for ctrl in all_controls:
        check_ids = control_checks.get(ctrl.id, set())
        if not check_ids:
            status = "NOT_ASSESSED"
            fail_count = 0
        else:
            relevant = [f for f in scored_findings if f.check_id in check_ids]
            if not relevant:
                status = "NOT_ASSESSED"
                fail_count = 0
            else:
                failing = [f for f in relevant if f.status == "FAIL"]
                fail_count = len(failing)
                if fail_count == 0:
                    # Checks that errored (e.g. AccessDenied) cannot prove a control passes
                    has_error = any(f.status == "ERROR" for f in relevant)
                    status = "NOT_ASSESSED" if has_error else "PASS"
                else:
                    status = "FAIL"

        row = ControlResult(
            scan_id=scan_id,
            control_id=ctrl.id,
            status=status,
            failing_finding_count=fail_count,
        )
        db.add(row)
        results.append(row)

    db.flush()
    return results


def framework_scores(db: Session, scan_id: int) -> list[ComplianceScore]:
    rows = (
        db.query(ControlResult, Control)
        .join(Control, Control.id == ControlResult.control_id)
        .filter(ControlResult.scan_id == scan_id)
        .all()
    )
    by_fw: dict[str, list[ControlResult]] = defaultdict(list)
    for result, ctrl in rows:
        by_fw[ctrl.framework].append(result)

    scores: list[ComplianceScore] = []
    for framework, results in sorted(by_fw.items()):
        pass_c = sum(1 for r in results if r.status == "PASS")
        fail_c = sum(1 for r in results if r.status == "FAIL")
        na_c = sum(1 for r in results if r.status == "NOT_ASSESSED")
        denom = pass_c + fail_c
        score = (pass_c / denom * 100.0) if denom else 0.0
        total = len(results)
        coverage = ((total - na_c) / total * 100.0) if total else 0.0
        scores.append(
            ComplianceScore(
                framework=framework,
                pass_count=pass_c,
                fail_count=fail_c,
                not_assessed=na_c,
                score=round(score, 1),
                coverage=round(coverage, 1),
            )
        )
    return scores


def policy_compliance(db: Session, scan_id: int) -> list[dict]:
    """Derive policy compliance from linked control results for a scan."""
    results = {
        r.control_id: r
        for r in db.query(ControlResult).filter(ControlResult.scan_id == scan_id).all()
    }
    out = []
    for policy in db.query(Policy).all():
        linked = policy.linked_control_ids or []
        statuses = [results[cid].status for cid in linked if cid in results]
        if not statuses:
            overall = "NOT_ASSESSED"
        elif any(s == "FAIL" for s in statuses):
            overall = "FAIL"
        elif all(s == "PASS" for s in statuses):
            overall = "PASS"
        else:
            overall = "NOT_ASSESSED"
        out.append(
            {
                "id": policy.id,
                "name": policy.name,
                "statement": policy.statement,
                "linked_control_ids": linked,
                "status": overall,
                "control_statuses": statuses,
            }
        )
    return out
