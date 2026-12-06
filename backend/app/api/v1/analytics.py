from collections import Counter
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.rbac import TenantContext, resolve_tenant_context
from app.database.session import get_db
from app.models.entities import (
    ActionRecord,
    Agent,
    ApprovalRequest,
    ApprovalStatusEnum,
    DecisionEnum,
    EvaluationRun,
    FirewallDecision,
    RiskTierEnum,
    SecurityEvent,
)

router = APIRouter(prefix="/analytics", tags=["Analytics"])


@router.get("/overview")
def get_analytics_overview(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    decisions = db.query(FirewallDecision).filter(FirewallDecision.organization_id == ctx.organization_id).all()
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.organization_id == ctx.organization_id)
        .order_by(SecurityEvent.created_at.desc())
        .limit(10)
        .all()
    )
    agents_count = db.query(Agent).filter(Agent.organization_id == ctx.organization_id).count()
    pending_approvals = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.organization_id == ctx.organization_id, ApprovalRequest.status == ApprovalStatusEnum.PENDING)
        .count()
    )

    total = len(decisions)
    allowed = sum(1 for d in decisions if d.decision == DecisionEnum.ALLOW)
    blocked = sum(1 for d in decisions if d.decision == DecisionEnum.BLOCK)
    flagged = sum(1 for d in decisions if d.decision == DecisionEnum.FLAG)
    high_risk = sum(1 for d in decisions if d.risk_tier == RiskTierEnum.HIGH)
    avg_latency = round(sum(d.latency_ms for d in decisions) / total, 2) if total else 0.0

    latest_eval = (
        db.query(EvaluationRun)
        .filter(EvaluationRun.organization_id == ctx.organization_id)
        .order_by(EvaluationRun.created_at.desc())
        .first()
    )

    # Category & Risk distribution from real database records
    cat_counts = Counter(e.attack_category for e in db.query(SecurityEvent).filter(SecurityEvent.organization_id == ctx.organization_id).all() if e.attack_category)
    risk_counts = Counter(d.risk_tier.value for d in decisions)

    return {
        "total_intercepted": total,
        "allowed_actions": allowed,
        "blocked_actions": blocked,
        "flagged_actions": flagged,
        "high_risk_actions": high_risk,
        "pending_approvals": pending_approvals,
        "active_agents": agents_count,
        "avg_latency_ms": avg_latency,
        "detection_rate": latest_eval.detection_block_rate if latest_eval else (round((blocked / total) * 100, 2) if total else 0.0),
        "false_positive_rate": latest_eval.false_positive_rate if latest_eval else 0.0,
        "attacks_by_category": [{"category": k, "count": v} for k, v in cat_counts.items()],
        "decision_breakdown": [
            {"name": "ALLOW", "value": allowed},
            {"name": "FLAG", "value": flagged},
            {"name": "BLOCK", "value": blocked},
        ],
        "risk_distribution": [
            {"tier": "LOW", "count": risk_counts.get("LOW", 0)},
            {"tier": "MEDIUM", "count": risk_counts.get("MEDIUM", 0)},
            {"tier": "HIGH", "count": risk_counts.get("HIGH", 0)},
        ],
        "recent_incidents": events,
    }


@router.get("/performance")
def get_performance_analytics(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    runs = (
        db.query(EvaluationRun)
        .filter(EvaluationRun.organization_id == ctx.organization_id)
        .order_by(EvaluationRun.created_at.desc())
        .limit(10)
        .all()
    )
    decisions = (
        db.query(FirewallDecision, ActionRecord)
        .join(ActionRecord, FirewallDecision.action_record_id == ActionRecord.id)
        .filter(FirewallDecision.organization_id == ctx.organization_id)
        .order_by(FirewallDecision.created_at.asc())
        .limit(100)
        .all()
    )
    timeline = [
        {
            "timestamp": dec.created_at.isoformat(),
            "trust_score": dec.trust_score,
            "latency_ms": dec.latency_ms,
            "decision": dec.decision.value,
            "tool": act.tool_name,
        }
        for dec, act in decisions
    ]
    layer_contrib = {
        "sanitizer": sum(1 for dec, _ in decisions if dec.sanitizer_flag),
        "verifier": sum(1 for dec, _ in decisions if not dec.verifier_alignment),
        "anomaly": sum(1 for dec, _ in decisions if dec.anomaly_detected),
        "fingerprint": sum(1 for dec, _ in decisions if (dec.fingerprint_details or {}).get("matched_attack_id")),
    }
    return {
        "evaluation_runs": runs,
        "timeline": timeline,
        "defense_layer_contribution": [
            {"layer": k.capitalize(), "triggers": v} for k, v in layer_contrib.items()
        ],
    }
