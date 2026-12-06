from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import TenantContext, require_roles, resolve_tenant_context
from app.database.session import get_db
from app.firewall.decision_engine.engine import decision_engine
from app.firewall.pipeline import firewall_pipeline
from app.firewall.provenance.engine import provenance_risk_engine
from app.firewall.sanitizer.engine import dual_stage_sanitizer
from app.firewall.verifier.engine import semantic_verifier
from app.models.entities import RoleEnum, SecurityPolicy
from app.schemas.firewall import (
    ActionRecordIn,
    AnomalyResult,
    FingerprintResult,
    FirewallEvaluationResponse,
)

router = APIRouter(prefix="/firewall", tags=["Firewall"])


@router.post("/intercept", response_model=FirewallEvaluationResponse)
def intercept_action(
    payload: ActionRecordIn,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.DEVELOPER, RoleEnum.SECURITY_ANALYST])),
    db: Session = Depends(get_db),
):
    if payload.organization_id and payload.organization_id != ctx.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant action submission denied")

    return firewall_pipeline.evaluate_action(
        db=db,
        action_in=payload,
        organization_id=ctx.organization_id,
        user_id=ctx.user.id if ctx.user else None,
    )


@router.post("/verify")
def verify_goal_alignment(
    payload: ActionRecordIn,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    policy = (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.organization_id == ctx.organization_id, SecurityPolicy.is_active == True)  # noqa: E712
        .first()
    )
    risk_tier = provenance_risk_engine.classify_risk_tier(payload.tool_name, payload.risk_tier, policy)
    sanitizer_res = dual_stage_sanitizer.analyze(payload.raw_content, payload.proposed_action, payload.tool_input_parameters)
    verifier_res = semantic_verifier.verify(
        user_goal=payload.user_goal,
        tool_name=payload.tool_name,
        tool_input_parameters=payload.tool_input_parameters,
        proposed_action=payload.proposed_action,
        source_provenance=payload.source_provenance,
        sanitizer_flagged=sanitizer_res.sanitizer_flag,
        risk_tier=risk_tier,
    )
    return {"sanitizer": sanitizer_res, "verifier": verifier_res, "risk_tier": risk_tier}


@router.post("/decide")
def decide_action_dry_run(
    payload: ActionRecordIn,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    policy = (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.organization_id == ctx.organization_id, SecurityPolicy.is_active == True)  # noqa: E712
        .first()
    )
    risk_tier = provenance_risk_engine.classify_risk_tier(payload.tool_name, payload.risk_tier, policy)
    sanitizer_res = dual_stage_sanitizer.analyze(payload.raw_content, payload.proposed_action, payload.tool_input_parameters)
    verifier_res = semantic_verifier.verify(
        user_goal=payload.user_goal,
        tool_name=payload.tool_name,
        tool_input_parameters=payload.tool_input_parameters,
        proposed_action=payload.proposed_action,
        source_provenance=payload.source_provenance,
        sanitizer_flagged=sanitizer_res.sanitizer_flag,
        risk_tier=risk_tier,
    )
    prov_res = provenance_risk_engine.evaluate(
        source_provenance=payload.source_provenance,
        tool_name=payload.tool_name,
        risk_tier=risk_tier,
        alignment_score=verifier_res.alignment_score,
        is_aligned=verifier_res.is_aligned,
        sanitizer_flag=sanitizer_res.sanitizer_flag,
        sanitizer_confidence=sanitizer_res.confidence,
    )
    dec = decision_engine.decide(
        tool_name=payload.tool_name,
        user_goal=payload.user_goal,
        proposed_action=payload.proposed_action,
        sanitizer=sanitizer_res,
        verifier=verifier_res,
        provenance_risk=prov_res,
        anomaly=AnomalyResult(anomaly_score=0.0, anomaly_detected=False, anomaly_explanation="dry-run"),
        fingerprint=FingerprintResult(similarity_score=0.0, confidence=0.0, backend="dry-run"),
        policy=policy,
        defense_profile=payload.defense_profile,
    )
    return {
        "decision": dec.decision,
        "reasoning": dec.reasoning,
        "requires_human_approval": dec.requires_human_approval,
        "trust_score": prov_res.trust_score,
        "risk_tier": risk_tier,
        "authorization": dec.authorization,
        "explanation": dec.explanation,
    }
