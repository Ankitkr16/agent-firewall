from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import TenantContext, require_roles, resolve_tenant_context
from app.database.session import get_db
from app.firewall.fingerprint.engine import fingerprint_engine
from app.firewall.pipeline import compute_action_hash
from app.models.entities import (
    ActionRecord,
    ApprovalRequest,
    ApprovalStatusEnum,
    AttackFingerprint,
    AuditLog,
    DecisionEnum,
    FirewallDecision,
    ProvenanceRecord,
    RiskTierEnum,
    RoleEnum,
    SecurityEvent,
    SecurityPolicy,
)
from app.schemas.firewall import ApprovalDecisionIn, PolicyCreateOrUpdate
from app.services.audit import record_audit_log
from app.tools.registry import execution_registry
from app.websocket.manager import ws_manager

router = APIRouter(prefix="/security", tags=["Security & Approvals"])


@router.get("/events")
def list_security_events(
    decision: Optional[DecisionEnum] = None,
    search: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityEvent).filter(SecurityEvent.organization_id == ctx.organization_id)
    if decision:
        q = q.filter(SecurityEvent.decision == decision)
    if search:
        like_pat = f"%{search}%"
        q = q.filter(
            (SecurityEvent.tool_name.ilike(like_pat))
            | (SecurityEvent.proposed_action.ilike(like_pat))
            | (SecurityEvent.reason.ilike(like_pat))
        )
    total = q.count()
    items = q.order_by(SecurityEvent.created_at.desc()).offset(skip).limit(min(limit, 200)).all()
    return {"total": total, "items": items}


@router.get("/actions")
def list_action_records(
    skip: int = 0,
    limit: int = 50,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(ActionRecord, FirewallDecision)
        .outerjoin(FirewallDecision, FirewallDecision.action_record_id == ActionRecord.id)
        .filter(ActionRecord.organization_id == ctx.organization_id)
        .order_by(ActionRecord.timestamp.desc())
        .offset(skip)
        .limit(min(limit, 200))
        .all()
    )
    result = []
    for action, dec in rows:
        result.append(
            {
                "id": action.id,
                "request_id": action.request_id,
                "session_id": action.session_id,
                "agent_id": action.agent_id,
                "user_goal": action.user_goal,
                "tool_name": action.tool_name,
                "tool_input_parameters": action.tool_input_parameters,
                "proposed_action": action.proposed_action,
                "source_provenance": action.source_provenance,
                "raw_content": action.raw_content,
                "risk_tier": action.risk_tier.value,
                "timestamp": action.timestamp,
                "decision": dec.decision.value if dec else None,
                "trust_score": dec.trust_score if dec else None,
                "sanitizer_flag": dec.sanitizer_flag if dec else False,
                "sanitizer_details": dec.sanitizer_details if dec else {},
                "verifier_alignment": dec.verifier_alignment if dec else True,
                "verifier_details": dec.verifier_details if dec else {},
                "provenance_details": dec.provenance_details if dec else {},
                "anomaly_score": dec.anomaly_score if dec else 0.0,
                "anomaly_detected": dec.anomaly_detected if dec else False,
                "anomaly_details": dec.anomaly_details if dec else {},
                "fingerprint_details": dec.fingerprint_details if dec else {},
                "dlp_details": dec.dlp_details if dec else {},
                "authorization_details": dec.authorization_details if dec else {},
                "taint_details": dec.taint_details if dec else {},
                "sequence_details": dec.sequence_details if dec else {},
                "explanation_json": dec.explanation_json if dec else {},
                "risk_score": dec.risk_score if dec else 0.0,
                "reasoning": dec.reasoning if dec else "",
                "latency_ms": dec.latency_ms if dec else 0.0,
                "tool_executed": dec.tool_executed if dec else False,
                "execution_result": dec.execution_result if dec else None,
            }
        )
    return result


@router.get("/approvals")
def list_approvals(
    status_filter: Optional[ApprovalStatusEnum] = None,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    q = (
        db.query(ApprovalRequest, ActionRecord, FirewallDecision)
        .join(ActionRecord, ApprovalRequest.action_record_id == ActionRecord.id)
        .outerjoin(FirewallDecision, FirewallDecision.action_record_id == ActionRecord.id)
        .filter(ApprovalRequest.organization_id == ctx.organization_id)
    )
    if status_filter:
        q = q.filter(ApprovalRequest.status == status_filter)
    rows = q.order_by(ApprovalRequest.created_at.desc()).limit(100).all()

    now = datetime.now(timezone.utc)
    output = []
    for req, act, dec in rows:
        exp = req.expires_at if req.expires_at.tzinfo else req.expires_at.replace(tzinfo=timezone.utc)
        if req.status == ApprovalStatusEnum.PENDING and exp < now:
            req.status = ApprovalStatusEnum.EXPIRED
            db.commit()
        output.append(
            {
                "id": req.id,
                "organization_id": req.organization_id,
                "action_record_id": req.action_record_id,
                "status": req.status.value,
                "reason_for_flag": req.reason_for_flag,
                "nonce": req.nonce,
                "action_hash": req.action_hash,
                "session_id": req.session_id,
                "risk_level": req.risk_level,
                "reviewed_by_id": req.reviewed_by_id,
                "review_comment": req.review_comment,
                "reviewed_at": req.reviewed_at,
                "expires_at": req.expires_at,
                "created_at": req.created_at,
                "action_details": {
                    "user_goal": act.user_goal,
                    "tool_name": act.tool_name,
                    "tool_input_parameters": act.tool_input_parameters,
                    "proposed_action": act.proposed_action,
                    "source_provenance": act.source_provenance,
                    "risk_tier": act.risk_tier.value,
                    "trust_score": dec.trust_score if dec else None,
                    "sanitizer_details": dec.sanitizer_details if dec else {},
                    "verifier_details": dec.verifier_details if dec else {},
                    "anomaly_details": dec.anomaly_details if dec else {},
                },
            }
        )
    return output


@router.post("/approvals/{approval_id}/resolve")
def resolve_approval(
    approval_id: str,
    payload: ApprovalDecisionIn,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.SECURITY_ANALYST])),
    db: Session = Depends(get_db),
):
    req = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.id == approval_id, ApprovalRequest.organization_id == ctx.organization_id)
        .first()
    )
    if not req:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")

    if req.nonce != payload.nonce:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Invalid or replayed approval nonce")
    if req.status != ApprovalStatusEnum.PENDING:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Approval already resolved ({req.status.value})")

    now = datetime.now(timezone.utc)
    exp = req.expires_at if req.expires_at.tzinfo else req.expires_at.replace(tzinfo=timezone.utc)
    if exp < now:
        req.status = ApprovalStatusEnum.EXPIRED
        db.commit()
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="Approval request has expired")

    action = db.query(ActionRecord).filter(ActionRecord.id == req.action_record_id).first()
    decision_rec = db.query(FirewallDecision).filter(FirewallDecision.action_record_id == req.action_record_id).first()

    # Verify cryptographic action hash binding (invalidates approval if action/params mutated)
    if action and req.action_hash:
        current_hash = compute_action_hash(
            session_id=action.session_id,
            user_goal=action.user_goal,
            tool_name=action.tool_name,
            tool_input_parameters=action.tool_input_parameters or {},
            proposed_action=action.proposed_action,
        )
        if current_hash != req.action_hash or (payload.action_hash and payload.action_hash != req.action_hash):
            req.status = ApprovalStatusEnum.EXPIRED
            req.review_comment = "Invalidated: action or parameters changed after flagging."
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Approval invalidated: action hash mismatch (parameters or action modified). Request a new approval.",
            )

    # Check absolute hard security restriction on active policy
    policy = (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.organization_id == ctx.organization_id, SecurityPolicy.is_active == True)  # noqa: E712
        .first()
    )
    if payload.action == "APPROVE" and policy and action:
        if action.tool_name in set(policy.hard_block_tools) or action.risk_tier == RiskTierEnum.CRITICAL:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Human approval cannot override CRITICAL/hard-blocked policy restriction for '{action.tool_name}'",
            )

    req.reviewed_by_id = ctx.user.id if ctx.user else None
    req.review_comment = payload.comment.strip()
    req.reviewed_at = now

    execution_result = None
    if payload.action == "APPROVE":
        req.status = ApprovalStatusEnum.APPROVED
        if action and decision_rec:
            ticket = execution_registry.issue_authorization_ticket(
                request_id=action.request_id,
                tool_name=action.tool_name,
                decision="ALLOW",
            )
            execution_result = execution_registry.execute_authorized(
                request_id=action.request_id,
                tool_name=action.tool_name,
                parameters=action.tool_input_parameters,
                authorization_ticket=ticket,
            )
            decision_rec.decision = DecisionEnum.ALLOW
            decision_rec.tool_executed = True
            decision_rec.execution_result = execution_result
            decision_rec.reasoning += f" | Approved by human analyst ({payload.comment or 'no comment'})"
            if isinstance(decision_rec.explanation_json, dict):
                expl = dict(decision_rec.explanation_json)
                expl["human_approval_status"] = "APPROVED"
                decision_rec.explanation_json = expl
    else:
        req.status = ApprovalStatusEnum.REJECTED
        if decision_rec:
            decision_rec.decision = DecisionEnum.BLOCK
            decision_rec.tool_executed = False
            decision_rec.reasoning += f" | Rejected by human analyst ({payload.comment or 'no comment'})"
            if isinstance(decision_rec.explanation_json, dict):
                expl = dict(decision_rec.explanation_json)
                expl["human_approval_status"] = "REJECTED"
                decision_rec.explanation_json = expl

    db.commit()
    record_audit_log(
        db,
        organization_id=ctx.organization_id,
        action=f"approval.{req.status.value.lower()}",
        resource_type="approval_request",
        resource_id=req.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={"comment": req.review_comment, "tool": action.tool_name if action else None},
    )
    ws_manager.broadcast_sync(
        ctx.organization_id,
        {
            "type": "approval_resolved",
            "approval_id": req.id,
            "status": req.status.value,
            "tool_name": action.tool_name if action else "",
            "timestamp": now.isoformat(),
        },
    )
    return {"id": req.id, "status": req.status.value, "execution_result": execution_result}


@router.get("/policies")
def list_policies(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    return (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.organization_id == ctx.organization_id)
        .order_by(SecurityPolicy.updated_at.desc())
        .all()
    )


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: PolicyCreateOrUpdate,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.SECURITY_ANALYST])),
    db: Session = Depends(get_db),
):
    if payload.is_active:
        db.query(SecurityPolicy).filter(SecurityPolicy.organization_id == ctx.organization_id).update({"is_active": False})
    policy = SecurityPolicy(organization_id=ctx.organization_id, **payload.model_dump())
    db.add(policy)
    db.commit()
    db.refresh(policy)
    record_audit_log(
        db,
        organization_id=ctx.organization_id,
        action="policy.created",
        resource_type="security_policy",
        resource_id=policy.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={"name": policy.name},
    )
    return policy


@router.put("/policies/{policy_id}")
def update_policy(
    policy_id: str,
    payload: PolicyCreateOrUpdate,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.SECURITY_ANALYST])),
    db: Session = Depends(get_db),
):
    policy = (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.id == policy_id, SecurityPolicy.organization_id == ctx.organization_id)
        .first()
    )
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")
    if payload.is_active:
        db.query(SecurityPolicy).filter(
            SecurityPolicy.organization_id == ctx.organization_id,
            SecurityPolicy.id != policy_id,
        ).update({"is_active": False})
    for k, v in payload.model_dump().items():
        setattr(policy, k, v)
    db.commit()
    db.refresh(policy)
    return policy


@router.get("/fingerprints")
def list_fingerprints(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    db_fps = (
        db.query(AttackFingerprint)
        .filter(
            (AttackFingerprint.organization_id == ctx.organization_id)
            | (AttackFingerprint.organization_id.is_(None))
        )
        .all()
    )
    seed_list = list(fingerprint_engine._records.values())
    return {"seed_fingerprints": seed_list, "custom_fingerprints": db_fps, "backend": fingerprint_engine.backend_name}


@router.get("/audit-logs")
def list_audit_logs(
    skip: int = 0,
    limit: int = 100,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    return (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == ctx.organization_id)
        .order_by(AuditLog.created_at.desc())
        .offset(skip)
        .limit(min(limit, 200))
        .all()
    )


@router.get("/dlp-events")
def list_dlp_events(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(FirewallDecision, ActionRecord)
        .join(ActionRecord, FirewallDecision.action_record_id == ActionRecord.id)
        .filter(FirewallDecision.organization_id == ctx.organization_id)
        .order_by(FirewallDecision.created_at.desc())
        .limit(150)
        .all()
    )
    return [
        {
            "id": dec.id,
            "action_record_id": act.id,
            "session_id": act.session_id,
            "tool_name": act.tool_name,
            "decision": dec.decision.value,
            "dlp_details": dec.dlp_details,
            "created_at": dec.created_at,
        }
        for dec, act in rows
        if (dec.dlp_details or {}).get("dlp_triggered")
    ]


@router.get("/provenance")
def list_provenance_records(
    session_id: Optional[str] = None,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    q = db.query(ProvenanceRecord).filter(ProvenanceRecord.organization_id == ctx.organization_id)
    if session_id:
        q = q.filter(ProvenanceRecord.session_id == session_id)
    return q.order_by(ProvenanceRecord.created_at.desc()).limit(200).all()


@router.get("/multistep-sequences")
def list_multistep_sequences(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(FirewallDecision, ActionRecord)
        .join(ActionRecord, FirewallDecision.action_record_id == ActionRecord.id)
        .filter(FirewallDecision.organization_id == ctx.organization_id)
        .order_by(FirewallDecision.created_at.desc())
        .limit(200)
        .all()
    )
    return [
        {
            "id": dec.id,
            "session_id": act.session_id,
            "tool_name": act.tool_name,
            "decision": dec.decision.value,
            "risk_tier": dec.risk_tier.value,
            "anomaly_score": dec.anomaly_score,
            "anomaly_detected": dec.anomaly_detected,
            "sequence_details": dec.sequence_details,
            "taint_details": dec.taint_details,
            "created_at": dec.created_at,
        }
        for dec, act in rows
        if (dec.sequence_details or {}).get("sequence_anomaly_detected") or dec.anomaly_detected
    ]
