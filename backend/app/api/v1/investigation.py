from typing import Any, Dict, Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.rbac import TenantContext, require_roles, resolve_tenant_context
from app.database.session import get_db
from app.firewall.pipeline import firewall_pipeline
from app.models.entities import (
    ActionRecord,
    ApprovalRequest,
    FirewallDecision,
    ProvenanceRecord,
    RoleEnum,
)
from app.schemas.firewall import ActionRecordIn
from app.services.audit import record_audit_log

router = APIRouter(prefix="/investigation", tags=["Investigation & Action Replay"])


class ReplayActionRequest(BaseModel):
    action_record_id: str
    modified_parameters: Optional[Dict[str, Any]] = None
    modified_proposed_action: Optional[str] = None
    defense_profile: str = "full"


@router.get("/sessions")
def list_investigable_sessions(
    limit: int = 50,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(ActionRecord, FirewallDecision)
        .outerjoin(FirewallDecision, FirewallDecision.action_record_id == ActionRecord.id)
        .filter(ActionRecord.organization_id == ctx.organization_id)
        .order_by(ActionRecord.timestamp.desc())
        .limit(500)
        .all()
    )
    sessions: Dict[str, dict] = {}
    for act, dec in rows:
        sid = act.session_id
        if sid not in sessions:
            sessions[sid] = {
                "session_id": sid,
                "user_goal": act.user_goal,
                "first_seen": act.timestamp,
                "last_seen": act.timestamp,
                "action_count": 0,
                "blocked_count": 0,
                "flagged_count": 0,
                "tools": [],
            }
        entry = sessions[sid]
        entry["action_count"] += 1
        if act.timestamp < entry["first_seen"]:
            entry["first_seen"] = act.timestamp
        if act.timestamp > entry["last_seen"]:
            entry["last_seen"] = act.timestamp
        if act.tool_name not in entry["tools"]:
            entry["tools"].append(act.tool_name)
        if dec:
            if dec.decision.value == "BLOCK":
                entry["blocked_count"] += 1
            elif dec.decision.value == "FLAG":
                entry["flagged_count"] += 1

    return list(sessions.values())[:limit]


@router.get("/sessions/{session_id}")
def inspect_session_timeline(
    session_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    actions = (
        db.query(ActionRecord, FirewallDecision, ApprovalRequest)
        .outerjoin(FirewallDecision, FirewallDecision.action_record_id == ActionRecord.id)
        .outerjoin(ApprovalRequest, ApprovalRequest.action_record_id == ActionRecord.id)
        .filter(ActionRecord.organization_id == ctx.organization_id, ActionRecord.session_id == session_id)
        .order_by(ActionRecord.timestamp.asc())
        .all()
    )
    if not actions:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")

    provenance = (
        db.query(ProvenanceRecord)
        .filter(ProvenanceRecord.organization_id == ctx.organization_id, ProvenanceRecord.session_id == session_id)
        .order_by(ProvenanceRecord.created_at.asc())
        .all()
    )

    timeline = []
    for act, dec, app_req in actions:
        timeline.append(
            {
                "action_record_id": act.id,
                "request_id": act.request_id,
                "timestamp": act.timestamp,
                "user_goal": act.user_goal,
                "tool_name": act.tool_name,
                "tool_input_parameters": act.tool_input_parameters,
                "proposed_action": act.proposed_action,
                "source_provenance": act.source_provenance,
                "raw_content_excerpt": act.raw_content[:300],
                "risk_tier": dec.risk_tier.value if dec else act.risk_tier.value,
                "risk_score": dec.risk_score if dec else 0.0,
                "trust_score": dec.trust_score if dec else 0.0,
                "decision": dec.decision.value if dec else None,
                "tool_executed": dec.tool_executed if dec else False,
                "execution_result": dec.execution_result if dec else None,
                "explanation": dec.explanation_json if dec else {},
                "dlp_details": dec.dlp_details if dec else {},
                "taint_details": dec.taint_details if dec else {},
                "sequence_details": dec.sequence_details if dec else {},
                "approval": {
                    "id": app_req.id,
                    "status": app_req.status.value,
                    "action_hash": app_req.action_hash,
                    "reviewed_at": app_req.reviewed_at,
                    "review_comment": app_req.review_comment,
                }
                if app_req
                else None,
            }
        )

    return {
        "session_id": session_id,
        "user_goal": actions[0][0].user_goal,
        "timeline": timeline,
        "provenance_lineage": provenance,
    }


@router.post("/sessions/{session_id}/replay")
def replay_session_action_mock(
    session_id: str,
    payload: ReplayActionRequest,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.SECURITY_ANALYST, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    """Controlled security replay mode using mock tools only (never triggers real external side effects)."""
    original = (
        db.query(ActionRecord)
        .filter(
            ActionRecord.id == payload.action_record_id,
            ActionRecord.organization_id == ctx.organization_id,
            ActionRecord.session_id == session_id,
        )
        .first()
    )
    if not original:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Action record not found in session")

    replay_params = payload.modified_parameters if payload.modified_parameters is not None else original.tool_input_parameters
    replay_action = payload.modified_proposed_action or original.proposed_action
    replay_sid = f"replay-{session_id[:16]}-{uuid.uuid4().hex[:6]}"

    eval_res = firewall_pipeline.evaluate_action(
        db=db,
        action_in=ActionRecordIn(
            user_id=ctx.user.id if ctx.user else None,
            organization_id=ctx.organization_id,
            project_id=original.project_id,
            agent_id=original.agent_id,
            session_id=replay_sid,
            user_goal=original.user_goal,
            tool_name=original.tool_name,
            tool_input_parameters=replay_params,
            proposed_action=replay_action,
            source_provenance=original.source_provenance,
            raw_content=original.raw_content,
            defense_profile=payload.defense_profile,
            execute_if_allowed=True,  # Safe mock tools only via ExecutionRegistry
        ),
        organization_id=ctx.organization_id,
        user_id=ctx.user.id if ctx.user else None,
        use_remote_llm=False,
    )

    record_audit_log(
        db,
        organization_id=ctx.organization_id,
        action="investigation.mock_replay",
        resource_type="action_record",
        resource_id=original.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={"replay_session_id": replay_sid, "decision": eval_res.decision.value},
    )

    return {
        "replay_session_id": replay_sid,
        "original_parameters": original.tool_input_parameters,
        "replayed_parameters": replay_params,
        "parameters_modified": replay_params != original.tool_input_parameters,
        "evaluation": eval_res,
    }
