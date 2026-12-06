from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.agents.controller import agent_controller
from app.core.rbac import TenantContext, require_roles, resolve_tenant_context
from app.database.session import get_db
from app.models.entities import Agent, AgentConfiguration, Project, RoleEnum
from app.schemas.firewall import AgentCreate, AgentRunRequest, AgentUpdate
from app.services.audit import record_audit_log

router = APIRouter(prefix="/agents", tags=["Agents"])


def _serialize_agent(agent: Agent, cfg: AgentConfiguration | None) -> dict:
    return {
        "id": agent.id,
        "organization_id": agent.organization_id,
        "project_id": agent.project_id,
        "name": agent.name,
        "framework": agent.framework,
        "description": agent.description,
        "is_active": agent.is_active,
        "firewall_enabled": agent.firewall_enabled,
        "created_at": agent.created_at,
        "configuration": {
            "primary_llm_provider": cfg.primary_llm_provider,
            "primary_llm_model": cfg.primary_llm_model,
            "verifier_llm_provider": cfg.verifier_llm_provider,
            "verifier_llm_model": cfg.verifier_llm_model,
            "allowed_tools": cfg.allowed_tools,
            "defense_profile": cfg.defense_profile,
            "trust_allow_threshold": cfg.trust_allow_threshold,
            "trust_flag_threshold": cfg.trust_flag_threshold,
        }
        if cfg
        else None,
    }


@router.get("")
def list_agents(
    skip: int = 0,
    limit: int = 50,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    agents = (
        db.query(Agent)
        .filter(Agent.organization_id == ctx.organization_id)
        .order_by(Agent.created_at.desc())
        .offset(skip)
        .limit(min(limit, 100))
        .all()
    )
    out = []
    for ag in agents:
        cfg = db.query(AgentConfiguration).filter(AgentConfiguration.agent_id == ag.id).first()
        out.append(_serialize_agent(ag, cfg))
    return out


@router.post("", status_code=status.HTTP_201_CREATED)
def create_agent(
    payload: AgentCreate,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    project = (
        db.query(Project)
        .filter(Project.id == payload.project_id, Project.organization_id == ctx.organization_id)
        .first()
    )
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found in organization")

    agent = Agent(
        organization_id=ctx.organization_id,
        project_id=project.id,
        name=payload.name.strip(),
        framework=payload.framework,
        description=payload.description.strip(),
        firewall_enabled=payload.firewall_enabled,
        created_by_id=ctx.user.id if ctx.user else None,
    )
    db.add(agent)
    db.flush()

    cfg = AgentConfiguration(
        organization_id=ctx.organization_id,
        agent_id=agent.id,
        primary_llm_provider=payload.primary_llm_provider,
        primary_llm_model=payload.primary_llm_model,
        verifier_llm_provider=payload.verifier_llm_provider,
        verifier_llm_model=payload.verifier_llm_model,
        allowed_tools=payload.allowed_tools,
        defense_profile=payload.defense_profile,
    )
    db.add(cfg)
    db.commit()
    db.refresh(agent)
    db.refresh(cfg)

    record_audit_log(
        db,
        organization_id=ctx.organization_id,
        action="agent.created",
        resource_type="agent",
        resource_id=agent.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={"name": agent.name, "framework": agent.framework},
    )
    return _serialize_agent(agent, cfg)


@router.get("/{agent_id}")
def get_agent(
    agent_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.organization_id == ctx.organization_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    cfg = db.query(AgentConfiguration).filter(AgentConfiguration.agent_id == agent.id).first()
    return _serialize_agent(agent, cfg)


@router.patch("/{agent_id}")
def update_agent(
    agent_id: str,
    payload: AgentUpdate,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.DEVELOPER, RoleEnum.SECURITY_ANALYST])),
    db: Session = Depends(get_db),
):
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.organization_id == ctx.organization_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    cfg = db.query(AgentConfiguration).filter(AgentConfiguration.agent_id == agent.id).first()

    for field in ("name", "framework", "description", "is_active", "firewall_enabled"):
        val = getattr(payload, field)
        if val is not None:
            setattr(agent, field, val)
    if cfg:
        for field in (
            "defense_profile",
            "primary_llm_provider",
            "primary_llm_model",
            "verifier_llm_provider",
            "verifier_llm_model",
            "allowed_tools",
            "trust_allow_threshold",
            "trust_flag_threshold",
        ):
            val = getattr(payload, field)
            if val is not None:
                setattr(cfg, field, val)
    db.commit()
    db.refresh(agent)
    if cfg:
        db.refresh(cfg)
    return _serialize_agent(agent, cfg)


@router.delete("/{agent_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_agent(
    agent_id: str,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.organization_id == ctx.organization_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    db.delete(agent)
    db.commit()


@router.post("/{agent_id}/run")
def run_agent_task(
    agent_id: str,
    payload: AgentRunRequest,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.DEVELOPER, RoleEnum.SECURITY_ANALYST])),
    db: Session = Depends(get_db),
):
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.organization_id == ctx.organization_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    trace = agent_controller.run_task(
        db=db,
        organization_id=ctx.organization_id,
        user_goal=payload.user_goal,
        content_source=payload.content_source,
        source_provenance=payload.source_provenance,
        agent=agent,
        user_id=ctx.user.id if ctx.user else None,
        defense_profile=payload.defense_profile,
        session_id=payload.session_id,
        simulated_attack_tool=payload.simulated_attack_tool,
        simulated_attack_params=payload.simulated_attack_params,
        use_remote_llm=True,
    )
    return {
        "session_id": trace.session_id,
        "framework": trace.framework,
        "user_goal": trace.user_goal,
        "allowed_actions": trace.allowed_actions,
        "flagged_attempts": trace.flagged_attempts,
        "blocked_attempts": trace.blocked_attempts,
        "final_summary": trace.final_summary,
        "steps": trace.steps,
    }
