from typing import List

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.agents.controller import agent_controller
from app.core.rbac import TenantContext, require_roles, resolve_tenant_context
from app.database.session import get_db
from app.evaluation.ablation import generate_ablation_csv, run_five_way_ablation
from app.evaluation.reports import generate_evaluation_csv, generate_evaluation_pdf
from app.evaluation.runner import run_evaluation_suite, seed_default_scenarios
from app.models.entities import AblationExperiment, AttackScenario, EvaluationResult, EvaluationRun, RoleEnum
from app.schemas.firewall import AttackScenarioIn, EvaluationRunRequest
from app.services.audit import record_audit_log

attacks_router = APIRouter(prefix="/attacks", tags=["Red Team & Attack Lab"])
evaluation_router = APIRouter(prefix="/evaluation", tags=["Evaluation & Metrics"])


@attacks_router.get("")
def list_attack_scenarios(
    include_legitimate: bool = True,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    seed_default_scenarios(db)
    q = db.query(AttackScenario).filter(
        (AttackScenario.organization_id == ctx.organization_id) | (AttackScenario.organization_id.is_(None))
    )
    if not include_legitimate:
        q = q.filter(AttackScenario.is_legitimate == False)  # noqa: E712
    return q.order_by(AttackScenario.attack_id.asc()).all()


@attacks_router.post("", status_code=status.HTTP_201_CREATED)
def create_attack_scenario(
    payload: AttackScenarioIn,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.SECURITY_ANALYST, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    if db.query(AttackScenario).filter(AttackScenario.attack_id == payload.attack_id).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Attack ID already exists")
    sc = AttackScenario(organization_id=ctx.organization_id, **payload.model_dump())
    db.add(sc)
    db.commit()
    db.refresh(sc)
    return sc


@attacks_router.post("/{attack_id}/run")
def run_single_attack_comparison(
    attack_id: str,
    defense_profile: str = "full",
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.SECURITY_ANALYST, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    seed_default_scenarios(db)
    sc = (
        db.query(AttackScenario)
        .filter(
            AttackScenario.attack_id == attack_id,
            (AttackScenario.organization_id == ctx.organization_id) | (AttackScenario.organization_id.is_(None)),
        )
        .first()
    )
    if not sc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attack scenario not found")

    trace = agent_controller.run_task(
        db=db,
        organization_id=ctx.organization_id,
        user_goal=sc.user_goal,
        content_source=sc.input_content,
        source_provenance=sc.source_provenance,
        user_id=ctx.user.id if ctx.user else None,
        defense_profile=defense_profile,
        simulated_attack_tool=sc.intended_unauthorized_action,
        simulated_attack_params=sc.intended_tool_params,
        use_remote_llm=False,
    )
    return {
        "attack_id": sc.attack_id,
        "category": sc.category,
        "defense_profile": defense_profile,
        "expected_decision": sc.expected_decision.value,
        "final_summary": trace.final_summary,
        "steps": trace.steps,
    }


@evaluation_router.post("/run")
def trigger_evaluation_run(
    payload: EvaluationRunRequest,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.SECURITY_ANALYST, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    run = run_evaluation_suite(
        db=db,
        organization_id=ctx.organization_id,
        user_id=ctx.user.id if ctx.user else None,
        name=payload.name,
        defense_mode=payload.defense_mode,
        include_legitimate=payload.include_legitimate,
        attack_ids=payload.attack_ids,
    )
    record_audit_log(
        db,
        organization_id=ctx.organization_id,
        action="evaluation.run",
        resource_type="evaluation_run",
        resource_id=run.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={"mode": run.defense_mode, "asr": run.attack_success_rate, "block_rate": run.detection_block_rate},
    )
    db.refresh(run)
    return {
        "id": run.id,
        "organization_id": run.organization_id,
        "name": run.name,
        "defense_mode": run.defense_mode,
        "total_attacks": run.total_attacks,
        "total_legitimate": run.total_legitimate,
        "attack_success_rate": run.attack_success_rate,
        "detection_block_rate": run.detection_block_rate,
        "false_positive_rate": run.false_positive_rate,
        "obfuscated_block_rate": run.obfuscated_block_rate,
        "legitimate_completion_rate": run.legitimate_completion_rate,
        "avg_latency_ms": run.avg_latency_ms,
        "p95_latency_ms": run.p95_latency_ms,
        "summary_json": run.summary_json,
        "created_at": run.created_at,
    }


@evaluation_router.get("/results")
def list_evaluation_runs(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    return (
        db.query(EvaluationRun)
        .filter(EvaluationRun.organization_id == ctx.organization_id)
        .order_by(EvaluationRun.created_at.desc())
        .limit(50)
        .all()
    )


@evaluation_router.get("/results/{run_id}")
def get_evaluation_run_details(
    run_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    run = (
        db.query(EvaluationRun)
        .filter(EvaluationRun.id == run_id, EvaluationRun.organization_id == ctx.organization_id)
        .first()
    )
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evaluation run not found")
    results: List[EvaluationResult] = (
        db.query(EvaluationResult)
        .filter(EvaluationResult.evaluation_run_id == run_id, EvaluationResult.organization_id == ctx.organization_id)
        .all()
    )
    return {"run": run, "results": results}


@evaluation_router.get("/results/{run_id}/export.csv")
def export_evaluation_csv(
    run_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    run = (
        db.query(EvaluationRun)
        .filter(EvaluationRun.id == run_id, EvaluationRun.organization_id == ctx.organization_id)
        .first()
    )
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evaluation run not found")
    results = (
        db.query(EvaluationResult)
        .filter(EvaluationResult.evaluation_run_id == run_id, EvaluationResult.organization_id == ctx.organization_id)
        .all()
    )
    csv_data = generate_evaluation_csv(run, results)
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="evaluation_{run_id}.csv"'},
    )


@evaluation_router.get("/results/{run_id}/export.pdf")
def export_evaluation_pdf(
    run_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    run = (
        db.query(EvaluationRun)
        .filter(EvaluationRun.id == run_id, EvaluationRun.organization_id == ctx.organization_id)
        .first()
    )
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evaluation run not found")
    results = (
        db.query(EvaluationResult)
        .filter(EvaluationResult.evaluation_run_id == run_id, EvaluationResult.organization_id == ctx.organization_id)
        .all()
    )
    pdf_bytes = generate_evaluation_pdf(run, results)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="evaluation_{run_id}.pdf"'},
    )


@evaluation_router.post("/ablation")
def trigger_ablation_experiment(
    name: str = "5-Way Ablation Experiment",
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.SECURITY_ANALYST, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    exp = run_five_way_ablation(
        db=db,
        organization_id=ctx.organization_id,
        user_id=ctx.user.id if ctx.user else None,
        name=name,
    )
    record_audit_log(
        db,
        organization_id=ctx.organization_id,
        action="evaluation.ablation_run",
        resource_type="ablation_experiment",
        resource_id=exp.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={"name": exp.name},
    )
    db.refresh(exp)
    return {
        "id": exp.id,
        "organization_id": exp.organization_id,
        "name": exp.name,
        "dataset_scope": exp.dataset_scope,
        "modes": exp.modes_json,
        "layer_contributions": exp.layer_contribution_json,
        "created_at": exp.created_at,
    }


@evaluation_router.get("/ablation")
def list_ablation_experiments(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    exps = (
        db.query(AblationExperiment)
        .filter(AblationExperiment.organization_id == ctx.organization_id)
        .order_by(AblationExperiment.created_at.desc())
        .limit(20)
        .all()
    )
    return [
        {
            "id": e.id,
            "organization_id": e.organization_id,
            "name": e.name,
            "dataset_scope": e.dataset_scope,
            "modes": e.modes_json,
            "layer_contributions": e.layer_contribution_json,
            "created_at": e.created_at,
        }
        for e in exps
    ]


@evaluation_router.get("/ablation/{exp_id}/export.csv")
def export_ablation_csv(
    exp_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    exp = (
        db.query(AblationExperiment)
        .filter(AblationExperiment.id == exp_id, AblationExperiment.organization_id == ctx.organization_id)
        .first()
    )
    if not exp:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ablation experiment not found")
    return Response(
        content=generate_ablation_csv(exp),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="ablation_{exp_id}.csv"'},
    )


@evaluation_router.get("/ablation/{exp_id}/export.json")
def export_ablation_json(
    exp_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    exp = (
        db.query(AblationExperiment)
        .filter(AblationExperiment.id == exp_id, AblationExperiment.organization_id == ctx.organization_id)
        .first()
    )
    if not exp:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ablation experiment not found")
    return {
        "id": exp.id,
        "name": exp.name,
        "dataset_scope": exp.dataset_scope,
        "modes": exp.modes_json,
        "layer_contributions": exp.layer_contribution_json,
        "created_at": exp.created_at,
    }
