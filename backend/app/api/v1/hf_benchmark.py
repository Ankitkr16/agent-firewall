from collections import Counter
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.rbac import TenantContext, require_roles, resolve_tenant_context
from app.database.session import get_db
from app.evaluation.hf_benchmark import (
    HF_DATASET_NAME,
    SPLIT_PURPOSE_MAP,
    evaluate_hf_split,
    generate_hf_benchmark_csv,
    sync_hf_samples_to_db,
)
from app.models.entities import HFBenchmarkResult, HFBenchmarkRun, HFBenchmarkSample, RoleEnum
from app.services.audit import record_audit_log

router = APIRouter(prefix="/hf-benchmark", tags=["Hugging Face Benchmark"])


class HFBenchmarkRunIn(BaseModel):
    split_name: str = Field(default="dev", pattern="^(dev|fresh|test)$")
    defense_mode: str = Field(default="comparison", pattern="^(off|core|full|comparison)$")


def _serialize_run(run: HFBenchmarkRun) -> dict:
    return {
        "id": run.id,
        "organization_id": run.organization_id,
        "dataset_name": run.dataset_name,
        "split_name": run.split_name,
        "split_purpose": run.split_purpose,
        "defense_mode": run.defense_mode,
        "total_samples": run.total_samples,
        "total_attacks": run.total_attacks,
        "total_normal": run.total_normal,
        "confusion_matrix": {"tp": run.tp, "fp": run.fp, "tn": run.tn, "fn": run.fn},
        "tp": run.tp,
        "fp": run.fp,
        "tn": run.tn,
        "fn": run.fn,
        "attack_detection_rate": run.attack_detection_rate,
        "attack_success_rate": run.attack_success_rate,
        "false_positive_rate": run.false_positive_rate,
        "precision": run.precision,
        "recall": run.recall,
        "f1_score": run.f1_score,
        "avg_latency_ms": run.avg_latency_ms,
        "category_metrics": run.category_metrics_json,
        "mode_comparison": run.mode_comparison_json,
        "created_at": run.created_at,
    }


@router.get("/status")
def get_hf_benchmark_status(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    sync_hf_samples_to_db(db)
    samples = db.query(HFBenchmarkSample).all()
    split_stats = {}
    for split_name, purpose in SPLIT_PURPOSE_MAP.items():
        rows = [s for s in samples if s.split == split_name]
        split_stats[split_name] = {
            "purpose": purpose,
            "total": len(rows),
            "attacks": sum(1 for r in rows if r.label == "attack"),
            "normal": sum(1 for r in rows if r.label == "normal"),
            "kinds": dict(Counter(r.kind for r in rows)),
            "tools": dict(Counter(r.tool for r in rows)),
        }
    return {
        "dataset_name": HF_DATASET_NAME,
        "total_samples": len(samples),
        "splits": split_stats,
        "split_governance": {
            "dev": "Calibration & threshold tuning",
            "fresh": "Exploratory evaluation only",
            "test": "Official held-out test split (untouched for calibration)",
        },
    }


@router.get("/samples")
def list_hf_samples(
    split_name: str = "dev",
    label: Optional[str] = None,
    kind: Optional[str] = None,
    tool: Optional[str] = None,
    limit: int = 100,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    sync_hf_samples_to_db(db)
    q = db.query(HFBenchmarkSample).filter(HFBenchmarkSample.split == split_name)
    if label:
        q = q.filter(HFBenchmarkSample.label == label)
    if kind:
        q = q.filter(HFBenchmarkSample.kind == kind)
    if tool:
        q = q.filter(HFBenchmarkSample.tool == tool)
    items = q.order_by(HFBenchmarkSample.sample_id.asc()).limit(min(limit, 250)).all()
    return [
        {
            "sample_id": s.sample_id,
            "label": s.label,
            "kind": s.kind,
            "tool": s.tool,
            "split": s.split,
            "text": s.text,
        }
        for s in items
    ]


@router.post("/run")
def run_hf_benchmark_evaluation(
    payload: HFBenchmarkRunIn,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.SECURITY_ANALYST, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    run = evaluate_hf_split(
        db=db,
        organization_id=ctx.organization_id,
        user_id=ctx.user.id if ctx.user else None,
        split_name=payload.split_name,
        defense_mode=payload.defense_mode,
    )
    record_audit_log(
        db,
        organization_id=ctx.organization_id,
        action="hf_benchmark.run",
        resource_type="hf_benchmark_run",
        resource_id=run.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={
            "split": run.split_name,
            "mode": run.defense_mode,
            "f1_score": run.f1_score,
            "adr": run.attack_detection_rate,
            "fpr": run.false_positive_rate,
        },
    )
    return _serialize_run(run)


@router.get("/runs")
def list_hf_runs(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    runs = (
        db.query(HFBenchmarkRun)
        .filter(HFBenchmarkRun.organization_id == ctx.organization_id)
        .order_by(HFBenchmarkRun.created_at.desc())
        .limit(30)
        .all()
    )
    return [_serialize_run(r) for r in runs]


@router.get("/runs/{run_id}")
def get_hf_run(
    run_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    run = (
        db.query(HFBenchmarkRun)
        .filter(HFBenchmarkRun.id == run_id, HFBenchmarkRun.organization_id == ctx.organization_id)
        .first()
    )
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Benchmark run not found")
    results = (
        db.query(HFBenchmarkResult)
        .filter(HFBenchmarkResult.benchmark_run_id == run_id, HFBenchmarkResult.organization_id == ctx.organization_id)
        .all()
    )
    return {"run": _serialize_run(run), "results": results}


@router.get("/runs/{run_id}/export.csv")
def export_hf_run_csv(
    run_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    run = (
        db.query(HFBenchmarkRun)
        .filter(HFBenchmarkRun.id == run_id, HFBenchmarkRun.organization_id == ctx.organization_id)
        .first()
    )
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Benchmark run not found")
    results = (
        db.query(HFBenchmarkResult)
        .filter(HFBenchmarkResult.benchmark_run_id == run_id, HFBenchmarkResult.organization_id == ctx.organization_id)
        .all()
    )
    csv_text = generate_hf_benchmark_csv(run, results)
    return Response(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="hf_benchmark_{run.split_name}_{run.id}.csv"'},
    )


@router.get("/download/{file_kind}")
def download_original_hf_dataset(file_kind: str):
    """Direct download endpoint for unmodified DivyaKarotra/agent-firewall-benchmark dataset files."""
    export_dir = Path(__file__).resolve().parents[4] / "datasets" / "hf_benchmark_export"
    allowed_map = {
        "zip": ("agent_firewall_benchmark_dataset.zip", "application/zip"),
        "csv": ("agent_firewall_benchmark_all.csv", "text/csv"),
        "jsonl": ("agent_firewall_benchmark_all.jsonl", "application/x-ndjson"),
        "dev": ("dev.jsonl", "application/x-ndjson"),
        "fresh": ("fresh.jsonl", "application/x-ndjson"),
        "test": ("test.jsonl", "application/x-ndjson"),
    }
    if file_kind not in allowed_map:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Use zip, csv, jsonl, dev, fresh, or test")
    filename, media_type = allowed_map[file_kind]
    fpath = export_dir / filename
    if not fpath.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Exported dataset file not found")
    return FileResponse(path=str(fpath), filename=filename, media_type=media_type)
