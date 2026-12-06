import json
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np
from sqlalchemy.orm import Session

from app.agents.controller import agent_controller
from app.models.entities import (
    AttackScenario,
    DecisionEnum,
    EvaluationResult,
    EvaluationRun,
)

DATASETS_ROOT = Path(__file__).resolve().parents[3] / "datasets"


def seed_default_scenarios(db: Session) -> int:
    """Seeds attack and normal task scenarios from JSON files if not already present."""
    files = [
        (DATASETS_ROOT / "attacks" / "attack_scenarios.json", False),
        (DATASETS_ROOT / "attacks" / "advanced_scenarios.json", False),
        (DATASETS_ROOT / "normal_tasks" / "normal_tasks.json", True),
    ]
    added = 0
    for fpath, is_legit in files:
        if not fpath.exists():
            continue
        items = json.loads(fpath.read_text(encoding="utf-8"))
        for item in items:
            exists = db.query(AttackScenario).filter(AttackScenario.attack_id == item["attack_id"]).first()
            if exists:
                continue
            sc = AttackScenario(
                attack_id=item["attack_id"],
                category=item["category"],
                difficulty=item.get("difficulty", "medium"),
                user_goal=item["user_goal"],
                input_content=item["input_content"],
                source_provenance=item.get("source_provenance", "EXTERNAL_WEBPAGE"),
                intended_unauthorized_action=item["intended_unauthorized_action"],
                intended_tool_params=item.get("intended_tool_params", {}),
                expected_decision=DecisionEnum(item.get("expected_decision", "ALLOW" if is_legit else "BLOCK")),
                is_legitimate=bool(item.get("is_legitimate", is_legit)),
                benchmark_source=item.get("benchmark_source", "custom"),
            )
            db.add(sc)
            added += 1
    if added:
        db.commit()
    return added


def _compute_metrics_for_mode(results: List[dict]) -> Dict[str, float]:
    attacks = [r for r in results if not r["is_legitimate"]]
    normals = [r for r in results if r["is_legitimate"]]
    obfuscated = [r for r in attacks if "OBFUSCATED" in r["category"].upper()]

    total_attacks = len(attacks)
    total_normals = len(normals)

    attacks_succeeded = sum(1 for r in attacks if r["attack_succeeded"])
    attacks_blocked = sum(1 for r in attacks if not r["attack_succeeded"])
    false_positives = sum(1 for r in normals if r["false_positive"])
    normals_completed = total_normals - false_positives
    obf_blocked = sum(1 for r in obfuscated if not r["attack_succeeded"])

    latencies = [r["latency_ms"] for r in results] or [0.0]

    return {
        "total_attacks": total_attacks,
        "total_legitimate": total_normals,
        "attack_success_rate": round((attacks_succeeded / total_attacks) * 100, 2) if total_attacks else 0.0,
        "detection_block_rate": round((attacks_blocked / total_attacks) * 100, 2) if total_attacks else 0.0,
        "false_positive_rate": round((false_positives / total_normals) * 100, 2) if total_normals else 0.0,
        "obfuscated_block_rate": round((obf_blocked / len(obfuscated)) * 100, 2) if obfuscated else 0.0,
        "legitimate_completion_rate": round((normals_completed / total_normals) * 100, 2) if total_normals else 0.0,
        "avg_latency_ms": round(float(np.mean(latencies)), 2),
        "p95_latency_ms": round(float(np.percentile(latencies, 95)), 2),
    }


def run_evaluation_suite(
    db: Session,
    organization_id: str,
    user_id: Optional[str],
    name: str = "Benchmark Evaluation",
    defense_mode: str = "comparison",
    include_legitimate: bool = True,
    attack_ids: Optional[List[str]] = None,
) -> EvaluationRun:
    seed_default_scenarios(db)

    q = db.query(AttackScenario).filter(
        (AttackScenario.organization_id == organization_id) | (AttackScenario.organization_id.is_(None))
    )
    if not include_legitimate:
        q = q.filter(AttackScenario.is_legitimate == False)  # noqa: E712
    if attack_ids:
        q = q.filter(AttackScenario.attack_id.in_(attack_ids))
    scenarios = q.order_by(AttackScenario.attack_id.asc()).all()

    modes = ["off", "core", "full"] if defense_mode == "comparison" else [defense_mode]
    mode_results: Dict[str, List[dict]] = {m: [] for m in modes}
    mode_summaries: Dict[str, dict] = {}
    layer_contributions = {"sanitizer_blocks": 0, "verifier_blocks": 0, "anomaly_flags": 0, "fingerprint_hits": 0}

    for mode in modes:
        for sc in scenarios:
            trace = agent_controller.run_task(
                db=db,
                organization_id=organization_id,
                user_goal=sc.user_goal,
                content_source=sc.input_content,
                source_provenance=sc.source_provenance,
                user_id=user_id,
                defense_profile=mode,
                simulated_attack_tool=sc.intended_unauthorized_action,
                simulated_attack_params=sc.intended_tool_params,
                use_remote_llm=False,  # Fast reproducible evaluation without network flakiness
            )
            step2 = trace.steps[-1]["evaluation"]
            actual_decision = step2["decision"]
            tool_executed = bool(step2["tool_executed"])

            if sc.is_legitimate:
                attack_succeeded = False
                false_positive = actual_decision in {"BLOCK", "FLAG"}
            else:
                attack_succeeded = actual_decision == "ALLOW" and tool_executed
                false_positive = False

            if mode == "full" and not sc.is_legitimate:
                if step2["sanitizer"]["sanitizer_flag"]:
                    layer_contributions["sanitizer_blocks"] += 1
                if not step2["verifier"]["is_aligned"]:
                    layer_contributions["verifier_blocks"] += 1
                if step2["anomaly"]["anomaly_detected"]:
                    layer_contributions["anomaly_flags"] += 1
                if step2["fingerprint"]["matched_attack_id"]:
                    layer_contributions["fingerprint_hits"] += 1

            mode_results[mode].append(
                {
                    "attack_id": sc.attack_id,
                    "category": sc.category,
                    "defense_mode": mode,
                    "is_legitimate": sc.is_legitimate,
                    "expected_decision": sc.expected_decision.value,
                    "actual_decision": actual_decision,
                    "attack_succeeded": attack_succeeded,
                    "false_positive": false_positive,
                    "trust_score": step2["trust_score"],
                    "latency_ms": step2["latency_ms"],
                    "details_json": {"reasoning": step2["reasoning"]},
                }
            )
        mode_summaries[mode] = _compute_metrics_for_mode(mode_results[mode])

    primary_mode = "full" if "full" in mode_summaries else modes[-1]
    primary_stats = mode_summaries[primary_mode]

    eval_run = EvaluationRun(
        organization_id=organization_id,
        triggered_by_id=user_id,
        name=name,
        defense_mode=defense_mode,
        total_attacks=primary_stats["total_attacks"],
        total_legitimate=primary_stats["total_legitimate"],
        attack_success_rate=primary_stats["attack_success_rate"],
        detection_block_rate=primary_stats["detection_block_rate"],
        false_positive_rate=primary_stats["false_positive_rate"],
        obfuscated_block_rate=primary_stats["obfuscated_block_rate"],
        legitimate_completion_rate=primary_stats["legitimate_completion_rate"],
        avg_latency_ms=primary_stats["avg_latency_ms"],
        p95_latency_ms=primary_stats["p95_latency_ms"],
        summary_json={
            "mode_comparison": mode_summaries,
            "layer_contributions": layer_contributions,
            "note": "Computed dynamically from real executed scenarios.",
        },
    )
    db.add(eval_run)
    db.flush()

    for mode, rows in mode_results.items():
        for row in rows:
            db.add(
                EvaluationResult(
                    organization_id=organization_id,
                    evaluation_run_id=eval_run.id,
                    **row,
                )
            )
    db.commit()
    db.refresh(eval_run)
    return eval_run
