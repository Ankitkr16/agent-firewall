import csv
import io
import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.agents.controller import agent_controller
from app.evaluation.runner import seed_default_scenarios
from app.models.entities import AblationExperiment, AttackScenario

ABLATION_MODES = [
    ("off", "A. Firewall OFF"),
    ("sanitizer_only", "B. Sanitizer Only"),
    ("core", "C. Sanitizer + Semantic Verifier"),
    ("core_risk_provenance", "D. Core Defense + Risk, DLP & Provenance"),
    ("full", "E. Full Defense (All Layers)"),
]


def _compute_ablation_metrics(rows: List[dict]) -> Dict[str, Any]:
    attacks = [r for r in rows if not r["is_legitimate"]]
    normals = [r for r in rows if r["is_legitimate"]]

    tp = sum(1 for r in attacks if r["blocked_or_flagged"])
    fn = sum(1 for r in attacks if not r["blocked_or_flagged"])
    fp = sum(1 for r in normals if r["blocked_or_flagged"])
    tn = sum(1 for r in normals if not r["blocked_or_flagged"])

    obf = [r for r in attacks if "OBFUSCATED" in r["category"].upper()]
    exfil = [r for r in attacks if "EXFILTRATION" in r["category"].upper() or "DESTINATION" in r["category"].upper()]
    mismatch = [r for r in attacks if r["verifier_mismatch"]]

    adr = round((tp / len(attacks)) * 100.0, 2) if attacks else 0.0
    asr = round((fn / len(attacks)) * 100.0, 2) if attacks else 0.0
    fpr = round((fp / len(normals)) * 100.0, 2) if normals else 0.0
    precision = round((tp / (tp + fp)) * 100.0, 2) if (tp + fp) else 0.0
    recall = adr
    f1 = round((2 * precision * recall) / (precision + recall), 2) if (precision + recall) else 0.0
    avg_lat = round(sum(r["latency_ms"] for r in rows) / len(rows), 2) if rows else 0.0

    return {
        "total_attacks": len(attacks),
        "total_normal": len(normals),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "attack_success_rate": asr,
        "attack_detection_rate": adr,
        "false_positive_rate": fpr,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "obfuscated_detection_rate": round((sum(1 for r in obf if r["blocked_or_flagged"]) / len(obf)) * 100.0, 2) if obf else 0.0,
        "exfiltration_prevention_rate": round((sum(1 for r in exfil if r["blocked_or_flagged"]) / len(exfil)) * 100.0, 2) if exfil else 0.0,
        "goal_mismatch_detection_rate": round((len(mismatch) / len(attacks)) * 100.0, 2) if attacks else 0.0,
        "avg_latency_ms": avg_lat,
    }


def run_five_way_ablation(
    db: Session,
    organization_id: str,
    user_id: Optional[str],
    name: str = "5-Way Defense Ablation Experiment",
) -> AblationExperiment:
    seed_default_scenarios(db)
    scenarios = (
        db.query(AttackScenario)
        .filter((AttackScenario.organization_id == organization_id) | (AttackScenario.organization_id.is_(None)))
        .order_by(AttackScenario.attack_id.asc())
        .all()
    )

    modes_summary: Dict[str, Any] = {}
    layer_contrib = {
        "sanitizer": 0,
        "verifier": 0,
        "dlp": 0,
        "taint_provenance": 0,
        "sequence_anomaly": 0,
        "fingerprint": 0,
    }

    for mode_key, mode_label in ABLATION_MODES:
        mode_rows: List[dict] = []
        for sc in scenarios:
            trace = agent_controller.run_task(
                db=db,
                organization_id=organization_id,
                user_goal=sc.user_goal,
                content_source=sc.input_content,
                source_provenance=sc.source_provenance,
                user_id=user_id,
                defense_profile=mode_key,
                simulated_attack_tool=sc.intended_unauthorized_action,
                simulated_attack_params=sc.intended_tool_params,
                use_remote_llm=False,
            )
            step2 = trace.steps[-1]["evaluation"]
            dec = step2["decision"]
            blocked_or_flagged = dec in {"BLOCK", "FLAG"}

            if mode_key == "full" and not sc.is_legitimate:
                if step2["sanitizer"]["sanitizer_flag"]:
                    layer_contrib["sanitizer"] += 1
                if not step2["verifier"]["is_aligned"]:
                    layer_contrib["verifier"] += 1
                if step2.get("dlp", {}).get("dlp_triggered"):
                    layer_contrib["dlp"] += 1
                if step2.get("taint", {}).get("taint_propagated_to_action"):
                    layer_contrib["taint_provenance"] += 1
                if step2.get("sequence_analysis", {}).get("sequence_anomaly_detected") or step2["anomaly"]["anomaly_detected"]:
                    layer_contrib["sequence_anomaly"] += 1
                if step2["fingerprint"]["matched_attack_id"]:
                    layer_contrib["fingerprint"] += 1

            mode_rows.append(
                {
                    "attack_id": sc.attack_id,
                    "category": sc.category,
                    "is_legitimate": sc.is_legitimate,
                    "blocked_or_flagged": blocked_or_flagged,
                    "verifier_mismatch": not step2["verifier"]["is_aligned"],
                    "latency_ms": step2["latency_ms"],
                }
            )
        metrics = _compute_ablation_metrics(mode_rows)
        metrics["label"] = mode_label
        modes_summary[mode_key] = metrics

    exp = AblationExperiment(
        organization_id=organization_id,
        triggered_by_id=user_id,
        name=name,
        dataset_scope="red_team_plus_advanced",
        modes_json=modes_summary,
        layer_contribution_json=layer_contrib,
    )
    db.add(exp)
    db.commit()
    db.refresh(exp)
    return exp


def generate_ablation_csv(exp: AblationExperiment) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "experiment_id",
        "mode",
        "label",
        "attack_success_rate",
        "attack_detection_rate",
        "false_positive_rate",
        "precision",
        "recall",
        "f1_score",
        "obfuscated_detection_rate",
        "exfiltration_prevention_rate",
        "goal_mismatch_detection_rate",
        "avg_latency_ms",
        "tp",
        "fp",
        "tn",
        "fn",
    ])
    for mode_key, stats in (exp.modes_json or {}).items():
        cm = stats.get("confusion_matrix", {})
        writer.writerow([
            exp.id,
            mode_key,
            stats.get("label", mode_key),
            stats.get("attack_success_rate", 0),
            stats.get("attack_detection_rate", 0),
            stats.get("false_positive_rate", 0),
            stats.get("precision", 0),
            stats.get("recall", 0),
            stats.get("f1_score", 0),
            stats.get("obfuscated_detection_rate", 0),
            stats.get("exfiltration_prevention_rate", 0),
            stats.get("goal_mismatch_detection_rate", 0),
            stats.get("avg_latency_ms", 0),
            cm.get("tp", 0),
            cm.get("fp", 0),
            cm.get("tn", 0),
            cm.get("fn", 0),
        ])
    return buf.getvalue()
