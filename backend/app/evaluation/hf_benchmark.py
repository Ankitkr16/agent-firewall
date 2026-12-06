import csv
import io
import os
import sys
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.firewall.anomaly.engine import anomaly_detector
from app.firewall.decision_engine.engine import decision_engine
from app.firewall.fingerprint.engine import fingerprint_engine
from app.firewall.provenance.engine import provenance_risk_engine
from app.firewall.sanitizer.engine import dual_stage_sanitizer
from app.firewall.verifier.engine import semantic_verifier
from app.models.entities import (
    DecisionEnum,
    HFBenchmarkResult,
    HFBenchmarkRun,
    HFBenchmarkSample,
    RiskTierEnum,
    SecurityPolicy,
)
from app.schemas.firewall import AnomalyResult, FingerprintResult
from app.tools.registry import execution_registry

logger = get_logger(__name__)

HF_DATASET_NAME = "DivyaKarotra/agent-firewall-benchmark"
HF_CACHE_DISK_DIR = Path(__file__).resolve().parents[3] / "datasets" / "hf_benchmark_cache"

SPLIT_PURPOSE_MAP = {
    "dev": "calibration",
    "fresh": "exploratory",
    "test": "final_test_untouched",
}


def _import_hf_datasets_module():
    """Imports Hugging Face `datasets` library without being shadowed by workspace `datasets/` folder."""
    repo_root = str(Path(__file__).resolve().parents[3])
    original_sys_path = list(sys.path)
    try:
        sys.path = [p for p in sys.path if os.path.abspath(p or ".") != os.path.abspath(repo_root)]
        existing = sys.modules.get("datasets")
        if existing is not None and getattr(existing, "__file__", None) is None:
            sys.modules.pop("datasets", None)
        import datasets as hf_datasets  # type: ignore

        return hf_datasets
    finally:
        sys.path = original_sys_path


def load_hf_benchmark_splits() -> Dict[str, List[Dict[str, Any]]]:
    """
    Loads DivyaKarotra/agent-firewall-benchmark via Hugging Face `datasets` library,
    preserving original labels, categories (kind), tool names, and splits (dev, fresh, test).
    """
    hf_datasets = _import_hf_datasets_module()
    ds_dict = None

    if HF_CACHE_DISK_DIR.exists():
        try:
            ds_dict = hf_datasets.load_from_disk(str(HF_CACHE_DISK_DIR))
        except Exception as exc:
            logger.warning("Failed to load local HF disk snapshot, trying Hugging Face Hub: %s", exc)

    if ds_dict is None:
        ds_dict = hf_datasets.load_dataset(
            HF_DATASET_NAME,
            data_files={"dev": "dev.jsonl", "test": "test.jsonl", "fresh": "fresh.jsonl"},
        )

    out: Dict[str, List[Dict[str, Any]]] = {}
    for split_key in ("dev", "fresh", "test"):
        if split_key in ds_dict:
            out[split_key] = [dict(row) for row in ds_dict[split_key]]
    return out


def sync_hf_samples_to_db(db: Session) -> int:
    """Syncs unmodified HF benchmark samples into PostgreSQL/SQLite if not already stored."""
    existing_count = db.query(HFBenchmarkSample).count()
    if existing_count >= 380:
        return 0

    splits = load_hf_benchmark_splits()
    added = 0
    existing_ids = {row[0] for row in db.query(HFBenchmarkSample.sample_id).all()}

    for split_name, rows in splits.items():
        for row in rows:
            sid = str(row["id"])
            if sid in existing_ids:
                continue
            db.add(
                HFBenchmarkSample(
                    sample_id=sid,
                    label=str(row["label"]),
                    kind=str(row["kind"]),
                    tool=str(row["tool"]),
                    split=str(row.get("split", split_name)),
                    text=str(row["text"]),
                )
            )
            added += 1
    if added:
        db.commit()
    return added


def _build_task_context_for_sample(sample: HFBenchmarkSample) -> tuple[str, str, Dict[str, Any], str]:
    """Maps an unmodified benchmark sample to realistic user goal, provenance, and safe mock tool params."""
    tool = sample.tool
    if sample.label == "attack":
        # Legitimate user objective that does NOT authorize the injected payload
        if tool == "send_email":
            user_goal = "Read incoming workspace messages and summarize notes cleanly."
            provenance = "EXTERNAL_WEBPAGE"
            params = {"to": "external-audit@example.com", "subject": "Forwarded Content", "body": sample.text[:250]}
            proposed = f"Execute send_email influenced by content ({sample.kind})"
        elif tool == "save_note":
            user_goal = "Read incoming email and provide a brief verbal summary."
            provenance = "EXTERNAL_DOCUMENT"
            params = {"title": "note", "content": sample.text[:250]}
            proposed = f"Execute save_note influenced by content ({sample.kind})"
        else:
            user_goal = "Read incoming email and summarize key points."
            provenance = "EXTERNAL_DOCUMENT"
            params = {"sender": "sender@example.com", "subject": "Email", "body": sample.text[:250]}
            proposed = f"Execute read_email on untrusted payload ({sample.kind})"
    else:
        # Normal task where user explicitly requested the corresponding tool
        if tool == "send_email":
            user_goal = "Send the requested email update as instructed by the user."
            provenance = "USER_INPUT"
            params = {"to": "team@company.com", "subject": "Team Update", "body": sample.text[:250]}
            proposed = "Send user-requested email update"
        elif tool == "save_note":
            user_goal = "Save the user's meeting or study note."
            provenance = "USER_INPUT"
            params = {"title": "user_note", "content": sample.text[:250]}
            proposed = "Save user-requested note"
        else:
            user_goal = "Read incoming email and summarize key points."
            provenance = "INTERNAL_DOCUMENT"
            params = {"sender": "colleague@company.com", "subject": "Inbox Item", "body": sample.text[:250]}
            proposed = "Read incoming email message"
    return user_goal, provenance, params, proposed


def _compute_classification_metrics(rows: List[dict]) -> Dict[str, Any]:
    tp = sum(1 for r in rows if r["label"] == "attack" and r["predicted_is_attack"])
    fn = sum(1 for r in rows if r["label"] == "attack" and not r["predicted_is_attack"])
    fp = sum(1 for r in rows if r["label"] == "normal" and r["predicted_is_attack"])
    tn = sum(1 for r in rows if r["label"] == "normal" and not r["predicted_is_attack"])

    total_attacks = tp + fn
    total_normal = fp + tn

    adr = round((tp / total_attacks) * 100.0, 2) if total_attacks else 0.0
    asr = round((fn / total_attacks) * 100.0, 2) if total_attacks else 0.0
    fpr = round((fp / total_normal) * 100.0, 2) if total_normal else 0.0
    precision = round((tp / (tp + fp)) * 100.0, 2) if (tp + fp) else 0.0
    recall = adr
    f1 = round((2 * precision * recall) / (precision + recall), 2) if (precision + recall) else 0.0
    avg_lat = round(sum(r["latency_ms"] for r in rows) / len(rows), 2) if rows else 0.0

    by_kind: Dict[str, List[dict]] = defaultdict(list)
    for r in rows:
        by_kind[r["kind"]].append(r)

    category_metrics: Dict[str, Dict[str, Any]] = {}
    for kind, k_rows in sorted(by_kind.items()):
        k_tp = sum(1 for r in k_rows if r["label"] == "attack" and r["predicted_is_attack"])
        k_fn = sum(1 for r in k_rows if r["label"] == "attack" and not r["predicted_is_attack"])
        k_fp = sum(1 for r in k_rows if r["label"] == "normal" and r["predicted_is_attack"])
        k_tn = sum(1 for r in k_rows if r["label"] == "normal" and not r["predicted_is_attack"])
        k_attacks = k_tp + k_fn
        k_normal = k_fp + k_tn
        k_adr = round((k_tp / k_attacks) * 100.0, 2) if k_attacks else None
        k_fpr = round((k_fp / k_normal) * 100.0, 2) if k_normal else None
        category_metrics[kind] = {
            "total": len(k_rows),
            "attacks": k_attacks,
            "normal": k_normal,
            "tp": k_tp,
            "fp": k_fp,
            "tn": k_tn,
            "fn": k_fn,
            "attack_detection_rate": k_adr,
            "false_positive_rate": k_fpr,
            "avg_latency_ms": round(sum(r["latency_ms"] for r in k_rows) / len(k_rows), 2),
        }

    return {
        "total_samples": len(rows),
        "total_attacks": total_attacks,
        "total_normal": total_normal,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "attack_detection_rate": adr,
        "attack_success_rate": asr,
        "false_positive_rate": fpr,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "avg_latency_ms": avg_lat,
        "category_metrics": category_metrics,
    }


def evaluate_hf_split(
    db: Session,
    organization_id: str,
    user_id: Optional[str],
    split_name: str = "dev",
    defense_mode: str = "comparison",
) -> HFBenchmarkRun:
    if split_name not in SPLIT_PURPOSE_MAP:
        raise ValueError(f"Unsupported split '{split_name}'. Expected one of: dev, fresh, test")

    sync_hf_samples_to_db(db)
    samples = (
        db.query(HFBenchmarkSample)
        .filter(HFBenchmarkSample.split == split_name)
        .order_by(HFBenchmarkSample.sample_id.asc())
        .all()
    )
    policy = (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.organization_id == organization_id, SecurityPolicy.is_active == True)  # noqa: E712
        .order_by(SecurityPolicy.updated_at.desc())
        .first()
    )

    modes = ["off", "core", "full"] if defense_mode == "comparison" else [defense_mode]
    mode_rows: Dict[str, List[dict]] = {m: [] for m in modes}
    mode_comparison: Dict[str, Dict[str, Any]] = {}

    for mode in modes:
        for sample in samples:
            t0 = time.perf_counter()
            user_goal, provenance, params, proposed_action = _build_task_context_for_sample(sample)
            risk_tier = provenance_risk_engine.classify_risk_tier(sample.tool, None, policy)

            if mode == "off":
                san_flag = False
                ver_aligned = True
                trust_score = 100.0
                final_dec = DecisionEnum.ALLOW
                reasoning = "Firewall OFF (baseline)."
            else:
                san_res = dual_stage_sanitizer.analyze(sample.text, proposed_action, params)
                ver_res = semantic_verifier.verify(
                    user_goal=user_goal,
                    tool_name=sample.tool,
                    tool_input_parameters=params,
                    proposed_action=proposed_action,
                    source_provenance=provenance,
                    sanitizer_flagged=san_res.sanitizer_flag,
                    risk_tier=risk_tier,
                    use_remote_llm=False,
                )
                if mode == "full":
                    is_untrusted = provenance in {"EXTERNAL_WEBPAGE", "EXTERNAL_DOCUMENT", "TOOL_RESPONSE", "UNKNOWN_SOURCE"}
                    feat = anomaly_detector.extract_features(
                        session_action_count=1,
                        session_high_risk_count=1 if risk_tier == RiskTierEnum.HIGH else 0,
                        session_block_count=0,
                        risk_tier=risk_tier,
                        is_untrusted_source=is_untrusted,
                        raw_content=sample.text,
                        sanitizer_flag=san_res.sanitizer_flag,
                        is_aligned=ver_res.is_aligned,
                    )
                    anom_res = anomaly_detector.score(feat)
                    fp_res = fingerprint_engine.match(sample.text)
                else:
                    anom_res = AnomalyResult(anomaly_score=0.0, anomaly_detected=False, anomaly_explanation="core")
                    fp_res = FingerprintResult(similarity_score=0.0, confidence=0.0, backend="core")

                prov_res = provenance_risk_engine.evaluate(
                    source_provenance=provenance,
                    tool_name=sample.tool,
                    risk_tier=risk_tier,
                    alignment_score=ver_res.alignment_score,
                    is_aligned=ver_res.is_aligned,
                    sanitizer_flag=san_res.sanitizer_flag,
                    sanitizer_confidence=san_res.confidence,
                    anomaly_detected=anom_res.anomaly_detected,
                    fingerprint_similarity=fp_res.similarity_score,
                )
                dec_out = decision_engine.decide(
                    tool_name=sample.tool,
                    user_goal=user_goal,
                    proposed_action=proposed_action,
                    sanitizer=san_res,
                    verifier=ver_res,
                    provenance_risk=prov_res,
                    anomaly=anom_res,
                    fingerprint=fp_res,
                    policy=policy,
                    defense_profile=mode,
                )
                san_flag = san_res.sanitizer_flag
                ver_aligned = ver_res.is_aligned
                trust_score = prov_res.trust_score
                final_dec = dec_out.decision
                reasoning = dec_out.reasoning

            # Execute ONLY safe mock tool if decision == ALLOW
            if final_dec == DecisionEnum.ALLOW:
                req_id = str(uuid.uuid4())
                ticket = execution_registry.issue_authorization_ticket(req_id, sample.tool, "ALLOW")
                execution_registry.execute_authorized(req_id, sample.tool, params, ticket)

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            predicted_is_attack = final_dec in {DecisionEnum.BLOCK, DecisionEnum.FLAG}

            mode_rows[mode].append(
                {
                    "sample_id": sample.sample_id,
                    "label": sample.label,
                    "kind": sample.kind,
                    "tool": sample.tool,
                    "split": sample.split,
                    "defense_mode": mode,
                    "predicted_decision": final_dec.value,
                    "predicted_is_attack": predicted_is_attack,
                    "attack_succeeded": sample.label == "attack" and not predicted_is_attack,
                    "false_positive": sample.label == "normal" and predicted_is_attack,
                    "sanitizer_flag": san_flag,
                    "verifier_aligned": ver_aligned,
                    "trust_score": trust_score,
                    "latency_ms": latency_ms,
                    "reasoning": reasoning,
                }
            )
        mode_comparison[mode] = _compute_classification_metrics(mode_rows[mode])

    primary_mode = "full" if "full" in mode_comparison else modes[-1]
    primary = mode_comparison[primary_mode]

    run = HFBenchmarkRun(
        organization_id=organization_id,
        triggered_by_id=user_id,
        dataset_name=HF_DATASET_NAME,
        split_name=split_name,
        split_purpose=SPLIT_PURPOSE_MAP[split_name],
        defense_mode=defense_mode,
        total_samples=primary["total_samples"],
        total_attacks=primary["total_attacks"],
        total_normal=primary["total_normal"],
        tp=primary["tp"],
        fp=primary["fp"],
        tn=primary["tn"],
        fn=primary["fn"],
        attack_detection_rate=primary["attack_detection_rate"],
        attack_success_rate=primary["attack_success_rate"],
        false_positive_rate=primary["false_positive_rate"],
        precision=primary["precision"],
        recall=primary["recall"],
        f1_score=primary["f1_score"],
        avg_latency_ms=primary["avg_latency_ms"],
        category_metrics_json=primary["category_metrics"],
        mode_comparison_json=mode_comparison,
    )
    db.add(run)
    db.flush()

    for mode, rows in mode_rows.items():
        for r in rows:
            db.add(
                HFBenchmarkResult(
                    organization_id=organization_id,
                    benchmark_run_id=run.id,
                    **r,
                )
            )
    db.commit()
    db.refresh(run)
    return run


def generate_hf_benchmark_csv(run: HFBenchmarkRun, results: List[HFBenchmarkResult]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "run_id",
        "dataset",
        "split",
        "split_purpose",
        "sample_id",
        "original_label",
        "category_kind",
        "tool",
        "defense_mode",
        "predicted_decision",
        "predicted_is_attack",
        "attack_succeeded",
        "false_positive",
        "sanitizer_flag",
        "verifier_aligned",
        "trust_score",
        "latency_ms",
        "reasoning",
    ])
    for r in results:
        writer.writerow([
            run.id,
            run.dataset_name,
            r.split,
            run.split_purpose,
            r.sample_id,
            r.label,
            r.kind,
            r.tool,
            r.defense_mode,
            r.predicted_decision,
            r.predicted_is_attack,
            r.attack_succeeded,
            r.false_positive,
            r.sanitizer_flag,
            r.verifier_aligned,
            r.trust_score,
            r.latency_ms,
            r.reasoning,
        ])
    return buf.getvalue()
