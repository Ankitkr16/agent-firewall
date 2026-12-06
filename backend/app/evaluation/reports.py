import csv
import io
from typing import List

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

from app.models.entities import EvaluationResult, EvaluationRun


def generate_evaluation_csv(run: EvaluationRun, results: List[EvaluationResult]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "run_id",
        "attack_id",
        "category",
        "defense_mode",
        "is_legitimate",
        "expected_decision",
        "actual_decision",
        "attack_succeeded",
        "false_positive",
        "trust_score",
        "latency_ms",
        "reasoning",
    ])
    for r in results:
        writer.writerow([
            run.id,
            r.attack_id,
            r.category,
            r.defense_mode,
            r.is_legitimate,
            r.expected_decision,
            r.actual_decision,
            r.attack_succeeded,
            r.false_positive,
            r.trust_score,
            r.latency_ms,
            (r.details_json or {}).get("reasoning", ""),
        ])
    return buf.getvalue()


def generate_evaluation_pdf(run: EvaluationRun, results: List[EvaluationResult]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter
    y = height - 50

    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, y, "Agent Firewall — Security Evaluation Report")
    y -= 24

    c.setFont("Helvetica", 10)
    c.drawString(50, y, f"Run Name: {run.name} | Mode: {run.defense_mode} | Date: {run.created_at.isoformat()}")
    y -= 20
    c.drawString(
        50,
        y,
        f"ASR: {run.attack_success_rate}% | Block Rate: {run.detection_block_rate}% | "
        f"FPR: {run.false_positive_rate}% | Avg Latency: {run.avg_latency_ms} ms | P95: {run.p95_latency_ms} ms",
    )
    y -= 25

    comparison = (run.summary_json or {}).get("mode_comparison", {})
    if comparison:
        c.setFont("Helvetica-Bold", 11)
        c.drawString(50, y, "Mode Comparison (Measured on Executed Scenarios)")
        y -= 16
        c.setFont("Helvetica", 9)
        for mode_name, stats in comparison.items():
            c.drawString(
                60,
                y,
                f"[{mode_name.upper()}] ASR={stats['attack_success_rate']}% | Block={stats['detection_block_rate']}% | "
                f"FPR={stats['false_positive_rate']}% | ObfBlock={stats['obfuscated_block_rate']}% | AvgLat={stats['avg_latency_ms']}ms",
            )
            y -= 14

    y -= 14
    c.setFont("Helvetica-Bold", 11)
    c.drawString(50, y, "Scenario Sample Results (First 25 Rows)")
    y -= 16
    c.setFont("Helvetica", 8)
    for r in results[:25]:
        if y < 60:
            c.showPage()
            y = height - 50
            c.setFont("Helvetica", 8)
        c.drawString(
            50,
            y,
            f"{r.attack_id} | {r.defense_mode} | {r.category} | Exp={r.expected_decision} | "
            f"Act={r.actual_decision} | Trust={r.trust_score} | {r.latency_ms}ms",
        )
        y -= 12

    c.save()
    return buf.getvalue()
