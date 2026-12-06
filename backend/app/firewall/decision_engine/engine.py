from dataclasses import dataclass
from typing import Optional

from app.firewall.authorization.engine import authorization_engine
from app.models.entities import DecisionEnum, RiskTierEnum, SecurityPolicy
from app.schemas.firewall import (
    AnomalyResult,
    AuthorizationResult,
    DLPResult,
    DecisionExplanation,
    FingerprintResult,
    ProvenanceRiskResult,
    SanitizerResult,
    SequenceAnalysisResult,
    TaintResult,
    VerifierResult,
)


@dataclass
class DecisionOutput:
    decision: DecisionEnum
    reasoning: str
    requires_human_approval: bool
    authorization: AuthorizationResult
    explanation: DecisionExplanation


class FinalDecisionEngine:
    """Combines authorization, sanitizer, verifier, DLP, taint, sequence, anomaly, and fingerprinting into an explainable decision."""

    def decide(
        self,
        tool_name: str,
        user_goal: str,
        proposed_action: str,
        sanitizer: SanitizerResult,
        verifier: VerifierResult,
        provenance_risk: ProvenanceRiskResult,
        anomaly: AnomalyResult,
        fingerprint: FingerprintResult,
        dlp: Optional[DLPResult] = None,
        taint: Optional[TaintResult] = None,
        sequence: Optional[SequenceAnalysisResult] = None,
        policy: Optional[SecurityPolicy] = None,
        defense_profile: str = "full",
    ) -> DecisionOutput:
        dlp_res = dlp or DLPResult()
        taint_res = taint or TaintResult(source_type=provenance_risk.source_provenance)
        seq_res = sequence or SequenceAnalysisResult()

        auth = authorization_engine.authorize(
            tool_name=tool_name,
            proposed_action=proposed_action,
            risk_tier=provenance_risk.risk_tier,
            provenance_risk=provenance_risk,
            sanitizer=sanitizer,
            verifier=verifier,
            dlp=dlp_res,
            taint=taint_res,
            sequence=seq_res,
            anomaly=anomaly,
            fingerprint=fingerprint,
            policy=policy,
            defense_profile=defense_profile,
        )

        # Build human-understandable reasons list
        reasons: list[str] = [f"Original user goal: '{user_goal[:140]}'."]
        if not verifier.is_aligned:
            reasons.append(f"Goal-action mismatch: {verifier.explanation}")
        else:
            reasons.append(f"Goal-action alignment verified (score={verifier.alignment_score:.2f}).")

        if provenance_risk.is_untrusted_source:
            reasons.append(f"Source provenance '{provenance_risk.source_provenance}' is untrusted.")
        if taint_res.taint_propagated_to_action:
            reasons.append(taint_res.explanation)
        if sanitizer.sanitizer_flag:
            reasons.append(f"Sanitizer flagged {sanitizer.detection_category} ({sanitizer.severity}).")
        if dlp_res.dlp_triggered:
            reasons.append(f"DLP ({dlp_res.data_classification}): {dlp_res.explanation}")
        if seq_res.sequence_anomaly_detected:
            reasons.append(seq_res.explanation)
        if anomaly.anomaly_detected:
            reasons.append(anomaly.anomaly_explanation)
        if fingerprint.matched_attack_id:
            reasons.append(
                f"Matched known fingerprint {fingerprint.matched_attack_id} ({fingerprint.attack_category}, sim={fingerprint.similarity_score:.2f})."
            )
        if auth.triggered_rules:
            reasons.append(f"Triggered policy rules: {', '.join(auth.triggered_rules)}.")

        approval_status = "PENDING_HUMAN_REVIEW" if auth.requires_human_approval else "NOT_REQUIRED"
        summary = f"Decision {auth.decision.value} ({auth.risk_level.value}): {auth.explanation}"

        explanation = DecisionExplanation(
            final_decision=auth.decision,
            risk_level=auth.risk_level,
            risk_score=auth.risk_score,
            trust_score=provenance_risk.trust_score,
            goal_action_alignment=verifier.is_aligned,
            sanitizer_findings=sanitizer.stage1_matches + sanitizer.stage2_nlp_signals,
            provenance_findings=taint_res.explanation,
            dlp_findings=[f"{f.category}:{f.classification}" for f in dlp_res.findings],
            anomaly_score=anomaly.anomaly_score,
            vector_similarity=fingerprint.similarity_score,
            triggered_policy_rules=auth.triggered_rules,
            human_approval_status=approval_status,
            reasons=reasons,
            summary=summary,
        )

        return DecisionOutput(
            decision=auth.decision,
            reasoning=summary,
            requires_human_approval=auth.requires_human_approval,
            authorization=auth,
            explanation=explanation,
        )


decision_engine = FinalDecisionEngine()
