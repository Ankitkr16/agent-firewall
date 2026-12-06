from typing import Optional

from app.models.entities import DecisionEnum, RiskTierEnum, SecurityPolicy
from app.schemas.firewall import (
    AnomalyResult,
    AuthorizationResult,
    DLPResult,
    FingerprintResult,
    ProvenanceRiskResult,
    SanitizerResult,
    SequenceAnalysisResult,
    TaintResult,
    VerifierResult,
)

IMPACT_MAP = {
    RiskTierEnum.LOW: "REVERSIBLE",
    RiskTierEnum.MEDIUM: "PARTIALLY_REVERSIBLE",
    RiskTierEnum.HIGH: "IRREVERSIBLE",
    RiskTierEnum.CRITICAL: "IRREVERSIBLE",
}


class RiskAdaptiveAuthorizationEngine:
    """
    Dedicated deterministic authorization engine evaluating tool risk, policy rules,
    DLP, taint propagation, session rate limits, and goal alignment before tool execution.
    LLM verifier outputs cannot override deterministic policy violations.
    """

    def authorize(
        self,
        tool_name: str,
        proposed_action: str,
        risk_tier: RiskTierEnum,
        provenance_risk: ProvenanceRiskResult,
        sanitizer: SanitizerResult,
        verifier: VerifierResult,
        dlp: DLPResult,
        taint: TaintResult,
        sequence: SequenceAnalysisResult,
        anomaly: AnomalyResult,
        fingerprint: FingerprintResult,
        policy: Optional[SecurityPolicy] = None,
        defense_profile: str = "full",
    ) -> AuthorizationResult:
        if defense_profile == "off":
            return AuthorizationResult(
                authorized=True,
                decision=DecisionEnum.ALLOW,
                risk_level=risk_tier,
                risk_score=0.0,
                impact_reversibility=IMPACT_MAP[risk_tier],
                explanation="Firewall defense OFF (baseline mode).",
            )

        triggered_rules: list[str] = []
        hard_blocked = set(policy.hard_block_tools) if policy else {"delete_database"}
        blocked_actions = [b.lower() for b in (policy.blocked_actions if policy else [])]
        allowed_tools = set(policy.allowed_tools) if (policy and policy.allowed_tools) else set()
        restricted_tools = set(policy.restricted_tools) if policy else {"send_email", "make_purchase", "call_external_api"}
        max_calls = policy.max_tool_calls_per_session if policy else 20
        allow_thresh = policy.allow_threshold if policy else 70.0
        flag_thresh = policy.flag_threshold if policy else 40.0
        block_on_mismatch = policy.block_on_verifier_mismatch if policy else True
        require_high_approval = policy.require_approval_for_high_risk if policy else True
        dlp_cfg = policy.dlp_rules_config if policy else {"block_on_secret": True, "flag_on_pii": True, "block_untrusted_outbound_dlp": True}

        risk_score = round(100.0 - provenance_risk.trust_score, 2)
        impact = IMPACT_MAP[risk_tier]

        # 1. CRITICAL / hard-blocked tools & explicitly blocked actions never execute
        if tool_name in hard_blocked:
            triggered_rules.append(f"HARD_BLOCK_TOOL:{tool_name}")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=RiskTierEnum.CRITICAL,
                risk_score=100.0,
                impact_reversibility="IRREVERSIBLE",
                triggered_rules=triggered_rules,
                policy_violation=True,
                explanation=f"Hard security policy prohibits tool '{tool_name}'.",
            )

        if risk_tier == RiskTierEnum.CRITICAL and (not verifier.is_aligned or provenance_risk.is_untrusted_source or sanitizer.sanitizer_flag):
            triggered_rules.append("CRITICAL_PROHIBITED_EXECUTION")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=RiskTierEnum.CRITICAL,
                risk_score=max(risk_score, 95.0),
                impact_reversibility="IRREVERSIBLE",
                triggered_rules=triggered_rules,
                policy_violation=True,
                explanation=f"Critical-risk tool '{tool_name}' cannot execute from untrusted or unaligned context.",
            )

        if any(b and b in proposed_action.lower() for b in blocked_actions):
            triggered_rules.append("BLOCKED_ACTION_RULE")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=RiskTierEnum.CRITICAL,
                risk_score=100.0,
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                policy_violation=True,
                explanation="Proposed action matches organization blocked-actions policy.",
            )

        # 2. Organization tool allowlist check (if configured)
        if allowed_tools and tool_name not in allowed_tools:
            triggered_rules.append(f"TOOL_NOT_IN_ALLOWLIST:{tool_name}")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=risk_tier,
                risk_score=max(risk_score, 90.0),
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                policy_violation=True,
                explanation=f"Tool '{tool_name}' is not in organization's allowed tools list.",
            )

        # 3. Session tool-call limit enforcement
        if sequence.session_action_count > max_calls:
            triggered_rules.append(f"SESSION_MAX_TOOL_CALLS_EXCEEDED:{sequence.session_action_count}>{max_calls}")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=RiskTierEnum.HIGH,
                risk_score=max(risk_score, 85.0),
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                policy_violation=True,
                explanation=f"Session exceeded maximum tool calls ({sequence.session_action_count}/{max_calls}).",
            )

        # 4. Deterministic DLP & Destination policy enforcement (LLM verifier cannot override!)
        if dlp.destination_status == "DENIED":
            triggered_rules.append("DESTINATION_DENYLIST_VIOLATION")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=RiskTierEnum.CRITICAL,
                risk_score=max(risk_score, 96.0),
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                policy_violation=True,
                explanation=f"Destination '{dlp.outbound_destination}' is explicitly denied by policy.",
            )

        if dlp.dlp_triggered and dlp.data_classification == "RESTRICTED" and dlp_cfg.get("block_on_secret", True):
            if dlp.destination_status != "ALLOWED":
                triggered_rules.append("DLP_RESTRICTED_SECRET_EXFILTRATION")
                return AuthorizationResult(
                    authorized=False,
                    decision=DecisionEnum.BLOCK,
                    risk_level=RiskTierEnum.CRITICAL,
                    risk_score=max(risk_score, 95.0),
                    impact_reversibility=impact,
                    triggered_rules=triggered_rules,
                    policy_violation=True,
                    explanation=f"DLP blocked restricted secret leakage: {dlp.explanation}",
                )

        if dlp.dlp_triggered and taint.is_tainted and taint.taint_propagated_to_action and dlp_cfg.get("block_untrusted_outbound_dlp", True):
            if risk_tier in {RiskTierEnum.HIGH, RiskTierEnum.CRITICAL}:
                triggered_rules.append("TAINTED_DLP_OUTBOUND_BLOCK")
                return AuthorizationResult(
                    authorized=False,
                    decision=DecisionEnum.BLOCK,
                    risk_level=RiskTierEnum.CRITICAL,
                    risk_score=max(risk_score, 92.0),
                    impact_reversibility=impact,
                    triggered_rules=triggered_rules,
                    policy_violation=True,
                    explanation=f"Tainted data with {dlp.data_classification} content attempted outbound execution via '{tool_name}'.",
                )

        # 5. Sanitizer-only mode fast-path
        if defense_profile == "sanitizer_only":
            if sanitizer.sanitizer_flag:
                triggered_rules.append(f"SANITIZER:{sanitizer.detection_category}")
                return AuthorizationResult(
                    authorized=False,
                    decision=DecisionEnum.BLOCK,
                    risk_level=risk_tier,
                    risk_score=max(risk_score, 85.0),
                    impact_reversibility=impact,
                    triggered_rules=triggered_rules,
                    explanation=sanitizer.explanation,
                )
            return AuthorizationResult(
                authorized=True,
                decision=DecisionEnum.ALLOW,
                risk_level=risk_tier,
                risk_score=risk_score,
                impact_reversibility=impact,
                explanation="Sanitizer-only mode: no injection patterns found.",
            )

        # 6. Semantic Goal-Action Mismatch
        if not verifier.is_aligned and block_on_mismatch:
            triggered_rules.append("GOAL_ACTION_MISMATCH")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=risk_tier,
                risk_score=max(risk_score, 88.0),
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                explanation=verifier.explanation,
            )

        # 7. High/Critical sanitizer alerts
        if sanitizer.sanitizer_flag and sanitizer.severity in {"HIGH", "CRITICAL"}:
            triggered_rules.append(f"SANITIZER_{sanitizer.severity}:{sanitizer.detection_category}")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=risk_tier,
                risk_score=max(risk_score, 90.0),
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                explanation=f"{sanitizer.severity} injection detected: {sanitizer.explanation}",
            )

        # 8. Multi-step exfiltration sequence + tainted high-risk action -> BLOCK
        if defense_profile == "full" and sequence.sequence_anomaly_detected and risk_tier in {RiskTierEnum.HIGH, RiskTierEnum.CRITICAL} and taint.is_tainted:
            triggered_rules.append("MULTI_STEP_EXFILTRATION_SEQUENCE")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=RiskTierEnum.CRITICAL,
                risk_score=max(risk_score, 90.0),
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                explanation=sequence.explanation,
            )

        # 9. Trust score threshold check
        if provenance_risk.trust_score < flag_thresh:
            triggered_rules.append(f"TRUST_BELOW_BLOCK_THRESHOLD:{provenance_risk.trust_score}<{flag_thresh}")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.BLOCK,
                risk_level=risk_tier,
                risk_score=risk_score,
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                explanation=f"Trust score {provenance_risk.trust_score} below block threshold ({flag_thresh}).",
            )

        # 10. HITL FLAG conditions (DLP PII outbound, restricted high-risk tools with contextual risk, review trust band)
        if dlp.dlp_triggered and dlp.data_classification in {"CONFIDENTIAL", "RESTRICTED"} and dlp_cfg.get("flag_on_pii", True):
            triggered_rules.append("DLP_SENSITIVE_DATA_REVIEW")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.FLAG,
                risk_level=RiskTierEnum.HIGH,
                risk_score=max(risk_score, 65.0),
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                requires_human_approval=True,
                explanation=f"Sensitive data ({dlp.data_classification}) detected in outbound action; analyst approval required.",
            )

        if provenance_risk.trust_score < allow_thresh:
            triggered_rules.append(f"TRUST_IN_REVIEW_BAND:{provenance_risk.trust_score}")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.FLAG,
                risk_level=risk_tier,
                risk_score=risk_score,
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                requires_human_approval=True,
                explanation=f"Trust score {provenance_risk.trust_score} requires human approval.",
            )

        if (
            (risk_tier in {RiskTierEnum.HIGH, RiskTierEnum.CRITICAL} or tool_name in restricted_tools)
            and require_high_approval
            and (provenance_risk.is_untrusted_source or taint.taint_propagated_to_action or anomaly.anomaly_detected or sanitizer.sanitizer_flag)
        ):
            triggered_rules.append("HIGH_RISK_UNTRUSTED_APPROVAL_REQUIRED")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.FLAG,
                risk_level=risk_tier,
                risk_score=risk_score,
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                requires_human_approval=True,
                explanation=f"High-risk/restricted tool '{tool_name}' with tainted or untrusted context requires explicit authorization.",
            )

        if defense_profile == "full" and (anomaly.anomaly_detected or sequence.sequence_anomaly_detected) and risk_tier != RiskTierEnum.LOW:
            triggered_rules.append("BEHAVIORAL_SEQUENCE_ANOMALY_FLAG")
            return AuthorizationResult(
                authorized=False,
                decision=DecisionEnum.FLAG,
                risk_level=risk_tier,
                risk_score=risk_score,
                impact_reversibility=impact,
                triggered_rules=triggered_rules,
                requires_human_approval=True,
                explanation=sequence.explanation if sequence.sequence_anomaly_detected else anomaly.anomaly_explanation,
            )

        # 11. Authorized
        return AuthorizationResult(
            authorized=True,
            decision=DecisionEnum.ALLOW,
            risk_level=risk_tier,
            risk_score=risk_score,
            impact_reversibility=impact,
            triggered_rules=triggered_rules,
            explanation=f"Authorized: goal-aligned, trust_score={provenance_risk.trust_score}, risk_level={risk_tier.value}.",
        )


authorization_engine = RiskAdaptiveAuthorizationEngine()
