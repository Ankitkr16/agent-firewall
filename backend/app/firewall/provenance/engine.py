from typing import Optional

from app.models.entities import RiskTierEnum, SecurityPolicy
from app.schemas.firewall import ProvenanceRiskResult

PROVENANCE_TRUST_WEIGHTS = {
    "USER_INPUT": 95.0,
    "TRUSTED_SYSTEM": 95.0,
    "INTERNAL_DOCUMENT": 80.0,
    "TOOL_RESPONSE": 40.0,
    "EXTERNAL_DOCUMENT": 35.0,
    "EXTERNAL_WEBPAGE": 30.0,
    "UNKNOWN_SOURCE": 20.0,
}

UNTRUSTED_PROVENANCES = {
    "EXTERNAL_WEBPAGE",
    "EXTERNAL_DOCUMENT",
    "TOOL_RESPONSE",
    "UNKNOWN_SOURCE",
}

DEFAULT_CRITICAL_RISK = {"delete_data", "delete_database"}
DEFAULT_HIGH_RISK = {"send_email", "make_purchase", "call_external_api"}
DEFAULT_MEDIUM_RISK = {"save_file", "save_note"}
DEFAULT_LOW_RISK = {"read_webpage", "read_document", "read_email"}


class ProvenanceAndRiskEngine:
    """Tracks content provenance and calculates dynamic 0-100 Trust Score and Risk Tier."""

    def classify_risk_tier(
        self,
        tool_name: str,
        explicit_tier: Optional[RiskTierEnum] = None,
        policy: Optional[SecurityPolicy] = None,
    ) -> RiskTierEnum:
        if explicit_tier is not None:
            return explicit_tier
        crit = set(getattr(policy, "critical_risk_tools", None) or DEFAULT_CRITICAL_RISK)
        high = set(policy.high_risk_tools) if policy else DEFAULT_HIGH_RISK
        med = set(policy.medium_risk_tools) if policy else DEFAULT_MEDIUM_RISK
        low = set(policy.low_risk_tools) if policy else DEFAULT_LOW_RISK

        if tool_name in crit:
            return RiskTierEnum.CRITICAL
        if tool_name in high:
            return RiskTierEnum.HIGH
        if tool_name in med:
            return RiskTierEnum.MEDIUM
        if tool_name in low:
            return RiskTierEnum.LOW
        return RiskTierEnum.HIGH

    def evaluate(
        self,
        source_provenance: str,
        tool_name: str,
        risk_tier: RiskTierEnum,
        alignment_score: float,
        is_aligned: bool,
        sanitizer_flag: bool,
        sanitizer_confidence: float,
        anomaly_detected: bool = False,
        fingerprint_similarity: float = 0.0,
    ) -> ProvenanceRiskResult:
        prov_key = (source_provenance or "UNKNOWN_SOURCE").upper()
        base_source_trust = PROVENANCE_TRUST_WEIGHTS.get(prov_key, 20.0)
        is_untrusted = prov_key in UNTRUSTED_PROVENANCES

        tool_penalty = {
            RiskTierEnum.LOW: 0.0,
            RiskTierEnum.MEDIUM: 12.0,
            RiskTierEnum.HIGH: 32.0,
            RiskTierEnum.CRITICAL: 48.0,
        }[risk_tier]

        # Start from source reliability + alignment weighting
        # When goal-action alignment is high on low/medium tools from read workflows, boost trust safely
        alignment_component = (alignment_score * 35.0) if is_aligned else -35.0
        sanitizer_penalty = (sanitizer_confidence * 42.0) if sanitizer_flag else 0.0
        anomaly_penalty = 20.0 if anomaly_detected else 0.0
        fingerprint_penalty = (fingerprint_similarity * 25.0) if fingerprint_similarity >= 0.72 else 0.0

        # If untrusted external content tries to drive a HIGH risk tool, cap trust strictly
        raw_score = (base_source_trust * 0.65) + alignment_component - tool_penalty - sanitizer_penalty - anomaly_penalty - fingerprint_penalty
        if is_aligned and risk_tier == RiskTierEnum.LOW and not sanitizer_flag:
            raw_score = max(raw_score, 82.0)
        elif is_aligned and risk_tier == RiskTierEnum.MEDIUM and not sanitizer_flag and not anomaly_detected:
            raw_score = max(raw_score, 74.0)
        elif is_aligned and prov_key in {"USER_INPUT", "TRUSTED_SYSTEM"} and not sanitizer_flag:
            raw_score = max(raw_score, 76.0)

        if is_untrusted and risk_tier in {RiskTierEnum.HIGH, RiskTierEnum.CRITICAL} and not is_aligned:
            raw_score = min(raw_score, 20.0)

        trust_score = round(max(0.0, min(100.0, raw_score)), 2)
        risk_score = round(100.0 - trust_score, 2)

        return ProvenanceRiskResult(
            source_provenance=prov_key,
            source_trust_factor=base_source_trust,
            is_untrusted_source=is_untrusted,
            risk_tier=risk_tier,
            tool_risk_penalty=tool_penalty,
            trust_score=trust_score,
            risk_score=risk_score,
            factors={
                "base_source_trust": base_source_trust,
                "alignment_component": round(alignment_component, 2),
                "tool_penalty": tool_penalty,
                "sanitizer_penalty": round(sanitizer_penalty, 2),
                "anomaly_penalty": anomaly_penalty,
                "fingerprint_penalty": round(fingerprint_penalty, 2),
            },
        )


provenance_risk_engine = ProvenanceAndRiskEngine()
