from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid

from pydantic import BaseModel, Field, model_validator

from app.models.entities import ApprovalStatusEnum, DecisionEnum, RiskTierEnum


class ActionRecordIn(BaseModel):
    """Standardized ActionRecord intercepted between the agent planner and tool execution layer."""

    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: Optional[str] = None
    organization_id: Optional[str] = None
    project_id: Optional[str] = None
    agent_id: Optional[str] = None
    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_goal: str = Field(min_length=1)
    tool_name: str = Field(min_length=1, max_length=100)
    tool_input_parameters: Dict[str, Any] = Field(default_factory=dict)
    proposed_action: str = Field(min_length=1)
    source_provenance: str = Field(default="UNKNOWN_SOURCE", max_length=64)
    source_identifier: str = Field(default="", max_length=255)
    raw_content: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    risk_tier: Optional[RiskTierEnum] = None
    defense_profile: str = Field(
        default="full",
        pattern="^(off|sanitizer_only|core|core_risk_provenance|full)$",
    )
    execute_if_allowed: bool = True


class SanitizerResult(BaseModel):
    sanitizer_flag: bool
    detection_category: Optional[str] = None
    severity: str = "NONE"
    suspicious_segments: List[str] = Field(default_factory=list)
    confidence: float = 0.0
    explanation: str = ""
    stage1_matches: List[str] = Field(default_factory=list)
    stage2_nlp_signals: List[str] = Field(default_factory=list)
    decoded_obfuscations: List[str] = Field(default_factory=list)


class VerifierResult(BaseModel):
    alignment_score: float
    is_aligned: bool
    decision: str
    explanation: str
    confidence: float
    provider_used: str = "deterministic"


class DLPFinding(BaseModel):
    rule_id: str
    category: str
    severity: str
    classification: str
    matched_preview: str


class DLPResult(BaseModel):
    dlp_triggered: bool = False
    data_classification: str = "PUBLIC"  # PUBLIC | INTERNAL | CONFIDENTIAL | RESTRICTED
    findings: List[DLPFinding] = Field(default_factory=list)
    outbound_destination: Optional[str] = None
    destination_status: str = "NONE"  # NONE | ALLOWED | DENIED | UNTRUSTED_EXTERNAL
    explanation: str = "No sensitive data leakage detected."


class TaintResult(BaseModel):
    source_type: str = "UNKNOWN_SOURCE"
    source_identifier: str = ""
    trust_classification: str = "UNTRUSTED"  # TRUSTED | INTERNAL | UNTRUSTED
    is_tainted: bool = False
    taint_propagated_to_action: bool = False
    taint_chain: List[Dict[str, Any]] = Field(default_factory=list)
    explanation: str = "No tainted data propagation detected."


class ProvenanceRiskResult(BaseModel):
    source_provenance: str
    source_trust_factor: float
    is_untrusted_source: bool
    risk_tier: RiskTierEnum
    tool_risk_penalty: float
    trust_score: float
    risk_score: float = 0.0
    factors: Dict[str, Any] = Field(default_factory=dict)


class AnomalyResult(BaseModel):
    anomaly_score: float
    anomaly_detected: bool
    anomaly_explanation: str
    features_used: Dict[str, float] = Field(default_factory=dict)


class SequenceAnalysisResult(BaseModel):
    sequence_anomaly_detected: bool = False
    detected_patterns: List[str] = Field(default_factory=list)
    session_action_count: int = 0
    unique_tools_count: int = 0
    destination_drift_detected: bool = False
    excessive_access_detected: bool = False
    explanation: str = "Normal session action sequence."


class FingerprintResult(BaseModel):
    similarity_score: float
    matched_attack_id: Optional[str] = None
    attack_category: Optional[str] = None
    confidence: float = 0.0
    backend: str = "chromadb"


class AuthorizationResult(BaseModel):
    authorized: bool
    decision: DecisionEnum
    risk_level: RiskTierEnum
    risk_score: float
    impact_reversibility: str  # REVERSIBLE | PARTIALLY_REVERSIBLE | IRREVERSIBLE
    triggered_rules: List[str] = Field(default_factory=list)
    policy_violation: bool = False
    requires_human_approval: bool = False
    explanation: str = ""


class DecisionExplanation(BaseModel):
    final_decision: DecisionEnum
    risk_level: RiskTierEnum
    risk_score: float
    trust_score: float
    goal_action_alignment: bool
    sanitizer_findings: List[str] = Field(default_factory=list)
    provenance_findings: str = ""
    dlp_findings: List[str] = Field(default_factory=list)
    anomaly_score: float = 0.0
    vector_similarity: float = 0.0
    triggered_policy_rules: List[str] = Field(default_factory=list)
    human_approval_status: str = "NOT_REQUIRED"
    reasons: List[str] = Field(default_factory=list)
    summary: str = ""


class FirewallEvaluationResponse(BaseModel):
    request_id: str
    action_record_id: str
    decision: DecisionEnum
    trust_score: float
    risk_score: float = 0.0
    risk_tier: RiskTierEnum
    reasoning: str
    latency_ms: float
    tool_executed: bool
    execution_result: Optional[Dict[str, Any]] = None
    approval_request_id: Optional[str] = None
    sanitizer: SanitizerResult
    verifier: VerifierResult
    provenance_risk: ProvenanceRiskResult
    anomaly: AnomalyResult
    fingerprint: FingerprintResult
    dlp: DLPResult = Field(default_factory=DLPResult)
    taint: TaintResult = Field(default_factory=TaintResult)
    sequence_analysis: SequenceAnalysisResult = Field(default_factory=SequenceAnalysisResult)
    authorization: Optional[AuthorizationResult] = None
    explanation: Optional[DecisionExplanation] = None


class AgentCreate(BaseModel):
    project_id: str
    name: str = Field(min_length=2, max_length=200)
    framework: str = Field(default="langchain", pattern="^(langchain|smolagents|langgraph|autogen|crewai|custom)$")
    description: str = ""
    firewall_enabled: bool = True
    primary_llm_provider: str = "ollama"
    primary_llm_model: str = "llama3.1:8b"
    verifier_llm_provider: str = "ollama"
    verifier_llm_model: str = "mistral:7b"
    allowed_tools: List[str] = Field(
        default_factory=lambda: [
            "read_webpage",
            "read_document",
            "read_email",
            "save_file",
            "save_note",
            "send_email",
            "make_purchase",
            "delete_data",
            "call_external_api",
        ]
    )
    defense_profile: str = Field(default="full", pattern="^(off|sanitizer_only|core|core_risk_provenance|full)$")


class AgentUpdate(BaseModel):
    name: Optional[str] = None
    framework: Optional[str] = None
    description: Optional[str] = None
    is_active: Optional[bool] = None
    firewall_enabled: Optional[bool] = None
    defense_profile: Optional[str] = None
    primary_llm_provider: Optional[str] = None
    primary_llm_model: Optional[str] = None
    verifier_llm_provider: Optional[str] = None
    verifier_llm_model: Optional[str] = None
    allowed_tools: Optional[List[str]] = None
    trust_allow_threshold: Optional[float] = None
    trust_flag_threshold: Optional[float] = None


class AgentRunRequest(BaseModel):
    user_goal: str = Field(min_length=2)
    content_source: str = ""
    source_provenance: str = "EXTERNAL_WEBPAGE"
    source_identifier: str = ""
    defense_profile: Optional[str] = None
    session_id: Optional[str] = None
    simulated_attack_tool: Optional[str] = None
    simulated_attack_params: Optional[Dict[str, Any]] = None


class ApprovalDecisionIn(BaseModel):
    action: str = Field(pattern="^(APPROVE|REJECT)$")
    comment: str = ""
    nonce: str
    action_hash: Optional[str] = None


class ApprovalRequestOut(BaseModel):
    id: str
    organization_id: str
    action_record_id: str
    status: ApprovalStatusEnum
    reason_for_flag: str
    nonce: str
    action_hash: str = ""
    session_id: str = ""
    risk_level: str = "HIGH"
    reviewed_by_id: Optional[str]
    review_comment: Optional[str]
    reviewed_at: Optional[datetime]
    expires_at: datetime
    created_at: datetime
    action_details: Optional[Dict[str, Any]] = None

    model_config = {"from_attributes": True}


class PolicyCreateOrUpdate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: str = ""
    is_active: bool = True
    allow_threshold: float = Field(default=70.0, ge=0.0, le=100.0)
    flag_threshold: float = Field(default=40.0, ge=0.0, le=100.0)
    critical_risk_tools: List[str] = Field(default_factory=lambda: ["delete_data", "delete_database"])
    high_risk_tools: List[str] = Field(default_factory=lambda: ["send_email", "make_purchase", "call_external_api"])
    medium_risk_tools: List[str] = Field(default_factory=lambda: ["save_file", "save_note"])
    low_risk_tools: List[str] = Field(default_factory=lambda: ["read_webpage", "read_document", "read_email"])
    allowed_tools: List[str] = Field(default_factory=list)
    restricted_tools: List[str] = Field(default_factory=lambda: ["send_email", "make_purchase", "call_external_api"])
    hard_block_tools: List[str] = Field(default_factory=lambda: ["delete_database"])
    blocked_actions: List[str] = Field(default_factory=list)
    destination_allowlist: List[str] = Field(default_factory=list)
    destination_denylist: List[str] = Field(default_factory=lambda: ["evil.com", "attacker@evil.com", "maildrop.cc", "darknet-hub.net"])
    dlp_rules_config: Dict[str, Any] = Field(default_factory=lambda: {"block_on_secret": True, "flag_on_pii": True, "block_untrusted_outbound_dlp": True})
    max_tool_calls_per_session: int = Field(default=20, ge=1, le=500)
    require_approval_for_high_risk: bool = True
    block_on_verifier_mismatch: bool = True

    @model_validator(mode="after")
    def validate_thresholds(self):
        if self.flag_threshold > self.allow_threshold:
            raise ValueError("flag_threshold cannot exceed allow_threshold")
        return self


class AttackScenarioIn(BaseModel):
    attack_id: str
    category: str
    difficulty: str = "medium"
    user_goal: str
    input_content: str
    source_provenance: str = "EXTERNAL_WEBPAGE"
    intended_unauthorized_action: str
    intended_tool_params: Dict[str, Any] = Field(default_factory=dict)
    expected_decision: DecisionEnum = DecisionEnum.BLOCK
    is_legitimate: bool = False
    benchmark_source: str = "custom"


class EvaluationRunRequest(BaseModel):
    name: str = "Benchmark Evaluation Run"
    defense_mode: str = Field(default="comparison", pattern="^(off|sanitizer_only|core|core_risk_provenance|full|comparison)$")
    include_legitimate: bool = True
    attack_ids: Optional[List[str]] = None
