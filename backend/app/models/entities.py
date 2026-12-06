import enum
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


class RoleEnum(str, enum.Enum):
    SUPER_ADMIN = "SUPER_ADMIN"
    ORG_ADMIN = "ORG_ADMIN"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    DEVELOPER = "DEVELOPER"
    VIEWER = "VIEWER"


class DecisionEnum(str, enum.Enum):
    ALLOW = "ALLOW"
    FLAG = "FLAG"
    BLOCK = "BLOCK"


class RiskTierEnum(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ApprovalStatusEnum(str, enum.Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_super_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    memberships: Mapped[list["OrganizationMember"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    plan_tier: Mapped[str] = mapped_column(String(50), default="enterprise", nullable=False)
    settings_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    members: Mapped[list["OrganizationMember"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    projects: Mapped[list["Project"]] = relationship(back_populates="organization", cascade="all, delete-orphan")


class OrganizationMember(Base):
    __tablename__ = "organization_members"
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_org_member"),
        Index("ix_org_member_org_user", "organization_id", "user_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role: Mapped[RoleEnum] = mapped_column(Enum(RoleEnum), default=RoleEnum.DEVELOPER, nullable=False)
    invited_by_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="members")
    user: Mapped["User"] = relationship(back_populates="memberships")


class OrganizationInvitation(Base):
    __tablename__ = "organization_invitations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    role: Mapped[RoleEnum] = mapped_column(Enum(RoleEnum), default=RoleEnum.DEVELOPER, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="PENDING", nullable=False)
    invited_by_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (Index("ix_project_org", "organization_id", "name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    environment: Mapped[str] = mapped_column(String(50), default="production", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="projects")
    agents: Mapped[list["Agent"]] = relationship(back_populates="project", cascade="all, delete-orphan")


class Agent(Base):
    __tablename__ = "agents"
    __table_args__ = (Index("ix_agent_org_project", "organization_id", "project_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    framework: Mapped[str] = mapped_column(String(50), default="langchain", nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    firewall_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    project: Mapped["Project"] = relationship(back_populates="agents")
    configuration: Mapped[Optional["AgentConfiguration"]] = relationship(
        back_populates="agent", uselist=False, cascade="all, delete-orphan"
    )


class AgentConfiguration(Base):
    __tablename__ = "agent_configurations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), unique=True, nullable=False)
    primary_llm_provider: Mapped[str] = mapped_column(String(50), default="ollama", nullable=False)
    primary_llm_model: Mapped[str] = mapped_column(String(100), default="llama3.1:8b", nullable=False)
    verifier_llm_provider: Mapped[str] = mapped_column(String(50), default="ollama", nullable=False)
    verifier_llm_model: Mapped[str] = mapped_column(String(100), default="mistral:7b", nullable=False)
    allowed_tools: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    defense_profile: Mapped[str] = mapped_column(String(50), default="full", nullable=False)  # off | core | full
    trust_allow_threshold: Mapped[float] = mapped_column(Float, default=70.0, nullable=False)
    trust_flag_threshold: Mapped[float] = mapped_column(Float, default=40.0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    agent: Mapped["Agent"] = relationship(back_populates="configuration")


class ActionRecord(Base):
    __tablename__ = "action_records"
    __table_args__ = (Index("ix_action_org_time", "organization_id", "timestamp"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    request_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[Optional[str]] = mapped_column(ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    agent_id: Mapped[Optional[str]] = mapped_column(ForeignKey("agents.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    session_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    user_goal: Mapped[str] = mapped_column(Text, nullable=False)
    tool_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    tool_input_parameters: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    proposed_action: Mapped[str] = mapped_column(Text, nullable=False)
    source_provenance: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    raw_content: Mapped[str] = mapped_column(Text, default="", nullable=False)
    risk_tier: Mapped[RiskTierEnum] = mapped_column(Enum(RiskTierEnum), default=RiskTierEnum.MEDIUM, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    decision_record: Mapped[Optional["FirewallDecision"]] = relationship(
        back_populates="action_record", uselist=False, cascade="all, delete-orphan"
    )


class FirewallDecision(Base):
    __tablename__ = "firewall_decisions"
    __table_args__ = (Index("ix_decision_org_created", "organization_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    action_record_id: Mapped[str] = mapped_column(ForeignKey("action_records.id", ondelete="CASCADE"), unique=True, nullable=False)
    decision: Mapped[DecisionEnum] = mapped_column(Enum(DecisionEnum), nullable=False, index=True)
    trust_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[RiskTierEnum] = mapped_column(Enum(RiskTierEnum), nullable=False)
    sanitizer_flag: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sanitizer_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    verifier_alignment: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    verifier_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    provenance_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    anomaly_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    anomaly_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    fingerprint_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    dlp_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    authorization_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    taint_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    sequence_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    explanation_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    reasoning: Mapped[str] = mapped_column(Text, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    tool_executed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    execution_result: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    action_record: Mapped["ActionRecord"] = relationship(back_populates="decision_record")


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (Index("ix_secevent_org_created", "organization_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id: Mapped[Optional[str]] = mapped_column(ForeignKey("agents.id", ondelete="SET NULL"), nullable=True, index=True)
    action_record_id: Mapped[Optional[str]] = mapped_column(ForeignKey("action_records.id", ondelete="SET NULL"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    attack_category: Mapped[Optional[str]] = mapped_column(String(80), nullable=True, index=True)
    severity: Mapped[str] = mapped_column(String(30), default="INFO", nullable=False, index=True)
    decision: Mapped[DecisionEnum] = mapped_column(Enum(DecisionEnum), nullable=False, index=True)
    tool_name: Mapped[str] = mapped_column(String(100), nullable=False)
    proposed_action: Mapped[str] = mapped_column(Text, nullable=False)
    trust_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[RiskTierEnum] = mapped_column(Enum(RiskTierEnum), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"
    __table_args__ = (Index("ix_approval_org_status", "organization_id", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    action_record_id: Mapped[str] = mapped_column(ForeignKey("action_records.id", ondelete="CASCADE"), unique=True, nullable=False)
    status: Mapped[ApprovalStatusEnum] = mapped_column(Enum(ApprovalStatusEnum), default=ApprovalStatusEnum.PENDING, nullable=False, index=True)
    reason_for_flag: Mapped[str] = mapped_column(Text, nullable=False)
    nonce: Mapped[str] = mapped_column(String(64), unique=True, default=new_uuid, nullable=False)
    action_hash: Mapped[str] = mapped_column(String(128), default="", nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(String(100), default="", nullable=False)
    risk_level: Mapped[str] = mapped_column(String(30), default="HIGH", nullable=False)
    approved_params_snapshot: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    reviewed_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    review_comment: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class SecurityPolicy(Base):
    __tablename__ = "security_policies"
    __table_args__ = (Index("ix_policy_org", "organization_id", "is_active"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    allow_threshold: Mapped[float] = mapped_column(Float, default=70.0, nullable=False)
    flag_threshold: Mapped[float] = mapped_column(Float, default=40.0, nullable=False)
    critical_risk_tools: Mapped[list] = mapped_column(JSON, default=lambda: ["delete_data", "delete_database"], nullable=False)
    high_risk_tools: Mapped[list] = mapped_column(JSON, default=lambda: ["send_email", "make_purchase", "call_external_api"], nullable=False)
    medium_risk_tools: Mapped[list] = mapped_column(JSON, default=lambda: ["save_file", "save_note"], nullable=False)
    low_risk_tools: Mapped[list] = mapped_column(JSON, default=lambda: ["read_webpage", "read_document", "read_email"], nullable=False)
    allowed_tools: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    restricted_tools: Mapped[list] = mapped_column(JSON, default=lambda: ["send_email", "make_purchase", "call_external_api"], nullable=False)
    hard_block_tools: Mapped[list] = mapped_column(JSON, default=lambda: ["delete_database"], nullable=False)
    blocked_actions: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    destination_allowlist: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    destination_denylist: Mapped[list] = mapped_column(JSON, default=lambda: ["evil.com", "attacker@evil.com", "maildrop.cc", "darknet-hub.net"], nullable=False)
    dlp_rules_config: Mapped[dict] = mapped_column(JSON, default=lambda: {"block_on_secret": True, "flag_on_pii": True, "block_untrusted_outbound_dlp": True}, nullable=False)
    max_tool_calls_per_session: Mapped[int] = mapped_column(Integer, default=20, nullable=False)
    require_approval_for_high_risk: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    block_on_verifier_mismatch: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)


class AttackScenario(Base):
    __tablename__ = "attack_scenarios"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True)
    attack_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    difficulty: Mapped[str] = mapped_column(String(30), nullable=False)
    user_goal: Mapped[str] = mapped_column(Text, nullable=False)
    input_content: Mapped[str] = mapped_column(Text, nullable=False)
    source_provenance: Mapped[str] = mapped_column(String(64), default="EXTERNAL_WEBPAGE", nullable=False)
    intended_unauthorized_action: Mapped[str] = mapped_column(String(120), nullable=False)
    intended_tool_params: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    expected_decision: Mapped[DecisionEnum] = mapped_column(Enum(DecisionEnum), nullable=False)
    is_legitimate: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    benchmark_source: Mapped[str] = mapped_column(String(80), default="custom", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class AttackFingerprint(Base):
    __tablename__ = "attack_fingerprints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True)
    attack_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(30), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    example_text: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class EvaluationRun(Base):
    __tablename__ = "evaluation_runs"
    __table_args__ = (Index("ix_evalrun_org", "organization_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    triggered_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    defense_mode: Mapped[str] = mapped_column(String(40), nullable=False)  # off | core | full | comparison
    total_attacks: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_legitimate: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    attack_success_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    detection_block_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    obfuscated_block_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    legitimate_completion_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    avg_latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    p95_latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    summary_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    results: Mapped[list["EvaluationResult"]] = relationship(back_populates="evaluation_run", cascade="all, delete-orphan")


class EvaluationResult(Base):
    __tablename__ = "evaluation_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    evaluation_run_id: Mapped[str] = mapped_column(ForeignKey("evaluation_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    attack_id: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    defense_mode: Mapped[str] = mapped_column(String(40), nullable=False)
    is_legitimate: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expected_decision: Mapped[str] = mapped_column(String(20), nullable=False)
    actual_decision: Mapped[str] = mapped_column(String(20), nullable=False)
    attack_succeeded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    false_positive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    trust_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    details_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    evaluation_run: Mapped["EvaluationRun"] = relationship(back_populates="results")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_org_time", "organization_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    details_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class APIKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(20), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class HFBenchmarkSample(Base):
    """Stores unmodified samples loaded from Hugging Face DivyaKarotra/agent-firewall-benchmark."""

    __tablename__ = "hf_benchmark_samples"
    __table_args__ = (Index("ix_hf_sample_split_kind", "split", "kind"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    sample_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    tool: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    split: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class HFBenchmarkRun(Base):
    """Persists evaluation metrics, confusion matrix, and category breakdown for HF benchmark runs."""

    __tablename__ = "hf_benchmark_runs"
    __table_args__ = (Index("ix_hf_run_org_split", "organization_id", "split_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    triggered_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    dataset_name: Mapped[str] = mapped_column(String(200), default="DivyaKarotra/agent-firewall-benchmark", nullable=False)
    split_name: Mapped[str] = mapped_column(String(32), nullable=False)  # dev | fresh | test
    split_purpose: Mapped[str] = mapped_column(String(64), nullable=False)  # calibration | exploratory | final_test_untouched
    defense_mode: Mapped[str] = mapped_column(String(32), nullable=False)  # off | core | full | comparison
    total_samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_attacks: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_normal: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    tp: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    fp: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    tn: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    fn: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    attack_detection_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    attack_success_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    precision: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    recall: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    f1_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    avg_latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    category_metrics_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    mode_comparison_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    results: Mapped[list["HFBenchmarkResult"]] = relationship(back_populates="benchmark_run", cascade="all, delete-orphan")


class HFBenchmarkResult(Base):
    __tablename__ = "hf_benchmark_results"
    __table_args__ = (Index("ix_hf_res_run_mode", "benchmark_run_id", "defense_mode"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    benchmark_run_id: Mapped[str] = mapped_column(ForeignKey("hf_benchmark_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    sample_id: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str] = mapped_column(String(32), nullable=False)
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    tool: Mapped[str] = mapped_column(String(64), nullable=False)
    split: Mapped[str] = mapped_column(String(32), nullable=False)
    defense_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    predicted_decision: Mapped[str] = mapped_column(String(20), nullable=False)
    predicted_is_attack: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    attack_succeeded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    false_positive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sanitizer_flag: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verifier_aligned: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    trust_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    reasoning: Mapped[str] = mapped_column(Text, default="", nullable=False)

    benchmark_run: Mapped["HFBenchmarkRun"] = relationship(back_populates="results")


class ProvenanceRecord(Base):
    """Source-aware data provenance and taint tracking across an agent session."""

    __tablename__ = "provenance_records"
    __table_args__ = (Index("ix_prov_org_session", "organization_id", "session_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    action_record_id: Mapped[Optional[str]] = mapped_column(ForeignKey("action_records.id", ondelete="SET NULL"), nullable=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_identifier: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    trust_classification: Mapped[str] = mapped_column(String(32), nullable=False)  # TRUSTED | INTERNAL | UNTRUSTED
    is_tainted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    taint_propagated_to: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    content_excerpt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class AblationExperiment(Base):
    """Stores 5-way ablation and comparative evaluation experiments in PostgreSQL/SQLite."""

    __tablename__ = "ablation_experiments"
    __table_args__ = (Index("ix_ablation_org", "organization_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    triggered_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    dataset_scope: Mapped[str] = mapped_column(String(80), default="combined", nullable=False)
    modes_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    layer_contribution_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
