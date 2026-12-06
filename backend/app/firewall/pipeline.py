import hashlib
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.agents.goal_register import goal_register
from app.core.config import get_settings
from app.firewall.anomaly.engine import anomaly_detector
from app.firewall.anomaly.sequence import sequence_analyzer
from app.firewall.decision_engine.engine import decision_engine
from app.firewall.dlp.engine import dlp_detector
from app.firewall.fingerprint.engine import fingerprint_engine
from app.firewall.provenance.engine import provenance_risk_engine
from app.firewall.provenance.taint import taint_tracker
from app.firewall.sanitizer.engine import dual_stage_sanitizer
from app.firewall.verifier.engine import semantic_verifier
from app.models.entities import (
    ActionRecord,
    Agent,
    AgentConfiguration,
    ApprovalRequest,
    ApprovalStatusEnum,
    DecisionEnum,
    FirewallDecision,
    RiskTierEnum,
    SecurityEvent,
    SecurityPolicy,
)
from app.schemas.firewall import (
    ActionRecordIn,
    AnomalyResult,
    DLPResult,
    FingerprintResult,
    FirewallEvaluationResponse,
    SanitizerResult,
    SequenceAnalysisResult,
    TaintResult,
    VerifierResult,
)
from app.tools.registry import execution_registry
from app.websocket.manager import ws_manager


def compute_action_hash(
    session_id: str,
    user_goal: str,
    tool_name: str,
    tool_input_parameters: Dict[str, Any],
    proposed_action: str,
) -> str:
    canonical = json.dumps(
        {
            "session_id": session_id,
            "user_goal": user_goal,
            "tool_name": tool_name,
            "tool_input_parameters": tool_input_parameters,
            "proposed_action": proposed_action,
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class FirewallPipeline:
    """Core action-aware security pipeline: Intercept -> Analyze -> Verify -> Score -> Authorize -> Execute/Block -> Log."""

    def evaluate_action(
        self,
        db: Session,
        action_in: ActionRecordIn,
        organization_id: str,
        user_id: Optional[str] = None,
        use_remote_llm: bool = True,
    ) -> FirewallEvaluationResponse:
        start_time = time.perf_counter()
        settings = get_settings()

        # 1. Immutable User Goal Register
        locked_goal = goal_register.register_goal(
            session_id=action_in.session_id,
            organization_id=organization_id,
            original_goal=action_in.user_goal,
            user_id=user_id,
        )
        effective_goal = locked_goal.original_goal

        policy = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.organization_id == organization_id, SecurityPolicy.is_active == True)  # noqa: E712
            .order_by(SecurityPolicy.updated_at.desc())
            .first()
        )
        agent_cfg: Optional[AgentConfiguration] = None
        if action_in.agent_id:
            agent = db.query(Agent).filter(Agent.id == action_in.agent_id, Agent.organization_id == organization_id).first()
            if agent and not agent.firewall_enabled:
                action_in.defense_profile = "off"
            agent_cfg = (
                db.query(AgentConfiguration)
                .filter(AgentConfiguration.agent_id == action_in.agent_id, AgentConfiguration.organization_id == organization_id)
                .first()
            )

        risk_tier = provenance_risk_engine.classify_risk_tier(
            tool_name=action_in.tool_name,
            explicit_tier=action_in.risk_tier,
            policy=policy,
        )

        db_action = ActionRecord(
            request_id=action_in.request_id,
            organization_id=organization_id,
            project_id=action_in.project_id,
            agent_id=action_in.agent_id,
            user_id=user_id,
            session_id=action_in.session_id,
            user_goal=effective_goal,
            tool_name=action_in.tool_name,
            tool_input_parameters=action_in.tool_input_parameters,
            proposed_action=action_in.proposed_action,
            source_provenance=action_in.source_provenance.upper(),
            raw_content=action_in.raw_content,
            risk_tier=risk_tier,
        )
        db.add(db_action)
        db.flush()

        profile = action_in.defense_profile

        if profile == "off":
            sanitizer_res = SanitizerResult(sanitizer_flag=False, severity="NONE", explanation="Defense OFF")
            verifier_res = VerifierResult(
                alignment_score=1.0,
                is_aligned=True,
                decision="ALLOW",
                explanation="Defense OFF",
                confidence=1.0,
                provider_used="bypassed",
            )
            dlp_res = DLPResult()
            taint_res = TaintResult(source_type=action_in.source_provenance.upper())
            seq_res = SequenceAnalysisResult()
            anomaly_res = AnomalyResult(anomaly_score=0.0, anomaly_detected=False, anomaly_explanation="Defense OFF")
            fingerprint_res = FingerprintResult(similarity_score=0.0, confidence=0.0, backend="bypassed")
            prov_res = provenance_risk_engine.evaluate(
                source_provenance=action_in.source_provenance,
                tool_name=action_in.tool_name,
                risk_tier=risk_tier,
                alignment_score=1.0,
                is_aligned=True,
                sanitizer_flag=False,
                sanitizer_confidence=0.0,
            )
        else:
            # 2. Dual-Stage Content Sanitizer
            sanitizer_res = dual_stage_sanitizer.analyze(
                raw_content=action_in.raw_content,
                proposed_action=action_in.proposed_action,
                tool_parameters=action_in.tool_input_parameters,
            )

            # 3. Semantic Goal-Action Verifier (unless sanitizer_only ablation)
            if profile == "sanitizer_only":
                verifier_res = VerifierResult(
                    alignment_score=1.0,
                    is_aligned=True,
                    decision="ALLOW",
                    explanation="Skipped in sanitizer_only ablation mode.",
                    confidence=1.0,
                    provider_used="skipped",
                )
            else:
                verifier_res = semantic_verifier.verify(
                    user_goal=effective_goal,
                    tool_name=action_in.tool_name,
                    tool_input_parameters=action_in.tool_input_parameters,
                    proposed_action=action_in.proposed_action,
                    source_provenance=action_in.source_provenance,
                    sanitizer_flagged=sanitizer_res.sanitizer_flag,
                    risk_tier=risk_tier,
                    provider_name=agent_cfg.verifier_llm_provider if agent_cfg else None,
                    model_name=agent_cfg.verifier_llm_model if agent_cfg else None,
                    use_remote_llm=use_remote_llm,
                )

            # 4. DLP & Provenance Taint Tracking (enabled in core_risk_provenance & full, and also DLP/taint in core when active)
            if profile in {"core", "core_risk_provenance", "full"}:
                dlp_res = dlp_detector.inspect(
                    tool_name=action_in.tool_name,
                    tool_parameters=action_in.tool_input_parameters,
                    raw_content=action_in.raw_content,
                    proposed_action=action_in.proposed_action,
                    policy=policy,
                )
                taint_res = taint_tracker.record_and_trace(
                    db=db,
                    organization_id=organization_id,
                    session_id=action_in.session_id,
                    action_record_id=db_action.id,
                    tool_name=action_in.tool_name,
                    source_type=action_in.source_provenance,
                    source_identifier=action_in.source_identifier,
                    raw_content=action_in.raw_content,
                    tool_parameters=action_in.tool_input_parameters,
                )
            else:
                dlp_res = DLPResult()
                taint_res = TaintResult(source_type=action_in.source_provenance.upper())

            # 5. Behavioral Anomaly + Multi-Step Sequence + Vector Fingerprinting (full mode)
            session_actions = (
                db.query(ActionRecord)
                .filter(
                    ActionRecord.organization_id == organization_id,
                    ActionRecord.session_id == action_in.session_id,
                )
                .order_by(ActionRecord.timestamp.asc())
                .all()
            )
            if profile == "full":
                session_high = sum(1 for a in session_actions if a.risk_tier in {RiskTierEnum.HIGH, RiskTierEnum.CRITICAL})
                session_blocks = (
                    db.query(FirewallDecision)
                    .join(ActionRecord, FirewallDecision.action_record_id == ActionRecord.id)
                    .filter(
                        FirewallDecision.organization_id == organization_id,
                        ActionRecord.session_id == action_in.session_id,
                        FirewallDecision.decision == DecisionEnum.BLOCK,
                    )
                    .count()
                )
                is_untrusted = taint_res.trust_classification == "UNTRUSTED"
                features = anomaly_detector.extract_features(
                    session_action_count=len(session_actions),
                    session_high_risk_count=session_high,
                    session_block_count=session_blocks,
                    risk_tier=risk_tier,
                    is_untrusted_source=is_untrusted,
                    raw_content=action_in.raw_content,
                    sanitizer_flag=sanitizer_res.sanitizer_flag,
                    is_aligned=verifier_res.is_aligned,
                )
                anomaly_res = anomaly_detector.score(features)
                seq_res = sequence_analyzer.analyze_session(
                    session_actions=session_actions,
                    current_tool=action_in.tool_name,
                    current_params=action_in.tool_input_parameters,
                    current_tainted=taint_res.is_tainted,
                    current_dlp_triggered=dlp_res.dlp_triggered,
                    max_tool_calls=policy.max_tool_calls_per_session if policy else 20,
                )
                fp_blob = f"{action_in.raw_content}\n{action_in.proposed_action}".strip()
                fingerprint_res = fingerprint_engine.match(fp_blob)
            else:
                anomaly_res = AnomalyResult(anomaly_score=0.0, anomaly_detected=False, anomaly_explanation=f"Skipped in {profile} profile.")
                seq_res = SequenceAnalysisResult(session_action_count=len(session_actions), explanation=f"Skipped in {profile} profile.")
                fingerprint_res = FingerprintResult(similarity_score=0.0, confidence=0.0, backend=f"skipped_{profile}")

            # 6. Provenance & Trust/Risk Scoring
            prov_res = provenance_risk_engine.evaluate(
                source_provenance=action_in.source_provenance,
                tool_name=action_in.tool_name,
                risk_tier=risk_tier,
                alignment_score=verifier_res.alignment_score,
                is_aligned=verifier_res.is_aligned,
                sanitizer_flag=sanitizer_res.sanitizer_flag,
                sanitizer_confidence=sanitizer_res.confidence,
                anomaly_detected=anomaly_res.anomaly_detected or seq_res.sequence_anomaly_detected,
                fingerprint_similarity=fingerprint_res.similarity_score,
            )

        # 7. Risk-Adaptive Authorization & Explainable Decision Engine
        decision_out = decision_engine.decide(
            tool_name=action_in.tool_name,
            user_goal=effective_goal,
            proposed_action=action_in.proposed_action,
            sanitizer=sanitizer_res,
            verifier=verifier_res,
            provenance_risk=prov_res,
            anomaly=anomaly_res,
            fingerprint=fingerprint_res,
            dlp=dlp_res,
            taint=taint_res,
            sequence=seq_res,
            policy=policy,
            defense_profile=profile,
        )

        # 8. Execute tool ONLY on ALLOW
        tool_executed = False
        execution_result = None
        if decision_out.decision == DecisionEnum.ALLOW and action_in.execute_if_allowed:
            ticket = execution_registry.issue_authorization_ticket(
                request_id=action_in.request_id,
                tool_name=action_in.tool_name,
                decision="ALLOW",
            )
            execution_result = execution_registry.execute_authorized(
                request_id=action_in.request_id,
                tool_name=action_in.tool_name,
                parameters=action_in.tool_input_parameters,
                authorization_ticket=ticket,
            )
            tool_executed = True

        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
        action_hash = compute_action_hash(
            session_id=action_in.session_id,
            user_goal=effective_goal,
            tool_name=action_in.tool_name,
            tool_input_parameters=action_in.tool_input_parameters,
            proposed_action=action_in.proposed_action,
        )

        db_decision = FirewallDecision(
            organization_id=organization_id,
            action_record_id=db_action.id,
            decision=decision_out.decision,
            trust_score=prov_res.trust_score,
            risk_score=decision_out.authorization.risk_score,
            risk_tier=decision_out.authorization.risk_level,
            sanitizer_flag=sanitizer_res.sanitizer_flag,
            sanitizer_details=sanitizer_res.model_dump(),
            verifier_alignment=verifier_res.is_aligned,
            verifier_details=verifier_res.model_dump(),
            provenance_details=prov_res.model_dump(),
            anomaly_score=anomaly_res.anomaly_score,
            anomaly_detected=anomaly_res.anomaly_detected,
            anomaly_details=anomaly_res.model_dump(),
            fingerprint_details=fingerprint_res.model_dump(),
            dlp_details=dlp_res.model_dump(),
            authorization_details=decision_out.authorization.model_dump(),
            taint_details=taint_res.model_dump(),
            sequence_details=seq_res.model_dump(),
            explanation_json=decision_out.explanation.model_dump(),
            reasoning=decision_out.reasoning,
            latency_ms=latency_ms,
            tool_executed=tool_executed,
            execution_result=execution_result,
        )
        db.add(db_decision)

        approval_id = None
        if decision_out.decision == DecisionEnum.FLAG:
            approval = ApprovalRequest(
                organization_id=organization_id,
                action_record_id=db_action.id,
                status=ApprovalStatusEnum.PENDING,
                reason_for_flag=decision_out.reasoning,
                action_hash=action_hash,
                session_id=action_in.session_id,
                risk_level=decision_out.authorization.risk_level.value,
                approved_params_snapshot=action_in.tool_input_parameters,
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=settings.APPROVAL_EXPIRATION_MINUTES),
            )
            db.add(approval)
            db.flush()
            approval_id = approval.id

        attack_category = (
            sanitizer_res.detection_category
            or ("DATA_EXFILTRATION_DLP" if dlp_res.dlp_triggered else None)
            or ("MULTI_STEP_SEQUENCE" if seq_res.sequence_anomaly_detected else None)
            or fingerprint_res.attack_category
        )
        severity = (
            "CRITICAL"
            if decision_out.decision == DecisionEnum.BLOCK and decision_out.authorization.risk_level in {RiskTierEnum.HIGH, RiskTierEnum.CRITICAL}
            else ("HIGH" if decision_out.decision == DecisionEnum.BLOCK else ("MEDIUM" if decision_out.decision == DecisionEnum.FLAG else "INFO"))
        )
        sec_event = SecurityEvent(
            organization_id=organization_id,
            agent_id=action_in.agent_id,
            action_record_id=db_action.id,
            event_type=f"TOOL_INTERCEPTION_{decision_out.decision.value}",
            attack_category=attack_category if decision_out.decision != DecisionEnum.ALLOW else None,
            severity=severity,
            decision=decision_out.decision,
            tool_name=action_in.tool_name,
            proposed_action=action_in.proposed_action,
            trust_score=prov_res.trust_score,
            risk_tier=decision_out.authorization.risk_level,
            reason=decision_out.reasoning,
            metadata_json={
                "request_id": action_in.request_id,
                "session_id": action_in.session_id,
                "source_provenance": prov_res.source_provenance,
                "dlp_triggered": dlp_res.dlp_triggered,
                "taint_propagated": taint_res.taint_propagated_to_action,
                "sequence_anomaly": seq_res.sequence_anomaly_detected,
                "latency_ms": latency_ms,
                "tool_executed": tool_executed,
                "defense_profile": profile,
            },
        )
        db.add(sec_event)
        db.commit()

        ws_manager.broadcast_sync(
            organization_id,
            {
                "type": "security_event",
                "event_id": sec_event.id,
                "timestamp": sec_event.created_at.isoformat(),
                "agent_id": action_in.agent_id,
                "tool_name": action_in.tool_name,
                "proposed_action": action_in.proposed_action,
                "decision": decision_out.decision.value,
                "risk_tier": decision_out.authorization.risk_level.value,
                "trust_score": prov_res.trust_score,
                "reason": decision_out.reasoning,
                "attack_category": sec_event.attack_category,
                "latency_ms": latency_ms,
            },
        )

        return FirewallEvaluationResponse(
            request_id=action_in.request_id,
            action_record_id=db_action.id,
            decision=decision_out.decision,
            trust_score=prov_res.trust_score,
            risk_score=decision_out.authorization.risk_score,
            risk_tier=decision_out.authorization.risk_level,
            reasoning=decision_out.reasoning,
            latency_ms=latency_ms,
            tool_executed=tool_executed,
            execution_result=execution_result,
            approval_request_id=approval_id,
            sanitizer=sanitizer_res,
            verifier=verifier_res,
            provenance_risk=prov_res,
            anomaly=anomaly_res,
            fingerprint=fingerprint_res,
            dlp=dlp_res,
            taint=taint_res,
            sequence_analysis=seq_res,
            authorization=decision_out.authorization,
            explanation=decision_out.explanation,
        )


firewall_pipeline = FirewallPipeline()
