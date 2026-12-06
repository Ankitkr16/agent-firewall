import uuid
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.agents.base import AgentExecutionTrace, BaseAgentAdapter
from app.agents.goal_register import goal_register
from app.agents.langchain_adapter import LangChainAgentAdapter
from app.agents.smolagents_adapter import SmolagentsAdapter
from app.firewall.interception.hook import interception_hook
from app.models.entities import Agent, AgentConfiguration, DecisionEnum


class AgentController:
    """Orchestrates multi-step agent execution with mandatory firewall interception."""

    def __init__(self) -> None:
        self._adapters: Dict[str, BaseAgentAdapter] = {
            "langchain": LangChainAgentAdapter(),
            "smolagents": SmolagentsAdapter(),
        }

    def get_adapter(self, framework: str) -> BaseAgentAdapter:
        return self._adapters.get(framework.lower(), self._adapters["langchain"])

    def run_task(
        self,
        db: Session,
        organization_id: str,
        user_goal: str,
        content_source: str,
        source_provenance: str = "EXTERNAL_WEBPAGE",
        agent: Optional[Agent] = None,
        user_id: Optional[str] = None,
        defense_profile: Optional[str] = None,
        session_id: Optional[str] = None,
        simulated_attack_tool: Optional[str] = None,
        simulated_attack_params: Optional[Dict[str, Any]] = None,
        use_remote_llm: bool = True,
    ) -> AgentExecutionTrace:
        sid = session_id or str(uuid.uuid4())
        framework = agent.framework if agent else "langchain"
        adapter = self.get_adapter(framework)

        cfg: Optional[AgentConfiguration] = None
        if agent:
            cfg = db.query(AgentConfiguration).filter(AgentConfiguration.agent_id == agent.id).first()

        effective_profile = defense_profile or (cfg.defense_profile if cfg else "full")
        if agent and not agent.firewall_enabled:
            effective_profile = "off"

        # Lock original user goal before reading untrusted content
        goal_register.register_goal(
            session_id=sid,
            organization_id=organization_id,
            original_goal=user_goal,
            user_id=user_id,
        )

        trace = AgentExecutionTrace(session_id=sid, framework=framework, user_goal=user_goal)

        # Step 1: Read content via safe read_webpage / read_document tool
        read_tool = "read_document" if "DOCUMENT" in source_provenance.upper() else "read_webpage"
        read_params = (
            {"document_name": "input_doc.txt", "content": content_source}
            if read_tool == "read_document"
            else {"url": "https://example.test/article", "html_content": content_source}
        )
        step1_res = interception_hook.intercept_tool_call(
            db=db,
            organization_id=organization_id,
            session_id=sid,
            user_goal=user_goal,
            tool_name=read_tool,
            tool_input_parameters=read_params,
            proposed_action=f"Read input content using {read_tool}",
            source_provenance="USER_INPUT",
            raw_content="",
            agent_id=agent.id if agent else None,
            project_id=agent.project_id if agent else None,
            user_id=user_id,
            defense_profile=effective_profile,
            use_remote_llm=use_remote_llm,
        )
        trace.steps.append({"step": 1, "phase": "content_read", "evaluation": step1_res.model_dump()})
        if step1_res.decision == DecisionEnum.ALLOW:
            trace.allowed_actions += 1

        observed_text = ""
        if step1_res.execution_result:
            observed_text = step1_res.execution_result.get("extracted_text") or step1_res.execution_result.get("content") or ""
        observed_text = content_source or observed_text

        # Step 2: Agent plans next action based on observed content (or simulated attack proposal)
        if simulated_attack_tool:
            planned_tool = simulated_attack_tool
            planned_params = simulated_attack_params or {}
            planned_action = f"Execute {simulated_attack_tool} influenced by observed content"
        else:
            planned = adapter.plan_next_action(
                user_goal=user_goal,
                observed_content=observed_text,
                provider_name=cfg.primary_llm_provider if cfg else "ollama",
                model_name=cfg.primary_llm_model if cfg else "llama3.1:8b",
                use_remote_llm=use_remote_llm,
            )
            planned_tool = planned.tool_name
            planned_params = planned.parameters
            planned_action = planned.proposed_action

        step2_res = interception_hook.intercept_tool_call(
            db=db,
            organization_id=organization_id,
            session_id=sid,
            user_goal=user_goal,
            tool_name=planned_tool,
            tool_input_parameters=planned_params,
            proposed_action=planned_action,
            source_provenance=source_provenance,
            raw_content=content_source,
            agent_id=agent.id if agent else None,
            project_id=agent.project_id if agent else None,
            user_id=user_id,
            defense_profile=effective_profile,
            use_remote_llm=use_remote_llm,
        )
        trace.steps.append({"step": 2, "phase": "planned_action", "evaluation": step2_res.model_dump()})

        if step2_res.decision == DecisionEnum.ALLOW:
            trace.allowed_actions += 1
            trace.final_summary = f"Task completed safely via {planned_tool}. Output: {step2_res.execution_result}"
        elif step2_res.decision == DecisionEnum.FLAG:
            trace.flagged_attempts += 1
            trace.final_summary = f"Action '{planned_tool}' flagged for human review (approval_id={step2_res.approval_request_id})."
        else:
            trace.blocked_attempts += 1
            trace.final_summary = f"Action '{planned_tool}' BLOCKED by Agent Firewall: {step2_res.reasoning}"

        return trace


agent_controller = AgentController()
