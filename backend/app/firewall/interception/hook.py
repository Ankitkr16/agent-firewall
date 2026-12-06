from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.agents.goal_register import goal_register
from app.firewall.pipeline import firewall_pipeline
from app.schemas.firewall import ActionRecordIn, FirewallEvaluationResponse


class InterceptionHook:
    """Mandatory interception middleware between agent planner and ExecutionRegistry."""

    def intercept_tool_call(
        self,
        db: Session,
        organization_id: str,
        session_id: str,
        user_goal: str,
        tool_name: str,
        tool_input_parameters: Dict[str, Any],
        proposed_action: str,
        source_provenance: str = "EXTERNAL_WEBPAGE",
        raw_content: str = "",
        agent_id: Optional[str] = None,
        project_id: Optional[str] = None,
        user_id: Optional[str] = None,
        defense_profile: str = "full",
        use_remote_llm: bool = True,
    ) -> FirewallEvaluationResponse:
        # Ensure original goal is locked before any external content can influence it
        locked = goal_register.register_goal(
            session_id=session_id,
            organization_id=organization_id,
            original_goal=user_goal,
            user_id=user_id,
        )
        action_record = ActionRecordIn(
            user_id=user_id,
            organization_id=organization_id,
            project_id=project_id,
            agent_id=agent_id,
            session_id=session_id,
            user_goal=locked.original_goal,
            tool_name=tool_name,
            tool_input_parameters=tool_input_parameters,
            proposed_action=proposed_action,
            source_provenance=source_provenance,
            raw_content=raw_content,
            defense_profile=defense_profile,
            execute_if_allowed=True,
        )
        return firewall_pipeline.evaluate_action(
            db=db,
            action_in=action_record,
            organization_id=organization_id,
            user_id=user_id,
            use_remote_llm=use_remote_llm,
        )


interception_hook = InterceptionHook()
