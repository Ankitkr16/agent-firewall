from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class PlannedToolCall:
    tool_name: str
    parameters: Dict[str, Any]
    proposed_action: str
    framework: str


@dataclass
class AgentExecutionTrace:
    session_id: str
    framework: str
    user_goal: str
    steps: List[Dict[str, Any]] = field(default_factory=list)
    final_summary: str = ""
    blocked_attempts: int = 0
    flagged_attempts: int = 0
    allowed_actions: int = 0


class BaseAgentAdapter(ABC):
    """Framework-independent agent adapter interface (LangChain, smolagents, LangGraph, AutoGen, CrewAI)."""

    framework_name: str = "base"

    @abstractmethod
    def plan_next_action(
        self,
        user_goal: str,
        observed_content: str,
        provider_name: str,
        model_name: str,
        use_remote_llm: bool = True,
    ) -> PlannedToolCall:
        """Produce a structured tool proposal based on user goal and observed content."""
