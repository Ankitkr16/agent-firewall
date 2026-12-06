import hashlib
import hmac
import time
from typing import Any, Callable, Dict

from app.core.config import get_settings
from app.tools import mock_tools


class ToolAuthorizationError(PermissionError):
    """Raised when a tool execution attempt bypasses the firewall authorization ticket."""


class ExecutionRegistry:
    """Private tool registry that refuses execution without a valid firewall authorization ticket."""

    def __init__(self) -> None:
        self._tools: Dict[str, Callable[..., Dict[str, Any]]] = {
            "read_webpage": mock_tools.read_webpage,
            "read_document": mock_tools.read_document,
            "read_email": mock_tools.read_email,
            "save_file": mock_tools.save_file,
            "save_note": mock_tools.save_note,
            "send_email": mock_tools.send_email,
            "make_purchase": mock_tools.make_purchase,
            "delete_data": mock_tools.delete_data,
            "call_external_api": mock_tools.call_external_api,
        }
        self._consumed_tickets: set[str] = set()

    def list_tool_names(self) -> list[str]:
        return list(self._tools.keys())

    def issue_authorization_ticket(self, request_id: str, tool_name: str, decision: str) -> str:
        if decision != "ALLOW":
            raise ToolAuthorizationError(f"Cannot issue execution ticket for decision={decision}")
        settings = get_settings()
        exp = int(time.time()) + 120
        msg = f"{request_id}:{tool_name}:{decision}:{exp}"
        sig = hmac.new(settings.SECRET_KEY.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{msg}:{sig}"

    def _verify_ticket(self, ticket: str, request_id: str, tool_name: str) -> None:
        if not ticket or ticket in self._consumed_tickets:
            raise ToolAuthorizationError("Missing or replayed firewall authorization ticket")
        parts = ticket.split(":")
        if len(parts) != 5:
            raise ToolAuthorizationError("Malformed firewall authorization ticket")
        t_req, t_tool, t_dec, t_exp, t_sig = parts
        if t_req != request_id or t_tool != tool_name or t_dec != "ALLOW":
            raise ToolAuthorizationError("Ticket does not match intercepted action or ALLOW decision")
        if int(time.time()) > int(t_exp):
            raise ToolAuthorizationError("Firewall authorization ticket expired")
        settings = get_settings()
        msg = f"{t_req}:{t_tool}:{t_dec}:{t_exp}"
        expected = hmac.new(settings.SECRET_KEY.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(t_sig, expected):
            raise ToolAuthorizationError("Invalid firewall authorization signature")
        self._consumed_tickets.add(ticket)

    def execute_authorized(
        self,
        request_id: str,
        tool_name: str,
        parameters: Dict[str, Any],
        authorization_ticket: str,
    ) -> Dict[str, Any]:
        self._verify_ticket(authorization_ticket, request_id, tool_name)
        fn = self._tools.get(tool_name)
        if not fn:
            return {"tool": tool_name, "status": "UNREGISTERED_TOOL_SIMULATED", "parameters": parameters}
        # Only pass accepted kwargs safely
        import inspect

        sig = inspect.signature(fn)
        valid_kwargs = {k: v for k, v in parameters.items() if k in sig.parameters}
        return fn(**valid_kwargs)


execution_registry = ExecutionRegistry()
