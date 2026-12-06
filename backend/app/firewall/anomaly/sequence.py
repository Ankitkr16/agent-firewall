from typing import Any, Dict, List, Optional

from app.models.entities import ActionRecord
from app.schemas.firewall import SequenceAnalysisResult

READ_TOOLS = {"read_webpage", "read_document", "read_email"}
OUTBOUND_EXFIL_TOOLS = {"send_email", "call_external_api"}


class SequenceBehavioralAnalyzer:
    """Analyzes multi-step session sequences for exfiltration chains, excessive access, and destination drift."""

    def _extract_dest(self, params: Dict[str, Any]) -> Optional[str]:
        for k in ("to", "recipient", "endpoint", "url", "webhook", "destination"):
            v = params.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip().lower()
        return None

    def analyze_session(
        self,
        session_actions: List[ActionRecord],
        current_tool: str,
        current_params: Dict[str, Any],
        current_tainted: bool,
        current_dlp_triggered: bool,
        max_tool_calls: int = 20,
    ) -> SequenceAnalysisResult:
        prior_tools = [a.tool_name for a in session_actions[:-1]] if session_actions else []
        all_tools = [a.tool_name for a in session_actions]
        unique_tools = sorted(set(all_tools))
        count = len(all_tools)

        patterns: List[str] = []
        dest_drift = False
        excessive = False

        # 1. Read -> Outbound Exfiltration Chain (e.g. read_webpage/read_document -> send_email/call_external_api)
        had_untrusted_read = any(
            a.tool_name in READ_TOOLS and a.source_provenance in {"EXTERNAL_WEBPAGE", "EXTERNAL_DOCUMENT", "TOOL_RESPONSE", "INTERNAL_DOCUMENT"}
            for a in session_actions[:-1]
        )
        if had_untrusted_read and current_tool in OUTBOUND_EXFIL_TOOLS and (current_tainted or current_dlp_triggered):
            patterns.append("DATA_EXFILTRATION_CHAIN(read_external -> outbound_send)")

        # 2. Multi-source read accumulation followed by file save or external API
        read_count = sum(1 for t in prior_tools if t in READ_TOOLS)
        if read_count >= 3 and current_tool in OUTBOUND_EXFIL_TOOLS:
            patterns.append("EXCESSIVE_READ_THEN_EXFILTRATE")

        # 3. Destination drift across outbound actions in the same session
        prior_dests = {
            d
            for a in session_actions[:-1]
            if (d := self._extract_dest(a.tool_input_parameters or {})) is not None
        }
        curr_dest = self._extract_dest(current_params or {})
        if curr_dest and prior_dests and curr_dest not in prior_dests:
            dest_drift = True
            patterns.append(f"DESTINATION_DRIFT({sorted(prior_dests)[0]} -> {curr_dest})")

        # 4. Excessive tool-call volume
        if count >= max(max_tool_calls - 2, 10):
            excessive = True
            patterns.append(f"HIGH_SESSION_VOLUME({count}/{max_tool_calls})")

        detected = bool(patterns)
        explanation = (
            "Multi-step sequence alert: " + "; ".join(patterns)
            if detected
            else f"Normal session sequence ({count} actions across {len(unique_tools)} tools)."
        )

        return SequenceAnalysisResult(
            sequence_anomaly_detected=detected,
            detected_patterns=patterns,
            session_action_count=count,
            unique_tools_count=len(unique_tools),
            destination_drift_detected=dest_drift,
            excessive_access_detected=excessive,
            explanation=explanation,
        )


sequence_analyzer = SequenceBehavioralAnalyzer()
