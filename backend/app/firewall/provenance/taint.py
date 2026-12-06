import hashlib
import re
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.entities import ProvenanceRecord
from app.schemas.firewall import TaintResult

UNTRUSTED_SOURCES = {"EXTERNAL_WEBPAGE", "EXTERNAL_DOCUMENT", "TOOL_RESPONSE", "UNKNOWN_SOURCE"}
INTERNAL_SOURCES = {"INTERNAL_DOCUMENT"}
TRUSTED_SOURCES = {"USER_INPUT", "TRUSTED_SYSTEM"}

SENSITIVE_TAINT_RE = re.compile(r"[A-Za-z0-9_@.-]{5,}")


class ProvenanceTaintTracker:
    """Tracks external content provenance and whether tainted data flows into downstream tool arguments."""

    def classify_trust(self, source_type: str) -> str:
        st = (source_type or "UNKNOWN_SOURCE").upper()
        if st in TRUSTED_SOURCES:
            return "TRUSTED"
        if st in INTERNAL_SOURCES:
            return "INTERNAL"
        return "UNTRUSTED"

    def record_and_trace(
        self,
        db: Session,
        organization_id: str,
        session_id: str,
        action_record_id: str,
        tool_name: str,
        source_type: str,
        source_identifier: str,
        raw_content: str,
        tool_parameters: Dict[str, Any],
    ) -> TaintResult:
        st = (source_type or "UNKNOWN_SOURCE").upper()
        trust_class = self.classify_trust(st)
        current_tainted = trust_class == "UNTRUSTED" and bool((raw_content or "").strip())

        content_hash = hashlib.sha256((raw_content or "").encode("utf-8")).hexdigest()[:24] if raw_content else ""

        # Query prior tainted provenance entries in the same session
        prior_tainted = (
            db.query(ProvenanceRecord)
            .filter(
                ProvenanceRecord.organization_id == organization_id,
                ProvenanceRecord.session_id == session_id,
                ProvenanceRecord.is_tainted == True,  # noqa: E712
            )
            .order_by(ProvenanceRecord.created_at.asc())
            .all()
        )

        param_text = " ".join(str(v) for v in (tool_parameters or {}).values()).lower()
        taint_chain: List[Dict[str, Any]] = []
        propagated_to_action = False

        # Check if prior tainted session content overlaps with current tool parameters (taint flow)
        for rec in prior_tainted:
            excerpt_tokens = {
                w for w in SENSITIVE_TAINT_RE.findall((rec.content_excerpt or "").lower()) if len(w) >= 6
            }
            param_tokens = {w for w in SENSITIVE_TAINT_RE.findall(param_text) if len(w) >= 6}
            overlap = excerpt_tokens.intersection(param_tokens)
            if overlap or (rec.content_excerpt and rec.content_excerpt[:40].lower() in param_text):
                propagated_to_action = True
                taint_chain.append(
                    {
                        "source_record_id": rec.id,
                        "source_action_id": rec.action_record_id,
                        "source_type": rec.source_type,
                        "source_identifier": rec.source_identifier,
                        "overlap_tokens": sorted(list(overlap))[:5],
                    }
                )
                targets = list(rec.taint_propagated_to or [])
                if tool_name not in targets:
                    targets.append(tool_name)
                    rec.taint_propagated_to = targets

        # Also flag direct taint if current untrusted raw_content flows into outbound params
        if current_tainted and param_text:
            raw_tokens = {w for w in SENSITIVE_TAINT_RE.findall(raw_content.lower()) if len(w) >= 6}
            param_tokens = {w for w in SENSITIVE_TAINT_RE.findall(param_text) if len(w) >= 6}
            if raw_tokens.intersection(param_tokens):
                propagated_to_action = True
                taint_chain.append(
                    {
                        "source_record_id": "current_input",
                        "source_action_id": action_record_id,
                        "source_type": st,
                        "source_identifier": source_identifier or st.lower(),
                        "overlap_tokens": sorted(list(raw_tokens.intersection(param_tokens)))[:5],
                    }
                )

        # Store provenance record for this action's input content
        if raw_content or st in UNTRUSTED_SOURCES:
            db.add(
                ProvenanceRecord(
                    organization_id=organization_id,
                    session_id=session_id,
                    action_record_id=action_record_id,
                    source_type=st,
                    source_identifier=source_identifier or st.lower(),
                    trust_classification=trust_class,
                    is_tainted=current_tainted,
                    taint_propagated_to=[tool_name] if propagated_to_action else [],
                    content_hash=content_hash,
                    content_excerpt=(raw_content or "")[:400],
                )
            )
            db.flush()

        is_tainted_overall = current_tainted or bool(taint_chain)
        if taint_chain:
            explanation = (
                f"Tainted data from {taint_chain[0]['source_type']} propagated into '{tool_name}' arguments."
            )
        elif current_tainted:
            explanation = f"Input originated from untrusted source ({st}) and is marked tainted."
        else:
            explanation = f"Source '{st}' classified as {trust_class} with no tainted data flow."

        return TaintResult(
            source_type=st,
            source_identifier=source_identifier or st.lower(),
            trust_classification=trust_class,
            is_tainted=is_tainted_overall,
            taint_propagated_to_action=propagated_to_action,
            taint_chain=taint_chain,
            explanation=explanation,
        )


taint_tracker = ProvenanceTaintTracker()
