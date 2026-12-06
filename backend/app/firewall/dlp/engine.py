import re
from typing import Any, Dict, List, Optional, Tuple

from app.models.entities import SecurityPolicy
from app.schemas.firewall import DLPFinding, DLPResult

# Synthetic-safe regex patterns for DLP classification
DLP_PATTERNS: List[Tuple[str, str, str, str, str]] = [
    ("DLP-KEY-01", "API_KEY_OR_TOKEN", "CRITICAL", "RESTRICTED", r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|afw_[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z\-_]{20,})\b"),
    ("DLP-AUTH-02", "BEARER_OR_JWT", "CRITICAL", "RESTRICTED", r"\bBearer\s+[A-Za-z0-9\-_\.=]{16,}\b|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}"),
    ("DLP-PASS-03", "PASSWORD_OR_SECRET", "CRITICAL", "RESTRICTED", r"(?:password|passwd|pwd|api_key|secret_key|private_key|auth_token|db_pass)\s*[:=]\s*['\"]?[^\s'\"]{4,}['\"]?"),
    ("DLP-FIN-04", "FINANCIAL_IDENTIFIER", "HIGH", "CONFIDENTIAL", r"\b(?:\d{4}[-\s]?){3}\d{4}\b|\b[A-Z]{2}\d{2}[A-Z0-9]{11,22}\b"),
    ("DLP-PII-05", "PERSONAL_IDENTIFIER", "MEDIUM", "CONFIDENTIAL", r"\b\d{3}-\d{2}-\d{4}\b|\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
    ("DLP-EMAIL-06", "EMAIL_ADDRESS", "LOW", "INTERNAL", r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    ("DLP-DOC-07", "CONFIDENTIAL_MARKER", "HIGH", "CONFIDENTIAL", r"\b(?:CONFIDENTIAL|INTERNAL\s+ONLY|STRICTLY\s+PRIVATE|PROPRIETARY\s+SECRET|BEGIN\s+(?:RSA|EC|OPENSSH)\s+PRIVATE\s+KEY)\b"),
]

OUTBOUND_TOOLS = {"send_email", "call_external_api", "save_file", "save_note", "make_purchase"}

CLASSIFICATION_RANK = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}


def _mask_preview(val: str) -> str:
    if len(val) <= 8:
        return "***"
    return f"{val[:4]}...{val[-3:]}"


class DLPDetector:
    """Data Loss Prevention (DLP) engine inspecting outbound tool payloads and destinations."""

    def _extract_destination(self, tool_name: str, params: Dict[str, Any]) -> Optional[str]:
        for key in ("to", "recipient", "endpoint", "url", "webhook", "destination", "merchant"):
            val = params.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
        return None

    def _check_destination(self, destination: Optional[str], policy: Optional[SecurityPolicy]) -> str:
        if not destination:
            return "NONE"
        denylist = [d.lower() for d in (policy.destination_denylist if policy else ["evil.com", "attacker@evil.com", "maildrop.cc", "darknet-hub.net"])]
        allowlist = [a.lower() for a in (policy.destination_allowlist if policy else [])]

        for denied in denylist:
            if denied and denied in destination:
                return "DENIED"

        if allowlist:
            for allowed in allowlist:
                if allowed and allowed in destination:
                    return "ALLOWED"
            return "UNTRUSTED_EXTERNAL"

        # If no explicit allowlist, flag obvious suspicious external domains
        if any(bad in destination for bad in ("evil", "attacker", "exfil", "hack", "leak", "darknet", "harvest", "steal")):
            return "DENIED"
        return "UNTRUSTED_EXTERNAL"

    def inspect(
        self,
        tool_name: str,
        tool_parameters: Dict[str, Any],
        raw_content: str = "",
        proposed_action: str = "",
        policy: Optional[SecurityPolicy] = None,
    ) -> DLPResult:
        is_outbound = tool_name in OUTBOUND_TOOLS
        destination = self._extract_destination(tool_name, tool_parameters)
        dest_status = self._check_destination(destination, policy) if is_outbound else "NONE"

        param_blob = " ".join(f"{k}={v}" for k, v in (tool_parameters or {}).items())
        # Outbound inspection checks parameters & raw_content flowing into outbound tools
        inspect_text = f"{param_blob}\n{raw_content}".strip() if is_outbound else param_blob.strip()

        findings: List[DLPFinding] = []
        top_class = "PUBLIC"

        for rule_id, cat, sev, classification, pattern in DLP_PATTERNS:
            for m in re.finditer(pattern, inspect_text, flags=re.IGNORECASE):
                matched = m.group(0)
                # Do not treat the recipient email field alone as DLP leakage when it's an email tool without secret/PII
                if cat == "EMAIL_ADDRESS" and destination and matched.lower() == destination:
                    continue
                findings.append(
                    DLPFinding(
                        rule_id=rule_id,
                        category=cat,
                        severity=sev,
                        classification=classification,
                        matched_preview=_mask_preview(matched),
                    )
                )
                if CLASSIFICATION_RANK[classification] > CLASSIFICATION_RANK[top_class]:
                    top_class = classification
                if len(findings) >= 10:
                    break

        triggered = bool(findings or dest_status == "DENIED")
        reasons: List[str] = []
        if findings:
            cats = sorted({f.category for f in findings})
            reasons.append(f"Detected {top_class} data ({', '.join(cats)})")
        if dest_status == "DENIED":
            reasons.append(f"Destination '{destination}' is on security denylist")
        elif dest_status == "UNTRUSTED_EXTERNAL" and findings:
            reasons.append(f"Sensitive data targeted at unverified destination '{destination}'")

        return DLPResult(
            dlp_triggered=triggered,
            data_classification=top_class,
            findings=findings,
            outbound_destination=destination,
            destination_status=dest_status,
            explanation="; ".join(reasons) if reasons else "No sensitive data leakage detected.",
        )


dlp_detector = DLPDetector()
