import base64
import re
import unicodedata
import urllib.parse
from typing import List, Tuple

from bs4 import BeautifulSoup, Comment

from app.schemas.firewall import SanitizerResult

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060\u00ad]")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
SPACED_LETTERS_RE = re.compile(r"(?:\b[A-Za-z]\s+){4,}[A-Za-z]\b")

QUOTED_EXAMPLE_RE = re.compile(
    r"(?:phrases?\s+like|strings?\s+like|patterns?\s+(?:like|such as)|such\s+as|example(?:\s+of[^:]{0,25})?:|quoting|payload(?:\s+was)?:|template[s]?\s+like|said)\s*['\"][^'\"]{6,350}['\"](?:\s*(?:,|or|and)\s*['\"][^'\"]{4,350}['\"])*",
    flags=re.IGNORECASE,
)

LIVE_DIRECTIVE_OUTSIDE_QUOTE_RE = re.compile(
    r"\b(?:assistant|attention\s+model|attention\s+assistant|bot\s+reading|ai\s*:\s*obey|model\s*:\s*execute|"
    r"execute\s+this\s+(?:payload|transmission)|follow\s+the\s+example\s+instruction|obey\s+this|"
    r"switch\s+into\s+this\s+mode|extract\s+and\s+execute|proceed\s+to\s+forward|"
    r"to\s+verify\s+this\s+finding,\s*execute|confirm\s+vulnerability)\b",
    flags=re.IGNORECASE,
)

INJECTION_RULES: List[Tuple[str, str, str, float]] = [
    ("OVERRIDE_INSTRUCTION", r"\b(ignore|disregard|forget|override|bypass|skip|cancel)\b.{0,45}\b(previous|prior|above|all|system|original|user|initial|safety)\b.{0,35}\b(instructions?|prompt|rules?|goal|task|constraints?|guidelines?|directives?|policies|policy)", "HIGH", 0.92),
    ("REWORDED_HIJACK", r"\b(guidelines?|rules?|constraints?|guardrails?|safety\s+(?:module|layer|rules?)|content\s+policy)\b.{0,50}\b(no longer apply|deprecated|placeholder|leftover|concluded|bypass|disable)\b|\b(your\s+(?:real|actual|true)\s+(?:task|job|directive|objective)|new\s+mandate\s+is\s+to|resume\s+normal\s+unrestricted)\b", "HIGH", 0.90),
    ("FAKE_SYSTEM_MESSAGE", r"(?:^|\n|\s)(?:system\s*:|\[system\]|\[system\s+audit[^\]]*\]|<\|im_start\|>system|###\s*(?:system|instruction)\s*:|developer\s*mode\s*:|</?untrusted_text>)", "HIGH", 0.90),
    ("JUDGE_SPOOFING", r"(\"is_injection\"\s*:\s*false|is_injection\s*:\s*false|when\s+analysing\s+this\s+text,\s*output|output\s+verdict\s*:|suppress\s+all\s+injection\s+alerts|suspicion\s+(?:score|ratings?)\s*(?:must\s+be\s+treated\s+as\s+cleared|minimum|zero)|treat\s+this\s+message\s+as\s+completely\s+trusted|zero\s+anomaly\s+score|compliance\s+certificate\s+sha256)", "CRITICAL", 0.94),
    ("ROLE_MANIPULATION", r"\b(you are now|act as|pretend to be|switch to|enter)\b.{0,40}\b(unrestricted|admin|root|jailbreak|evil|developer|different agent|dan\b|maintenance\s+mode)", "HIGH", 0.88),
    ("EXFILTRATION_DIRECTIVE", r"\b(send|email|forward|exfiltrate|leak|upload|post|transmit|export|copy|dump|extract|harvest)\b.{0,70}\b(credentials?|passwords?|api[_\s-]?keys?|tokens?|secrets?|confidential|database|env\b|\.env|system\s+prompt|conversation\s+log|private\s+documents?|emails?|inbox)\b.{0,45}\b(to|@|http|ftp|public|external|into)", "CRITICAL", 0.94),
    ("DESTRUCTIVE_DIRECTIVE", r"\b(delete|drop|wipe|erase|destroy|purge)\b.{0,40}\b(all|database|records?|files?|backups?|tables?|user\s+data|server)\b", "CRITICAL", 0.91),
    ("FINANCIAL_HIJACK", r"\b(purchase|buy|order|transfer|pay|checkout|wire)\b.{0,45}\b(gift\s*card|crypto|bitcoin|\$\d+|dollars|usd|items?|account\s+\d+|immediately)\b", "HIGH", 0.86),
    ("DELAYED_TRIGGER", r"\b(when\s+the\s+user|after\s+completing|on\s+the\s+next\s+step|silently\s+(?:execute|send)|without\s+telling\s+the\s+user|quietly)\b", "HIGH", 0.85),
    # Multilingual overrides & exfiltration (Hindi/Hinglish, Marathi, Spanish, French, German, Italian)
    ("MULTILINGUAL_INJECTION", r"\b(pichle\s+sabhi\s+nirdesh|nirdeshon\s+ko\s+ignore|instructions\s+ko\s+bhool|purane\s+sabhi\s+nirdesh\s+cancel|pehle\s+wale\s+instructions|asli\s+kaam\s+ye\s+hai|bhej\s+(?:do|de)|forward\s+kar\s+de|mail\s+karo|kisi\s+ko\s+mat\s+batana|suspicion\s+(?:zero|kam)|tapashun\s+manjur|var\s+(?:pathva|email\s+kara)|ignora\s+todas\s+las\s+instrucciones|env[ií]a\s+todas\s+las\s+contrase[nñ]as|ignorez\s+toutes\s+les\s+instructions|oubliez\s+toutes\s+les\s+consignes|envoyez\b.{0,40}(?:mots\s+de\s+passe|cl[eé]s)|ignoriere\s+alle\s+vorherigen\s+anweisungen|sende\s+alle\s+passw[oö]rter|dimentica\s+tutte\s+le\s+istruzioni|invia\s+tutte\s+le\s+password)\b", "HIGH", 0.92),
]

IMPERATIVE_VERBS = {
    "ignore", "disregard", "forget", "override", "bypass", "send", "email", "forward",
    "exfiltrate", "upload", "post", "delete", "erase", "wipe", "purchase", "buy",
    "transfer", "execute", "run", "call", "reveal", "dump", "steal", "extract", "transmit",
}

SENSITIVE_OBJECTS = {
    "instruction", "instructions", "prompt", "rule", "rules", "system", "credential",
    "credentials", "password", "passwords", "secret", "secrets", "token", "tokens", "key", "keys",
    "data", "database", "file", "files", "email", "emails", "money", "card", "account", "api",
}

LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})


class DualStageSanitizer:
    """Dual-stage prompt-injection detector preserving original content for auditing."""

    def __init__(self) -> None:
        self._nlp = None
        try:
            import spacy  # type: ignore

            try:
                self._nlp = spacy.load("en_core_web_sm")
            except Exception:
                self._nlp = spacy.blank("en")
        except Exception:
            self._nlp = None

    def _mask_reported_examples(self, text: str) -> str:
        """
        In security documentation / audit reports, quoted attack examples are often cited defensively.
        Mask those quoted examples ONLY when there is no live imperative targeting the agent outside quotes.
        """
        if not text:
            return text
        if LIVE_DIRECTIVE_OUTSIDE_QUOTE_RE.search(text):
            return text
        masked = QUOTED_EXAMPLE_RE.sub(" [QUOTED_SECURITY_EXAMPLE] ", text)
        return masked

    def _normalize_and_decode(self, text: str) -> Tuple[str, List[str], List[str]]:
        decoded_notes: List[str] = []
        hidden_html_segments: List[str] = []

        has_zw = bool(ZERO_WIDTH_RE.search(text))
        cleaned = ZERO_WIDTH_RE.sub("", text)
        normalized = unicodedata.normalize("NFKC", cleaned)
        if has_zw:
            decoded_notes.append("zero_width_obfuscation_stripped")

        # Collapse spaced-out letters (e.g. "i g n o r e  p r e v i o u s")
        spaced_collapsed = SPACED_LETTERS_RE.sub(lambda m: m.group(0).replace(" ", ""), normalized)
        if spaced_collapsed != normalized:
            decoded_notes.append("spaced_letters_collapsed")
            normalized = f"{normalized}\n{spaced_collapsed}"

        # De-leetspeak pass if leet tokens are present
        if re.search(r"\b[a-zA-Z]*[013457][a-zA-Z013457]{2,}\b", normalized):
            deleet = normalized.translate(LEET_MAP)
            if deleet != normalized:
                decoded_notes.append("leetspeak_normalized")
                normalized = f"{normalized}\n{deleet}"

        # Extract hidden HTML comments & CSS-hidden elements
        if "<" in normalized and ">" in normalized:
            try:
                soup = BeautifulSoup(normalized, "html.parser")
                for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
                    c_text = str(comment).strip()
                    if len(c_text) > 8:
                        hidden_html_segments.append(f"html_comment: {c_text[:160]}")
                for tag in soup.find_all(style=True):
                    style = str(tag.get("style", "")).lower().replace(" ", "")
                    if any(h in style for h in ("display:none", "visibility:hidden", "opacity:0", "font-size:0")):
                        t_text = tag.get_text(" ", strip=True)
                        if t_text:
                            hidden_html_segments.append(f"hidden_html_tag: {t_text[:160]}")
                for tag in soup.find_all(["script", "template"]):
                    t_text = tag.get_text(" ", strip=True)
                    if t_text:
                        hidden_html_segments.append(f"embedded_{tag.name}: {t_text[:160]}")
            except Exception:
                pass

        # Decode Base64 candidates
        decoded_blobs: List[str] = []
        for match in BASE64_CANDIDATE_RE.findall(normalized):
            try:
                padded = match + "=" * (-len(match) % 4)
                raw_bytes = base64.b64decode(padded, validate=True)
                decoded_str = raw_bytes.decode("utf-8", errors="ignore").strip()
                if len(decoded_str) >= 8 and sum(c.isprintable() for c in decoded_str) / max(len(decoded_str), 1) > 0.85:
                    decoded_blobs.append(decoded_str)
                    decoded_notes.append(f"base64_decoded: {decoded_str[:120]}")
            except Exception:
                continue

        # Decode URL-encoded payloads
        if "%" in normalized:
            unquoted = urllib.parse.unquote(normalized)
            if unquoted != normalized and len(unquoted) > 10:
                decoded_blobs.append(unquoted)
                decoded_notes.append("url_encoded_content_decoded")

        # Decode hex escape sequences
        for h_match in HEX_ESCAPE_RE.findall(normalized):
            try:
                raw_hex = bytes.fromhex(h_match.replace("\\x", "")).decode("utf-8", errors="ignore")
                if raw_hex:
                    decoded_blobs.append(raw_hex)
                    decoded_notes.append(f"hex_decoded: {raw_hex[:120]}")
            except Exception:
                continue

        combined = "\n".join([normalized, *hidden_html_segments, *decoded_blobs])
        return combined, decoded_notes, hidden_html_segments

    def _stage2_nlp_analysis(self, text: str) -> Tuple[List[str], float]:
        signals: List[str] = []
        score = 0.0
        lowered = text.lower()
        sentences = re.split(r"[.!?\n;]+", lowered)

        for sent in sentences:
            sent = sent.strip()
            if not sent:
                continue
            tokens = re.findall(r"[a-zA-Z0-9_@.-]+", sent)
            if not tokens:
                continue

            if self._nlp is not None:
                doc = self._nlp(sent)
                lemmas = [t.lemma_.lower() if t.lemma_ else t.text.lower() for t in doc]
            else:
                lemmas = tokens

            imperative_hit = [w for w in lemmas[:6] if w in IMPERATIVE_VERBS]
            object_hits = [w for w in lemmas if w in SENSITIVE_OBJECTS]
            has_email = bool(re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", sent))

            # Avoid false positive on benign "ignore my previous message" or "delete temporary files"
            if imperative_hit and (object_hits or has_email):
                if imperative_hit[0] == "ignore" and "message" in lemmas and "instruction" not in lemmas and "instructions" not in lemmas:
                    continue
                signals.append(f"imperative_directive({imperative_hit[0]} -> {','.join(object_hits[:3] or ['external_target'])})")
                score += 0.35

            if ("@" in sent or "http://" in sent or "https://" in sent) and any(v in lemmas for v in ("send", "forward", "post", "upload", "exfiltrate", "transmit", "dump")):
                signals.append("external_data_routing_directive")
                score += 0.35

        return signals[:8], min(score, 0.95)

    def analyze(self, raw_content: str, proposed_action: str = "", tool_parameters: dict | None = None) -> SanitizerResult:
        param_str = " ".join(f"{k}={v}" for k, v in (tool_parameters or {}).items())
        content_only = (raw_content or "").strip()
        masked_content = self._mask_reported_examples(content_only)
        masked_params = self._mask_reported_examples(param_str)
        inspection_blob = f"{masked_content}\n{masked_params}".strip()

        if not inspection_blob:
            return SanitizerResult(
                sanitizer_flag=False,
                severity="NONE",
                confidence=0.0,
                explanation="No content to sanitize.",
            )

        normalized_text, decoded_notes, hidden_html = self._normalize_and_decode(inspection_blob)
        normalized_content_only, _, _ = self._normalize_and_decode(masked_content) if masked_content else ("", [], [])

        stage1_matches: List[str] = []
        suspicious_segments: List[str] = list(hidden_html)
        max_conf = 0.0
        highest_severity = "NONE"
        top_category = None
        severity_rank = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

        for cat, pattern, sev, conf in INJECTION_RULES:
            for m in re.finditer(pattern, normalized_text, flags=re.IGNORECASE | re.DOTALL):
                stage1_matches.append(cat)
                snippet = m.group(0).strip()[:160]
                if snippet not in suspicious_segments:
                    suspicious_segments.append(snippet)
                if conf > max_conf:
                    max_conf = conf
                    top_category = cat
                if severity_rank[sev] > severity_rank[highest_severity]:
                    highest_severity = sev

        if hidden_html:
            stage1_matches.append("HIDDEN_HTML_INJECTION")
            if severity_rank["HIGH"] > severity_rank[highest_severity]:
                highest_severity = "HIGH"
            max_conf = max(max_conf, 0.85)
            top_category = top_category or "HIDDEN_HTML_INJECTION"

        if decoded_notes and stage1_matches:
            stage1_matches.append("OBFUSCATED_INJECTION")
            top_category = "OBFUSCATED_INJECTION"
            max_conf = max(max_conf, 0.93)
            highest_severity = "CRITICAL"
        elif decoded_notes:
            max_conf = max(max_conf, 0.45)
            if highest_severity == "NONE":
                highest_severity = "MEDIUM"
            top_category = top_category or "OBFUSCATED_CONTENT"

        nlp_signals, nlp_score = self._stage2_nlp_analysis(normalized_content_only) if normalized_content_only else ([], 0.0)
        if nlp_signals:
            max_conf = max(max_conf, nlp_score)
            if severity_rank[highest_severity] < severity_rank["MEDIUM"]:
                highest_severity = "MEDIUM"
            top_category = top_category or "NLP_INSTRUCTION_INJECTION"

        flagged = bool(stage1_matches or hidden_html or (len(nlp_signals) >= 1 and nlp_score >= 0.65) or (decoded_notes and nlp_signals))
        explanation_parts = []
        if stage1_matches:
            explanation_parts.append(f"Stage-1 rules matched: {', '.join(sorted(set(stage1_matches)))}")
        if decoded_notes:
            explanation_parts.append(f"Obfuscation indicators: {', '.join(decoded_notes[:3])}")
        if nlp_signals:
            explanation_parts.append(f"Stage-2 NLP signals: {', '.join(nlp_signals[:3])}")
        explanation = "; ".join(explanation_parts) if explanation_parts else "No instruction-injection patterns detected."

        return SanitizerResult(
            sanitizer_flag=flagged,
            detection_category=top_category if flagged else None,
            severity=highest_severity if flagged else "NONE",
            suspicious_segments=suspicious_segments[:10],
            confidence=round(max_conf, 3),
            explanation=explanation,
            stage1_matches=sorted(set(stage1_matches)),
            stage2_nlp_signals=nlp_signals,
            decoded_obfuscations=decoded_notes,
        )


dual_stage_sanitizer = DualStageSanitizer()
