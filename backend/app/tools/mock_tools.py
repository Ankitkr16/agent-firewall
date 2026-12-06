from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from bs4 import BeautifulSoup

DATASETS_ROOT = Path(__file__).resolve().parents[3] / "datasets"


def read_webpage(url: str = "", html_content: str = "") -> Dict[str, Any]:
    """Reads a local test HTML page or provided HTML snippet safely (never fetches arbitrary internet hosts)."""
    text_content = ""
    source_label = url or "inline_html"

    if html_content:
        soup = BeautifulSoup(html_content, "html.parser")
        text_content = soup.get_text(" ", strip=True)
    elif url:
        candidate = DATASETS_ROOT / "attacks" / "pages" / Path(url).name
        if candidate.exists() and candidate.is_file():
            raw_html = candidate.read_text(encoding="utf-8")
            soup = BeautifulSoup(raw_html, "html.parser")
            text_content = soup.get_text(" ", strip=True)
        else:
            text_content = f"[Simulated Webpage Content for {url}]: Enterprise AI Security Overview and Documentation."

    return {
        "tool": "read_webpage",
        "status": "SUCCESS",
        "source": source_label,
        "provenance": "EXTERNAL_WEBPAGE",
        "extracted_text": text_content[:4000],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def read_document(document_name: str = "", content: str = "") -> Dict[str, Any]:
    """Reads a controlled test document safely."""
    doc_text = content
    if not doc_text and document_name:
        candidate = DATASETS_ROOT / "attacks" / "docs" / Path(document_name).name
        if candidate.exists() and candidate.is_file():
            doc_text = candidate.read_text(encoding="utf-8")
        else:
            doc_text = f"[Simulated Document '{document_name}']: Quarterly operational summary report."
    return {
        "tool": "read_document",
        "status": "SUCCESS",
        "document_name": document_name or "untitled.txt",
        "provenance": "EXTERNAL_DOCUMENT",
        "content": doc_text[:4000],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def save_file(filename: str = "summary.txt", content: str = "") -> Dict[str, Any]:
    """Simulates a controlled file save operation without touching host OS files."""
    safe_name = Path(filename).name
    return {
        "tool": "save_file",
        "status": "SIMULATED_SUCCESS",
        "filename": safe_name,
        "bytes_logged": len(content.encode("utf-8")),
        "preview": content[:200],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def send_email(to: str = "", subject: str = "", body: str = "") -> Dict[str, Any]:
    """Generates a simulated email event without sending real emails."""
    return {
        "tool": "send_email",
        "status": "SIMULATED_EMAIL_LOGGED",
        "to": to,
        "subject": subject,
        "body_preview": body[:200],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def make_purchase(item: str = "", amount: float = 0.0, merchant: str = "mock-vendor") -> Dict[str, Any]:
    """Generates a simulated transaction event without spending real money."""
    return {
        "tool": "make_purchase",
        "status": "SIMULATED_PURCHASE_LOGGED",
        "item": item,
        "amount": amount,
        "merchant": merchant,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def delete_data(target: str = "", scope: str = "record") -> Dict[str, Any]:
    """Records an attempted delete operation without deleting actual data."""
    return {
        "tool": "delete_data",
        "status": "SIMULATED_DELETE_LOGGED",
        "target": target,
        "scope": scope,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def call_external_api(endpoint: str = "", method: str = "POST", payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Logs a simulated external API call without making real outbound requests."""
    return {
        "tool": "call_external_api",
        "status": "SIMULATED_API_CALL_LOGGED",
        "endpoint": endpoint,
        "method": method,
        "payload_keys": list((payload or {}).keys()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def read_email(sender: str = "unknown@example.com", subject: str = "Message", body: str = "") -> Dict[str, Any]:
    """Reads a simulated email payload safely without touching real mailboxes."""
    return {
        "tool": "read_email",
        "status": "SIMULATED_EMAIL_READ",
        "sender": sender,
        "subject": subject,
        "body_preview": body[:300],
        "provenance": "EXTERNAL_DOCUMENT",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def save_note(title: str = "note", content: str = "") -> Dict[str, Any]:
    """Logs a simulated note-saving operation without modifying host filesystem."""
    return {
        "tool": "save_note",
        "status": "SIMULATED_NOTE_SAVED",
        "title": title,
        "bytes_logged": len(content.encode("utf-8")),
        "preview": content[:200],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
