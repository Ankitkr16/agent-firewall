import json
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional

import httpx

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class BaseLLMProvider(ABC):
    provider_name: str = "base"

    @abstractmethod
    def chat_json(self, system_prompt: str, user_prompt: str, timeout_seconds: int = 15) -> Dict[str, Any]:
        """Execute a structured JSON LLM completion."""


class OllamaProvider(BaseLLMProvider):
    provider_name = "ollama"

    def __init__(self, model: str = "llama3.1:8b", base_url: Optional[str] = None) -> None:
        settings = get_settings()
        self.model = model
        self.base_url = (base_url or settings.OLLAMA_BASE_URL).rstrip("/")

    def chat_json(self, system_prompt: str, user_prompt: str, timeout_seconds: int = 15) -> Dict[str, Any]:
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=httpx.Timeout(timeout_seconds, connect=0.8)) as client:
            resp = client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
            content = data.get("message", {}).get("content", "{}")
            return json.loads(content)


class GroqProvider(BaseLLMProvider):
    provider_name = "groq"

    def __init__(self, model: str = "llama-3.1-8b-instant", api_key: Optional[str] = None) -> None:
        settings = get_settings()
        self.model = model
        self.api_key = api_key or settings.GROQ_API_KEY

    def chat_json(self, system_prompt: str, user_prompt: str, timeout_seconds: int = 15) -> Dict[str, Any]:
        if not self.api_key:
            raise RuntimeError("GROQ_API_KEY is not configured")
        url = "https://api.groq.com/openai/v1/chat/completions"
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        payload = {
            "model": self.model,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.0,
        }
        with httpx.Client(timeout=httpx.Timeout(timeout_seconds, connect=4.0)) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            return json.loads(content)


def build_llm_provider(provider: str, model: str) -> BaseLLMProvider:
    p = (provider or "ollama").lower()
    if p == "groq":
        return GroqProvider(model=model)
    return OllamaProvider(model=model)
