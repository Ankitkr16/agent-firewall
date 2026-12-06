from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "Agent Firewall"
    APP_ENV: str = "development"
    DEBUG: bool = True

    SECRET_KEY: str = "dev-agent-firewall-secret-key-change-in-production-32bytes"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    RESET_TOKEN_EXPIRE_MINUTES: int = 15

    DATABASE_URL: str = "sqlite:///./agent_firewall.db"
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20

    REDIS_URL: str = "redis://localhost:6379/0"
    RATE_LIMIT_PER_MINUTE: int = 120

    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000"
    MAX_REQUEST_SIZE_BYTES: int = 2 * 1024 * 1024

    PRIMARY_LLM_PROVIDER: str = "ollama"
    PRIMARY_LLM_MODEL: str = "llama3.1:8b"
    OLLAMA_BASE_URL: str = "http://localhost:11434"

    VERIFIER_LLM_PROVIDER: str = "ollama"
    VERIFIER_LLM_MODEL: str = "mistral:7b"
    LLM_TIMEOUT_SECONDS: int = 15

    GROQ_API_KEY: str = ""

    VECTOR_STORE_BACKEND: str = "chromadb"
    CHROMA_PERSIST_DIR: str = "./chroma_data"
    EMBEDDING_MODEL: str = "all-MiniLM-L6-v2"
    ANOMALY_MODEL_PATH: str = "./ml/models/isolation_forest.joblib"

    APPROVAL_EXPIRATION_MINUTES: int = 60

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache()
def get_settings() -> Settings:
    return Settings()
