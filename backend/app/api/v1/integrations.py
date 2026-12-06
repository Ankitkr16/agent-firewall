from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import TenantContext, require_roles, resolve_tenant_context
from app.core.security import generate_api_key
from app.database.session import get_db
from app.models.entities import APIKey, RoleEnum
from app.schemas.auth import APIKeyCreate, APIKeyCreatedOut, APIKeyOut
from app.services.audit import record_audit_log

router = APIRouter(prefix="/integrations", tags=["Integrations & API Keys"])


@router.get("")
def list_integration_capabilities(ctx: TenantContext = Depends(resolve_tenant_context)):
    settings = get_settings()
    return {
        "frameworks": [
            {"id": "langchain", "name": "LangChain", "status": "supported"},
            {"id": "smolagents", "name": "smolagents", "status": "supported"},
            {"id": "langgraph", "name": "LangGraph", "status": "adapter_ready"},
            {"id": "autogen", "name": "AutoGen", "status": "adapter_ready"},
            {"id": "crewai", "name": "CrewAI", "status": "adapter_ready"},
        ],
        "llm_providers": [
            {
                "id": "ollama",
                "name": "Ollama (Local)",
                "models": ["llama3.1:8b", "mistral:7b"],
                "base_url": settings.OLLAMA_BASE_URL,
                "configured": True,
            },
            {
                "id": "groq",
                "name": "Groq Cloud API",
                "models": ["openai/gpt-oss-20b", "openai/gpt-oss-safeguard-20b", "qwen/qwen3.8-27b"],
                "configured": bool(settings.GROQ_API_KEY),
            },
        ],
    }


@router.get("/api-keys", response_model=List[APIKeyOut])
def list_api_keys(
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    return (
        db.query(APIKey)
        .filter(APIKey.organization_id == ctx.organization_id)
        .order_by(APIKey.created_at.desc())
        .all()
    )


@router.post("/api-keys", response_model=APIKeyCreatedOut, status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: APIKeyCreate,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    raw_key, prefix, key_hash = generate_api_key()
    key = APIKey(
        organization_id=ctx.organization_id,
        created_by_id=ctx.user.id if ctx.user else None,
        name=payload.name.strip(),
        key_prefix=prefix,
        key_hash=key_hash,
        is_active=True,
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    record_audit_log(
        db,
        organization_id=ctx.organization_id,
        action="api_key.created",
        resource_type="api_key",
        resource_id=key.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={"name": key.name, "prefix": prefix},
    )
    return APIKeyCreatedOut(
        id=key.id,
        organization_id=key.organization_id,
        name=key.name,
        key_prefix=key.key_prefix,
        is_active=key.is_active,
        last_used_at=key.last_used_at,
        created_at=key.created_at,
        raw_key=raw_key,
    )


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_api_key(
    key_id: str,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    key = (
        db.query(APIKey)
        .filter(APIKey.id == key_id, APIKey.organization_id == ctx.organization_id)
        .first()
    )
    if not key:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    key.is_active = False
    db.commit()
