from dataclasses import dataclass
from typing import Iterable, Optional

import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.rate_limit import cache_client
from app.core.security import decode_token, hash_api_key
from app.database.session import get_db
from app.models.entities import APIKey, Organization, OrganizationMember, RoleEnum, User

bearer_scheme = HTTPBearer(auto_error=False)

ROLE_HIERARCHY = {
    RoleEnum.VIEWER: 1,
    RoleEnum.DEVELOPER: 2,
    RoleEnum.SECURITY_ANALYST: 3,
    RoleEnum.ORG_ADMIN: 4,
    RoleEnum.SUPER_ADMIN: 5,
}


@dataclass
class TenantContext:
    user: Optional[User]
    organization_id: str
    role: RoleEnum
    via_api_key: bool = False


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
        )
    token = credentials.credentials
    try:
        payload = decode_token(token)
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )

    if payload.get("type") != "access":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

    jti = payload.get("jti", "")
    if jti and cache_client.is_jti_revoked(jti):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked")

    user = db.query(User).filter(User.id == payload.get("sub"), User.is_active == True).first()  # noqa: E712
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    return user


def resolve_tenant_context(
    request: Request,
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-ID"),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> TenantContext:
    # 1. API Key authentication (machine-to-machine agent integration)
    if x_api_key:
        key_hash = hash_api_key(x_api_key)
        api_key = db.query(APIKey).filter(APIKey.key_hash == key_hash, APIKey.is_active == True).first()  # noqa: E712
        if not api_key:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
        if x_organization_id and x_organization_id != api_key.organization_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")
        return TenantContext(
            user=None,
            organization_id=api_key.organization_id,
            role=RoleEnum.DEVELOPER,
            via_api_key=True,
        )

    # 2. Bearer JWT authentication
    user = get_current_user(credentials=credentials, db=db)

    org_id = x_organization_id or request.query_params.get("organization_id")
    if not org_id:
        membership = (
            db.query(OrganizationMember)
            .filter(OrganizationMember.user_id == user.id)
            .order_by(OrganizationMember.joined_at.asc())
            .first()
        )
        if not membership:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User does not belong to any organization",
            )
        return TenantContext(user=user, organization_id=membership.organization_id, role=membership.role)

    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    if user.is_super_admin:
        return TenantContext(user=user, organization_id=org_id, role=RoleEnum.SUPER_ADMIN)

    membership = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.organization_id == org_id, OrganizationMember.user_id == user.id)
        .first()
    )
    if not membership:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: user is not a member of this organization",
        )
    return TenantContext(user=user, organization_id=org_id, role=membership.role)


def require_roles(allowed_roles: Iterable[RoleEnum]):
    allowed = set(allowed_roles)

    def _checker(ctx: TenantContext = Depends(resolve_tenant_context)) -> TenantContext:
        if ctx.role == RoleEnum.SUPER_ADMIN or ctx.role in allowed:
            return ctx
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Insufficient permissions. Required one of: {[r.value for r in allowed]}",
        )

    return _checker
