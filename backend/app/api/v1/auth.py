import re
import uuid
from typing import List

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import cache_client
from app.core.rbac import bearer_scheme, get_current_user
from app.core.security import (
    create_access_token,
    create_refresh_token,
    create_reset_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.database.session import get_db
from app.models.entities import (
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    Project,
    RoleEnum,
    SecurityPolicy,
    User,
)
from app.schemas.auth import (
    ForgotPasswordRequest,
    OrganizationOut,
    RefreshTokenRequest,
    ResetPasswordRequest,
    TokenPairResponse,
    UserLoginRequest,
    UserOut,
    UserRegisterRequest,
)
from app.services.audit import record_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base}-{uuid.uuid4().hex[:6]}"


def _get_user_orgs(db: Session, user_id: str) -> List[OrganizationOut]:
    memberships = (
        db.query(OrganizationMember, Organization)
        .join(Organization, OrganizationMember.organization_id == Organization.id)
        .filter(OrganizationMember.user_id == user_id)
        .all()
    )
    out: List[OrganizationOut] = []
    for member, org in memberships:
        out.append(
            OrganizationOut(
                id=org.id,
                name=org.name,
                slug=org.slug,
                plan_tier=org.plan_tier,
                settings_json=org.settings_json,
                created_at=org.created_at,
                role=member.role.value,
            )
        )
    return out


def _seed_org_defaults(db: Session, org: Organization) -> None:
    project = Project(
        organization_id=org.id,
        name="Default Security Workspace",
        description="Primary monitored workspace for AI agents",
        environment="production",
    )
    policy = SecurityPolicy(
        organization_id=org.id,
        name="Enterprise Action-Aware Baseline",
        description="Blocks unaligned high-risk actions and flags ambiguous medium-risk actions.",
        is_active=True,
    )
    db.add(project)
    db.add(policy)


@router.post("/register", response_model=TokenPairResponse, status_code=status.HTTP_201_CREATED)
def register(payload: UserRegisterRequest, request: Request, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered")

    user = User(
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        is_active=True,
        is_super_admin=False,
    )
    db.add(user)
    db.flush()

    # Accept pending invitations for this email if any exist
    pending_invites = (
        db.query(OrganizationInvitation)
        .filter(OrganizationInvitation.email == user.email, OrganizationInvitation.status == "PENDING")
        .all()
    )
    for inv in pending_invites:
        db.add(
            OrganizationMember(
                organization_id=inv.organization_id,
                user_id=user.id,
                role=inv.role,
                invited_by_id=inv.invited_by_id,
            )
        )
        inv.status = "ACCEPTED"

    created_org = None
    if payload.organization_name:
        created_org = Organization(
            name=payload.organization_name.strip(),
            slug=_slugify(payload.organization_name),
            plan_tier="enterprise",
            settings_json={"default_defense_profile": "full"},
        )
        db.add(created_org)
        db.flush()
        db.add(
            OrganizationMember(
                organization_id=created_org.id,
                user_id=user.id,
                role=RoleEnum.ORG_ADMIN,
            )
        )
        _seed_org_defaults(db, created_org)

    db.commit()
    db.refresh(user)

    if created_org:
        record_audit_log(
            db,
            organization_id=created_org.id,
            action="user.registered_with_org",
            resource_type="organization",
            resource_id=created_org.id,
            actor_user_id=user.id,
            details={"email": user.email},
            ip_address=request.client.host if request.client else None,
        )

    access = create_access_token(user.id, user.email, user.is_super_admin)
    refresh = create_refresh_token(user.id)
    orgs = _get_user_orgs(db, user.id)
    return TokenPairResponse(
        access_token=access,
        refresh_token=refresh,
        user=UserOut.model_validate(user),
        organizations=orgs,
    )


@router.post("/login", response_model=TokenPairResponse)
def login(payload: UserLoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is inactive")

    access = create_access_token(user.id, user.email, user.is_super_admin)
    refresh = create_refresh_token(user.id)
    orgs = _get_user_orgs(db, user.id)
    return TokenPairResponse(
        access_token=access,
        refresh_token=refresh,
        user=UserOut.model_validate(user),
        organizations=orgs,
    )


@router.post("/refresh", response_model=TokenPairResponse)
def refresh_token(payload: RefreshTokenRequest, db: Session = Depends(get_db)):
    try:
        decoded = decode_token(payload.refresh_token)
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token")

    if decoded.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

    jti = decoded.get("jti", "")
    if jti and cache_client.is_jti_revoked(jti):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token has been revoked")

    user = db.query(User).filter(User.id == decoded.get("sub"), User.is_active == True).first()  # noqa: E712
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    if jti:
        cache_client.revoke_jti(jti)

    access = create_access_token(user.id, user.email, user.is_super_admin)
    new_refresh = create_refresh_token(user.id)
    return TokenPairResponse(
        access_token=access,
        refresh_token=new_refresh,
        user=UserOut.model_validate(user),
        organizations=_get_user_orgs(db, user.id),
    )


@router.post("/logout")
def logout(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    refresh_payload: RefreshTokenRequest | None = None,
):
    if credentials:
        try:
            decoded = decode_token(credentials.credentials)
            if decoded.get("jti"):
                cache_client.revoke_jti(decoded["jti"])
        except jwt.PyJWTError:
            pass
    if refresh_payload and refresh_payload.refresh_token:
        try:
            decoded_ref = decode_token(refresh_payload.refresh_token)
            if decoded_ref.get("jti"):
                cache_client.revoke_jti(decoded_ref["jti"])
        except jwt.PyJWTError:
            pass
    return {"message": "Logged out successfully"}


@router.post("/forgot-password")
def forgot_password(payload: ForgotPasswordRequest, db: Session = Depends(get_db)):
    settings = get_settings()
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user:
        return {"message": "If an account exists for that email, a reset link has been issued."}
    token = create_reset_token(user.id, user.email)
    response = {"message": "Password reset token generated."}
    if settings.APP_ENV in {"development", "test"} or settings.DEBUG:
        response["reset_token"] = token
    return response


@router.post("/reset-password")
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    try:
        decoded = decode_token(payload.reset_token)
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token")

    if decoded.get("type") != "reset":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid token type")

    jti = decoded.get("jti", "")
    if jti and cache_client.is_jti_revoked(jti):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token has already been used")

    user = db.query(User).filter(User.id == decoded.get("sub")).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    user.hashed_password = hash_password(payload.new_password)
    db.commit()
    if jti:
        cache_client.revoke_jti(jti)
    return {"message": "Password has been reset successfully"}


@router.get("/me")
def get_me(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return {
        "user": UserOut.model_validate(current_user),
        "organizations": _get_user_orgs(db, current_user.id),
    }


@router.put("/me", response_model=UserOut)
def update_me(
    payload: dict,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if "full_name" in payload and isinstance(payload["full_name"], str) and payload["full_name"].strip():
        current_user.full_name = payload["full_name"].strip()[:200]
    db.commit()
    db.refresh(current_user)
    return UserOut.model_validate(current_user)
