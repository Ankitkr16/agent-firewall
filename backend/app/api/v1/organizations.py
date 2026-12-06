from datetime import datetime, timedelta, timezone
from typing import List
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import TenantContext, get_current_user, require_roles, resolve_tenant_context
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
    InviteMemberRequest,
    MemberOut,
    OrganizationCreate,
    OrganizationOut,
    OrganizationUpdate,
    UpdateMemberRoleRequest,
)
from app.services.audit import record_audit_log

router = APIRouter(prefix="/organizations", tags=["Organizations"])


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base}-{uuid.uuid4().hex[:6]}"


@router.get("", response_model=List[OrganizationOut])
def list_my_organizations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    memberships = (
        db.query(OrganizationMember, Organization)
        .join(Organization, OrganizationMember.organization_id == Organization.id)
        .filter(OrganizationMember.user_id == current_user.id)
        .all()
    )
    return [
        OrganizationOut(
            id=org.id,
            name=org.name,
            slug=org.slug,
            plan_tier=org.plan_tier,
            settings_json=org.settings_json,
            created_at=org.created_at,
            role=m.role.value,
        )
        for m, org in memberships
    ]


@router.post("", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    slug = payload.slug.strip().lower() if payload.slug else _slugify(payload.name)
    if db.query(Organization).filter(Organization.slug == slug).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization slug already exists")

    org = Organization(
        name=payload.name.strip(),
        slug=slug,
        plan_tier=payload.plan_tier,
        settings_json={"default_defense_profile": "full"},
    )
    db.add(org)
    db.flush()

    member = OrganizationMember(
        organization_id=org.id,
        user_id=current_user.id,
        role=RoleEnum.ORG_ADMIN,
    )
    project = Project(
        organization_id=org.id,
        name="Default Security Workspace",
        description="Primary workspace for AI agents",
        environment="production",
    )
    policy = SecurityPolicy(
        organization_id=org.id,
        name="Enterprise Action-Aware Baseline",
        description="Default action-aware policy for this organization",
        is_active=True,
    )
    db.add_all([member, project, policy])
    db.commit()
    db.refresh(org)

    record_audit_log(
        db,
        organization_id=org.id,
        action="organization.created",
        resource_type="organization",
        resource_id=org.id,
        actor_user_id=current_user.id,
        details={"name": org.name, "slug": org.slug},
    )

    return OrganizationOut(
        id=org.id,
        name=org.name,
        slug=org.slug,
        plan_tier=org.plan_tier,
        settings_json=org.settings_json,
        created_at=org.created_at,
        role=RoleEnum.ORG_ADMIN.value,
    )


@router.get("/{org_id}", response_model=OrganizationOut)
def get_organization(
    org_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    if org_id != ctx.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    return OrganizationOut(
        id=org.id,
        name=org.name,
        slug=org.slug,
        plan_tier=org.plan_tier,
        settings_json=org.settings_json,
        created_at=org.created_at,
        role=ctx.role.value,
    )


@router.patch("/{org_id}", response_model=OrganizationOut)
def update_organization(
    org_id: str,
    payload: OrganizationUpdate,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN])),
    db: Session = Depends(get_db),
):
    if org_id != ctx.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    if payload.name:
        org.name = payload.name.strip()
    if payload.settings_json is not None:
        org.settings_json = payload.settings_json
    db.commit()
    db.refresh(org)

    record_audit_log(
        db,
        organization_id=org.id,
        action="organization.updated",
        resource_type="organization",
        resource_id=org.id,
        actor_user_id=ctx.user.id if ctx.user else None,
    )
    return OrganizationOut(
        id=org.id,
        name=org.name,
        slug=org.slug,
        plan_tier=org.plan_tier,
        settings_json=org.settings_json,
        created_at=org.created_at,
        role=ctx.role.value,
    )


@router.get("/{org_id}/members", response_model=List[MemberOut])
def list_org_members(
    org_id: str,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    if org_id != ctx.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")
    rows = (
        db.query(OrganizationMember, User)
        .join(User, OrganizationMember.user_id == User.id)
        .filter(OrganizationMember.organization_id == org_id)
        .all()
    )
    return [
        MemberOut(
            id=m.id,
            user_id=u.id,
            email=u.email,
            full_name=u.full_name,
            role=m.role,
            joined_at=m.joined_at,
        )
        for m, u in rows
    ]


@router.post("/{org_id}/invite", status_code=status.HTTP_201_CREATED)
def invite_member(
    org_id: str,
    payload: InviteMemberRequest,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN])),
    db: Session = Depends(get_db),
):
    if org_id != ctx.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")

    target_email = payload.email.lower()
    user = db.query(User).filter(User.email == target_email).first()
    if user:
        existing = (
            db.query(OrganizationMember)
            .filter(OrganizationMember.organization_id == org_id, OrganizationMember.user_id == user.id)
            .first()
        )
        if existing:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User is already a member")
        member = OrganizationMember(
            organization_id=org_id,
            user_id=user.id,
            role=payload.role,
            invited_by_id=ctx.user.id if ctx.user else None,
        )
        db.add(member)
        db.commit()
        record_audit_log(
            db,
            organization_id=org_id,
            action="organization.member_added",
            resource_type="organization_member",
            resource_id=member.id,
            actor_user_id=ctx.user.id if ctx.user else None,
            details={"email": target_email, "role": payload.role.value},
        )
        return {"status": "ADDED", "email": target_email, "role": payload.role.value}

    invitation = OrganizationInvitation(
        organization_id=org_id,
        email=target_email,
        role=payload.role,
        invited_by_id=ctx.user.id if ctx.user else None,
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    db.add(invitation)
    db.commit()
    record_audit_log(
        db,
        organization_id=org_id,
        action="organization.member_invited",
        resource_type="organization_invitation",
        resource_id=invitation.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={"email": target_email, "role": payload.role.value},
    )
    return {"status": "INVITED", "email": target_email, "role": payload.role.value, "invitation_id": invitation.id}


@router.patch("/{org_id}/members/{member_id}")
def update_member_role(
    org_id: str,
    member_id: str,
    payload: UpdateMemberRoleRequest,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN])),
    db: Session = Depends(get_db),
):
    if org_id != ctx.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")
    member = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.id == member_id, OrganizationMember.organization_id == org_id)
        .first()
    )
    if not member:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found")
    member.role = payload.role
    db.commit()
    return {"id": member.id, "role": member.role.value}


@router.delete("/{org_id}/members/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    org_id: str,
    member_id: str,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN])),
    db: Session = Depends(get_db),
):
    if org_id != ctx.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")
    member = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.id == member_id, OrganizationMember.organization_id == org_id)
        .first()
    )
    if not member:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found")
    db.delete(member)
    db.commit()
