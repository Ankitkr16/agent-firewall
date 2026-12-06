from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import TenantContext, require_roles, resolve_tenant_context
from app.database.session import get_db
from app.models.entities import Project, RoleEnum
from app.schemas.auth import ProjectCreate, ProjectOut
from app.services.audit import record_audit_log

router = APIRouter(prefix="/projects", tags=["Projects"])


@router.get("", response_model=List[ProjectOut])
def list_projects(
    skip: int = 0,
    limit: int = 50,
    ctx: TenantContext = Depends(resolve_tenant_context),
    db: Session = Depends(get_db),
):
    return (
        db.query(Project)
        .filter(Project.organization_id == ctx.organization_id)
        .order_by(Project.created_at.desc())
        .offset(skip)
        .limit(min(limit, 100))
        .all()
    )


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN, RoleEnum.DEVELOPER])),
    db: Session = Depends(get_db),
):
    project = Project(
        organization_id=ctx.organization_id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        environment=payload.environment.strip(),
    )
    db.add(project)
    db.commit()
    db.refresh(project)
    record_audit_log(
        db,
        organization_id=ctx.organization_id,
        action="project.created",
        resource_type="project",
        resource_id=project.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        details={"name": project.name},
    )
    return project


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: str,
    ctx: TenantContext = Depends(require_roles([RoleEnum.ORG_ADMIN])),
    db: Session = Depends(get_db),
):
    project = (
        db.query(Project)
        .filter(Project.id == project_id, Project.organization_id == ctx.organization_id)
        .first()
    )
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    db.delete(project)
    db.commit()
