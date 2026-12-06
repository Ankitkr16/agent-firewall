from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, EmailStr, Field

from app.models.entities import RoleEnum


class UserRegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=2, max_length=200)
    organization_name: Optional[str] = Field(default=None, max_length=200)


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    reset_token: str
    new_password: str = Field(min_length=8, max_length=128)


class UserOut(BaseModel):
    id: str
    email: EmailStr
    full_name: str
    is_active: bool
    is_super_admin: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    slug: Optional[str] = Field(default=None, max_length=120)
    plan_tier: str = Field(default="enterprise", max_length=50)


class OrganizationUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=200)
    settings_json: Optional[Dict[str, Any]] = None


class OrganizationOut(BaseModel):
    id: str
    name: str
    slug: str
    plan_tier: str
    settings_json: Dict[str, Any]
    created_at: datetime
    role: Optional[str] = None

    model_config = {"from_attributes": True}


class TokenPairResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: UserOut
    organizations: List[OrganizationOut] = []


class InviteMemberRequest(BaseModel):
    email: EmailStr
    role: RoleEnum = RoleEnum.DEVELOPER


class UpdateMemberRoleRequest(BaseModel):
    role: RoleEnum


class MemberOut(BaseModel):
    id: str
    user_id: str
    email: EmailStr
    full_name: str
    role: RoleEnum
    joined_at: datetime


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: str = ""
    environment: str = Field(default="production", max_length=50)


class ProjectOut(BaseModel):
    id: str
    organization_id: str
    name: str
    description: str
    environment: str
    created_at: datetime

    model_config = {"from_attributes": True}


class APIKeyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)


class APIKeyOut(BaseModel):
    id: str
    organization_id: str
    name: str
    key_prefix: str
    is_active: bool
    last_used_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class APIKeyCreatedOut(APIKeyOut):
    raw_key: str
