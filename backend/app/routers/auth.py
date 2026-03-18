"""
Auth router — local email/password + Google OAuth + GitHub OAuth.

Endpoints:
  POST /api/auth/register          — create account
  POST /api/auth/login             — email + password → JWT
  POST /api/auth/refresh           — rotate refresh token
  POST /api/auth/logout            — revoke refresh token
  GET  /api/auth/me                — current user profile
  POST /api/auth/oauth/google      — exchange Google auth code → JWT
  POST /api/auth/oauth/github      — exchange GitHub auth code → JWT
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models import User, RefreshToken, LoginProvider
from app.utils.auth_utils import (
    hash_password, verify_password,
    create_access_token, create_refresh_token,
    google_exchange_code, github_exchange_code,
)
from app.utils.dependencies import get_current_user
from app.config import settings

router = APIRouter()


# ── Schemas ───────────────────────────────────────────────────────────────────

class RegisterRequest(BaseModel):
    name: str
    email: EmailStr
    password: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class OAuthCodeRequest(BaseModel):
    code: str
    redirect_uri: Optional[str] = None


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: dict


# ── Helpers ───────────────────────────────────────────────────────────────────

def _user_dict(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "provider": user.provider,
        "avatar_url": user.avatar_url,
    }


async def _issue_tokens(user: User, db: AsyncSession) -> TokenResponse:
    access = create_access_token({"sub": str(user.id), "email": user.email})
    raw_refresh = create_refresh_token()

    db.add(RefreshToken(
        token=raw_refresh,
        user_id=user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    ))
    user.last_login = datetime.utcnow()
    await db.commit()

    return TokenResponse(
        access_token=access,
        refresh_token=raw_refresh,
        user=_user_dict(user),
    )


async def _get_or_create_oauth_user(
    email: str, name: str, provider: LoginProvider,
    provider_id: str, avatar_url: str, db: AsyncSession,
) -> User:
    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()
    if user:
        # Update provider info if signing in via OAuth for first time
        if user.provider == LoginProvider.local:
            user.provider = provider
            user.provider_id = provider_id
        if avatar_url:
            user.avatar_url = avatar_url
    else:
        user = User(
            email=email, name=name,
            provider=provider, provider_id=provider_id,
            avatar_url=avatar_url,
        )
        db.add(user)
        await db.flush()
    return user


# ── Routes ────────────────────────────────────────────────────────────────────

@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(body: RegisterRequest, db: AsyncSession = Depends(get_db)):
    existing = await db.execute(select(User).where(User.email == body.email))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Email already registered")

    user = User(
        email=body.email,
        name=body.name,
        hashed_password=hash_password(body.password),
        provider=LoginProvider.local,
    )
    db.add(user)
    await db.flush()
    return await _issue_tokens(user, db)


@router.post("/login", response_model=TokenResponse)
async def login(body: LoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.email == body.email))
    user = result.scalar_one_or_none()

    if not user or not user.hashed_password or not verify_password(body.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
        )
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled")

    return await _issue_tokens(user, db)


@router.post("/refresh", response_model=TokenResponse)
async def refresh(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.token == body.refresh_token,
            RefreshToken.revoked == False,
        )
    )
    rt = result.scalar_one_or_none()
    if not rt or rt.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

    rt.revoked = True   # rotate
    result2 = await db.execute(select(User).where(User.id == rt.user_id))
    user = result2.scalar_one()
    return await _issue_tokens(user, db)


@router.post("/logout")
async def logout(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(RefreshToken).where(RefreshToken.token == body.refresh_token))
    rt = result.scalar_one_or_none()
    if rt:
        rt.revoked = True
        await db.commit()
    return {"detail": "Logged out"}


@router.get("/me")
async def me(current_user: User = Depends(get_current_user)):
    return _user_dict(current_user)


class UserUpdate(BaseModel):
    name: Optional[str] = None
    password: Optional[str] = None


@router.patch("/me")
async def update_me(
    body: UserUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if body.name is not None:
        current_user.name = body.name
    if body.password is not None:
        current_user.hashed_password = hash_password(body.password)
    
    await db.commit()
    await db.refresh(current_user)
    return _user_dict(current_user)


# ── OAuth ─────────────────────────────────────────────────────────────────────

@router.post("/oauth/google", response_model=TokenResponse)
async def oauth_google(body: OAuthCodeRequest, db: AsyncSession = Depends(get_db)):
    try:
        info = await google_exchange_code(
            body.code,
            body.redirect_uri or "postmessage",
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Google OAuth error: {exc}")

    user = await _get_or_create_oauth_user(
        email=info["email"],
        name=info.get("name", info["email"]),
        provider=LoginProvider.google,
        provider_id=info["sub"],
        avatar_url=info.get("picture", ""),
        db=db,
    )
    return await _issue_tokens(user, db)


@router.post("/oauth/github", response_model=TokenResponse)
async def oauth_github(body: OAuthCodeRequest, db: AsyncSession = Depends(get_db)):
    try:
        info = await github_exchange_code(body.code)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"GitHub OAuth error: {exc}")

    if not info.get("email"):
        raise HTTPException(status_code=400, detail="No public email on GitHub account")

    user = await _get_or_create_oauth_user(
        email=info["email"],
        name=info.get("name", info["email"]),
        provider=LoginProvider.github,
        provider_id=info["sub"],
        avatar_url=info.get("picture", ""),
        db=db,
    )
    return await _issue_tokens(user, db)
