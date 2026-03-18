"""
Auth utilities: password hashing, JWT, OAuth token exchange.
"""
from __future__ import annotations
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx
from jose import JWTError, jwt
from passlib.context import CryptContext

from app.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ── Password ─────────────────────────────────────────────────────────────────

def hash_password(plain: str) -> str:
    return pwd_context.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


# ── JWT ───────────────────────────────────────────────────────────────────────

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    payload = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload.update({"exp": expire, "type": "access"})
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token() -> str:
    return secrets.token_urlsafe(64)


def decode_access_token(token: str) -> dict:
    return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])


# ── OAuth: Google ─────────────────────────────────────────────────────────────

GOOGLE_TOKEN_URL  = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO   = "https://www.googleapis.com/oauth2/v3/userinfo"


async def google_exchange_code(code: str, redirect_uri: str) -> dict:
    """Exchange OAuth code for user info dict."""
    async with httpx.AsyncClient() as client:
        token_resp = await client.post(GOOGLE_TOKEN_URL, data={
            "code": code,
            "client_id": settings.GOOGLE_CLIENT_ID,
            "client_secret": settings.GOOGLE_CLIENT_SECRET,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        })
        token_resp.raise_for_status()
        tokens = token_resp.json()

        user_resp = await client.get(
            GOOGLE_USERINFO,
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        user_resp.raise_for_status()
        return user_resp.json()   # {sub, email, name, picture}


# ── OAuth: GitHub ─────────────────────────────────────────────────────────────

GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_USERINFO  = "https://api.github.com/user"
GITHUB_EMAILS    = "https://api.github.com/user/emails"


async def github_exchange_code(code: str) -> dict:
    """Exchange GitHub OAuth code for user info dict."""
    async with httpx.AsyncClient() as client:
        token_resp = await client.post(
            GITHUB_TOKEN_URL,
            json={
                "client_id": settings.GITHUB_CLIENT_ID,
                "client_secret": settings.GITHUB_CLIENT_SECRET,
                "code": code,
            },
            headers={"Accept": "application/json"},
        )
        token_resp.raise_for_status()
        access_token = token_resp.json()["access_token"]

        user_resp = await client.get(
            GITHUB_USERINFO,
            headers={"Authorization": f"token {access_token}",
                     "Accept": "application/json"},
        )
        user_resp.raise_for_status()
        user = user_resp.json()

        # GitHub may not expose email publicly — fetch from /user/emails
        if not user.get("email"):
            emails_resp = await client.get(
                GITHUB_EMAILS,
                headers={"Authorization": f"token {access_token}",
                         "Accept": "application/json"},
            )
            emails_resp.raise_for_status()
            primary = next(
                (e for e in emails_resp.json() if e.get("primary")),
                None,
            )
            if primary:
                user["email"] = primary["email"]

        return {
            "sub": str(user["id"]),
            "email": user.get("email", ""),
            "name": user.get("name") or user.get("login", ""),
            "picture": user.get("avatar_url", ""),
        }
