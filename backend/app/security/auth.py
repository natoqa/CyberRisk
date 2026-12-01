import hashlib
import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated
from uuid import UUID, uuid4

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session as SQLSession

from ..core.config import settings
from ..core.db import db_session, utcnow
from ..models.identity import Preference, RolePermission, SessionToken, User, UserRole
from ..services.records import as_utc

ADMIN = "ADMIN"
ANALYST = "ANALYST"
AUDITOR = "AUDITOR"
RESEARCHER = "RESEARCHER"
DEMO = "DEMO"
ROLE_PERMISSIONS = {
    ADMIN: {
        "inventory:read", "inventory:write", "policies:read", "policies:write", "policies:approve",
        "risk:write", "operations:read", "operations:write", "audit:read", "sources:sync",
        "research:run", "assistant:use", "users:write",
    },
    ANALYST: {
        "inventory:read", "inventory:write", "policies:read", "policies:write", "risk:write",
        "operations:read", "operations:write", "research:run", "assistant:use",
    },
    AUDITOR: {"inventory:read", "policies:read", "operations:read", "audit:read", "research:run"},
    RESEARCHER: {"research:run"},
    DEMO: set(),
}

COOKIE = "cyberrisk_refresh"
COOKIE_PATH = "/api/v1/auth"
REFRESH_AGE = timedelta(days=14)
JWT_AGE = timedelta(minutes=10)
passwords = PasswordHasher()
dummy_hash = passwords.hash("cyberrisk-authentication-timing-check")
bearer = HTTPBearer(auto_error=False)
DB = Annotated[SQLSession, Depends(db_session)]


@dataclass(frozen=True)
class Actor:
    user: User
    session: SessionToken
    roles: tuple[str, ...]
    permissions: frozenset[str]

    @property
    def id(self):
        return self.user.id


def token_hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def jwt_key():
    if len(settings.jwt_secret.encode("utf-8")) < 32:
        raise HTTPException(503, "AUTH_CONFIGURATION_REQUIRED")
    return settings.jwt_secret


def password_valid(stored, provided):
    try:
        return passwords.verify(stored, provided)
    except (VerificationError, InvalidHashError):
        return False


def issue(db, response, user):
    now = utcnow()
    refresh = secrets.token_urlsafe(48)
    session = SessionToken(id=uuid4(), user_id=user.id, refresh_hash=token_hash(refresh),
                           expires_at=now + REFRESH_AGE)
    db.add(session)
    token = jwt.encode({"sub": str(user.id), "sid": str(session.id), "iat": now, "nbf": now,
                        "exp": now + JWT_AGE, "iss": "cyberrisk", "aud": "cyberrisk-app"},
                       jwt_key(), algorithm="HS256")
    response.set_cookie(COOKIE, refresh, httponly=True, secure=settings.secure_cookie,
                        samesite="strict", max_age=int(REFRESH_AGE.total_seconds()), path=COOKIE_PATH)
    response.headers["Cache-Control"] = "no-store"
    return {"access_token": token, "token_type": "bearer", "expires_in": int(JWT_AGE.total_seconds())}


def actor_for(db, user, session):
    roles = tuple(db.scalars(select(UserRole.role_name).where(UserRole.user_id == user.id)
                            .order_by(UserRole.role_name)))
    permissions = frozenset(db.scalars(select(RolePermission.permission_name)
                                      .where(RolePermission.role_name.in_(roles))))
    return Actor(user, session, roles, permissions)


def public_profile(db, person):
    preferences = db.get(Preference, person.id)
    return {"id": person.id, "email": person.user.email, "name": person.user.name,
            "roles": person.roles, "permissions": sorted(person.permissions),
            "language": preferences.language if preferences else "es",
            "theme": preferences.theme if preferences else "system"}


def current_actor(db: DB, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    if credentials is None:
        raise HTTPException(401, "AUTHENTICATION_REQUIRED")
    try:
        claims = jwt.decode(credentials.credentials, jwt_key(), algorithms=["HS256"],
                            issuer="cyberrisk", audience="cyberrisk-app",
                            options={"require": ["sub", "sid", "exp", "iat"]})
        user_id, session_id = UUID(claims["sub"]), UUID(claims["sid"])
    except (jwt.InvalidTokenError, ValueError, TypeError) as error:
        raise HTTPException(401, "INVALID_SESSION") from error
    session = db.get(SessionToken, session_id)
    user = db.get(User, user_id)
    if (not user or not user.enabled or not session or session.user_id != user_id
            or session.revoked_at or as_utc(session.expires_at) <= utcnow()):
        raise HTTPException(401, "INVALID_SESSION")
    return actor_for(db, user, session)


Current = Annotated[Actor, Depends(current_actor)]


def permit(permission):
    def check(actor: Current):
        if permission not in actor.permissions:
            raise HTTPException(403, "PERMISSION_DENIED")
        return actor
    return Depends(check)


def browser_session(request: Request):
    if request.headers.get("X-CyberRisk-Client") != "web":
        raise HTTPException(403, "CLIENT_HEADER_REQUIRED")
    if request.headers.get("Sec-Fetch-Site") == "cross-site":
        if request.headers.get("Origin") not in settings.cors_origins:
            raise HTTPException(403, "UNTRUSTED_ORIGIN")
