import hashlib
import hmac
from datetime import timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ..core.config import settings
from ..core.db import utcnow
from ..models.identity import LoginWindow, Preference, SessionToken, User, UserRole
from ..security.auth import (
    COOKIE, COOKIE_PATH, DB, Actor, Current, browser_session,
    dummy_hash, issue, jwt_key, password_valid, passwords, permit, public_profile, token_hash,
)
from ..services.records import as_utc, event, record

router = APIRouter(tags=["identity"])
Email = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, max_length=254,
                                         pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$")]
Password = Annotated[str, StringConstraints(min_length=1, max_length=256)]


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: Email
    password: Password


class NewUser(Credentials):
    password: Annotated[str, StringConstraints(min_length=12, max_length=256)]
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    role: Literal["ADMIN", "ANALYST", "AUDITOR", "RESEARCHER", "DEMO"]


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    language: Literal["es", "en"]
    theme: Literal["light", "dark", "system"]
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)] | None = None


def _throttle(db, request, email):
    key = jwt_key().encode()
    ip = request.client.host if request.client else "unknown"
    now = utcnow()
    insert = sqlite_insert if db.bind.dialect.name == "sqlite" else pg_insert
    for identity, cap in (("ip:" + ip, 40), ("email:" + email, 8)):
        bucket = hmac.new(key, identity.encode(), hashlib.sha256).hexdigest()
        db.execute(insert(LoginWindow).values(bucket=bucket, attempts=0, reset_at=now)
                   .on_conflict_do_nothing(index_elements=["bucket"]))
        row = db.get(LoginWindow, bucket, with_for_update=True)
        if as_utc(row.reset_at) <= now:
            row.attempts = 0
            row.reset_at = now + timedelta(minutes=10)
        if row.attempts >= cap:
            return False
        row.attempts += 1
    return True


@router.post("/auth/login", dependencies=[Depends(browser_session)])
def login(data: Credentials, request: Request, response: Response, db: DB):
    if not _throttle(db, request, data.email):
        event(db, request, None, "LOGIN_RATE_LIMITED", "identity", outcome="REJECTED")
        db.commit()
        raise HTTPException(429, "LOGIN_RATE_LIMITED")
    user = db.scalar(select(User).where(User.email == data.email))
    valid = password_valid(user.password_hash if user and user.enabled else dummy_hash, data.password)
    if not valid or not user or not user.enabled:
        event(db, request, user.id if user else None, "LOGIN_FAILED", "identity", outcome="REJECTED")
        db.commit()
        raise HTTPException(401, "INVALID_CREDENTIALS")
    if passwords.check_needs_rehash(user.password_hash):
        user.password_hash = passwords.hash(data.password)
    result = issue(db, response, user)
    event(db, request, user.id, "LOGIN", "identity")
    db.commit()
    return result


def _refresh_session(request, db):
    value = request.cookies.get(COOKIE, "")
    if len(value) != 64:
        return None
    return db.scalar(select(SessionToken).where(SessionToken.refresh_hash == token_hash(value))
                     .with_for_update())


@router.post("/auth/refresh", dependencies=[Depends(browser_session)])
def refresh(request: Request, response: Response, db: DB):
    session = _refresh_session(request, db)
    if not session or session.revoked_at or as_utc(session.expires_at) <= utcnow():
        raise HTTPException(401, "INVALID_SESSION")
    user = db.get(User, session.user_id)
    if not user or not user.enabled:
        raise HTTPException(401, "INVALID_SESSION")
    session.revoked_at = utcnow()
    result = issue(db, response, user)
    event(db, request, user.id, "SESSION_ROTATED", "identity")
    db.commit()
    return result


@router.post("/auth/logout", status_code=204, dependencies=[Depends(browser_session)])
def logout(request: Request, response: Response, db: DB):
    session = _refresh_session(request, db)
    if session and not session.revoked_at:
        session.revoked_at = utcnow()
        event(db, request, session.user_id, "LOGOUT", "identity")
        db.commit()
    response.delete_cookie(COOKIE, path=COOKIE_PATH, secure=settings.secure_cookie,
                           httponly=True, samesite="strict")


@router.get("/auth/me")
def me(actor: Current, db: DB):
    return public_profile(db, actor)


@router.patch("/auth/me")
def update_me(data: Profile, request: Request, actor: Current, db: DB):
    preferences = db.get(Preference, actor.id)
    before = public_profile(db, actor)
    if preferences is None:
        preferences = Preference(user_id=actor.id)
        db.add(preferences)
    preferences.language, preferences.theme = data.language, data.theme
    if data.name:
        actor.user.name = data.name
    after = public_profile(db, actor)
    event(db, request, actor.id, "PROFILE_UPDATED", "identity", actor.user,
          previous={k: before[k] for k in ("name", "language", "theme")},
          current={k: after[k] for k in ("name", "language", "theme")})
    db.commit()
    return after


@router.get("/users")
def users(db: DB, actor: Annotated[Actor, permit("users:write")],
          offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)):
    rows = db.scalars(select(User).order_by(User.email).offset(offset).limit(limit))
    return [{**record(user, ("password_hash",)),
             "roles": list(db.scalars(select(UserRole.role_name).where(UserRole.user_id == user.id)))}
            for user in rows]


@router.post("/users", status_code=201)
def create_user(data: NewUser, request: Request, db: DB,
                actor: Annotated[Actor, permit("users:write")]):
    user = User(email=data.email, name=data.name, password_hash=passwords.hash(data.password))
    db.add(user)
    db.flush()
    db.add_all([UserRole(user_id=user.id, role_name=data.role), Preference(user_id=user.id)])
    event(db, request, actor.id, "USER_CREATED", "identity", user, details={"role": data.role})
    db.commit()
    return record(user, ("password_hash",))


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    role: Literal["ADMIN", "ANALYST", "AUDITOR", "RESEARCHER", "DEMO"]


@router.patch("/users/{user_id}")
def update_user(user_id: UUID, data: UserUpdate, request: Request, db: DB,
                actor: Annotated[Actor, permit("users:write")]):
    from ..services.records import required

    if user_id == actor.id:
        raise HTTPException(409, "CURRENT_ADMIN_CANNOT_CHANGE_OWN_ACCESS")
    user = required(db, User, user_id, lock=True)
    old = list(db.scalars(select(UserRole).where(UserRole.user_id == user.id)))
    previous = {"enabled": user.enabled, "roles": [row.role_name for row in old]}
    user.enabled = data.enabled
    for row in old:
        if row.role_name != data.role:
            db.delete(row)
    if data.role not in previous["roles"]:
        db.add(UserRole(user_id=user.id, role_name=data.role))
    event(db, request, actor.id, "USER_ACCESS_UPDATED", "identity", user, previous=previous,
          current={"enabled": user.enabled, "roles": [data.role]})
    db.commit()
    return record(user, ("password_hash",))
