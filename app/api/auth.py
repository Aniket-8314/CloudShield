import os
import re
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from redis.exceptions import RedisError
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.auth import SESSION_COOKIE_NAME
from app.core.database import get_db
from app.core.redis import redis_client
from app.core.security import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    create_access_token,
    hash_password,
    verify_password,
)
from app.models.user import User
from app.services.ip_ban import get_client_ip

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

router = APIRouter(prefix="/auth", tags=["Authentication"])

LOGIN_LIMIT_PER_MIN = 10
REGISTER_LIMIT_PER_MIN = 5

EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,50}$")
DISPOSABLE_EMAIL_DOMAINS = frozenset({
    "mailinator.com",
    "yopmail.com",
    "tempmail.com",
    "temp-mail.org",
    "guerrillamail.com",
    "10minutemail.com",
    "sharklasers.com",
    "throwawaymail.com",
    "getnada.com",
    "trashmail.com",
    "fakeinbox.com",
    "dispostable.com",
    "maildrop.cc",
})


def _auth_rate_limit(bucket: str, identifier: str, limit: int) -> None:
    key = f"auth_rl:{bucket}:{identifier}"
    env_name = os.getenv("ENV", "development").lower()
    try:
        count = int(redis_client.incr(key))
        if count == 1:
            redis_client.expire(key, 60)
    except RedisError:
        if env_name == "production":
            raise HTTPException(
                status_code=503, detail="Authentication rate limit service unavailable"
            )
        return
    if count > limit:
        raise HTTPException(
            status_code=429,
            detail="Too many authentication attempts. Please try again in a minute.",
        )


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


@router.post("/register")
def register(
    data: RegisterRequest, request: Request, db: Session = Depends(get_db)
):
    client_ip = get_client_ip(request)
    _auth_rate_limit("register", client_ip, REGISTER_LIMIT_PER_MIN)

    username = data.username.strip()
    email = data.email.strip().lower()
    if not USERNAME_RE.match(username):
        raise HTTPException(
            status_code=400,
            detail="Username must be 3–50 characters using letters, numbers, underscores, dots, or hyphens",
        )
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Invalid email address")

    domain = email.rsplit("@", 1)[-1]
    if domain in DISPOSABLE_EMAIL_DOMAINS or ".." in domain:
        raise HTTPException(
            status_code=400,
            detail="Disposable or invalid email domains are not allowed",
        )

    existing_user = (
        db.query(User).filter(func.lower(User.username) == username.lower()).first()
    )
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")

    existing_email = db.query(User).filter(func.lower(User.email) == email).first()
    if existing_email:
        raise HTTPException(status_code=400, detail="Email already registered")

    user = User(
        username=username,
        email=email,
        hashed_password=hash_password(data.password),
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return {"message": "User registered successfully", "username": user.username}


@router.post("/login")
def login(
    request: Request,
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    client_ip = get_client_ip(request)
    identifier = form_data.username.strip()
    _auth_rate_limit("login", f"{client_ip}:{identifier.lower()}", LOGIN_LIMIT_PER_MIN)

    if "@" in identifier:
        user = db.query(User).filter(func.lower(User.email) == identifier.lower()).first()
    else:
        user = db.query(User).filter(User.username == identifier).first()

    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid username/email or password")

    token = create_access_token({"sub": str(user.id)})

    is_prod = os.getenv("ENV", "development").lower() == "production"
    is_https = is_prod or request.url.scheme == "https"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=is_https,
        samesite="lax",
        max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )

    return {"access_token": token, "token_type": "bearer"}


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"message": "Logged out"}
