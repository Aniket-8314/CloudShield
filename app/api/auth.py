from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from redis.exceptions import RedisError
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.auth import SESSION_COOKIE_NAME, get_current_user
from app.core.database import get_db
from app.core.redis import redis_client
from app.core.security import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    SECRET_KEY,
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
RECOVER_LIMIT_PER_MIN = 5

ACCOUNT_LOCKOUT_THRESHOLD = 5
ACCOUNT_LOCKOUT_SECONDS = 15 * 60
MIN_SIGNUP_FILL_SECONDS = 1.5
RECOVERY_CODE_COUNT = 6
IST_TZ = timezone(timedelta(hours=5, minutes=30))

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

COMMON_WEAK_PASSWORDS = frozenset({
    "password",
    "password1",
    "password123",
    "password!1",
    "p@ssw0rd",
    "p@ssword1",
    "passw0rd!",
    "12345678",
    "123456789",
    "1234567890",
    "qwerty123",
    "qwerty!123",
    "admin123",
    "admin@123",
    "welcome123",
    "welcome!1",
    "letmein123",
    "iloveyou1",
    "abc12345!",
    "changeme1!",
    "test1234!",
    "cloudshield1!",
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


def _lockout_keys(identifier: str) -> tuple[str, str]:
    norm = identifier.strip().lower()
    return f"auth_fail:{norm}", f"auth_lock:{norm}"


def _check_account_lockout(identifier: str) -> None:
    _, lock_key = _lockout_keys(identifier)
    env_name = os.getenv("ENV", "development").lower()
    try:
        remaining = int(redis_client.ttl(lock_key))
    except (RedisError, ValueError, TypeError):
        if env_name == "production":
            raise HTTPException(
                status_code=503,
                detail="Authentication security service unavailable",
            )
        return
    if remaining > 0:
        mins, secs = divmod(remaining, 60)
        wait_text = f"{mins}m {secs}s" if mins else f"{secs}s"
        raise HTTPException(
            status_code=423,
            detail=f"Account temporarily locked due to repeated failed logins. Try again in {wait_text}.",
            headers={"Retry-After": str(remaining)},
        )


def _record_login_failure(identifier: str) -> None:
    fail_key, lock_key = _lockout_keys(identifier)
    try:
        count = int(redis_client.incr(fail_key))
        if count == 1:
            redis_client.expire(fail_key, ACCOUNT_LOCKOUT_SECONDS)
        if count >= ACCOUNT_LOCKOUT_THRESHOLD:
            redis_client.set(lock_key, "1", ex=ACCOUNT_LOCKOUT_SECONDS)
            redis_client.delete(fail_key)
    except (RedisError, ValueError, TypeError):
        return


def _clear_login_failures(identifier: str) -> None:
    fail_key, lock_key = _lockout_keys(identifier)
    try:
        redis_client.delete(fail_key, lock_key)
    except RedisError:
        return


def _summarize_user_agent(ua: str) -> str:
    low = (ua or "").lower()
    browser = "Unknown Browser"
    if "edg/" in low:
        browser = "Edge"
    elif "chrome/" in low and "safari/" in low:
        browser = "Chrome"
    elif "firefox/" in low:
        browser = "Firefox"
    elif "safari/" in low:
        browser = "Safari"
    elif "curl" in low:
        browser = "curl"
    elif "python" in low:
        browser = "Python Client"

    os_name = "Unknown OS"
    if "windows" in low:
        os_name = "Windows"
    elif "mac os x" in low or "macintosh" in low:
        os_name = "macOS"
    elif "android" in low:
        os_name = "Android"
    elif "iphone" in low or "ipad" in low:
        os_name = "iOS"
    elif "linux" in low:
        os_name = "Linux"
    return f"{browser} on {os_name}"


def _record_login_activity(user_id: int, request: Request, method: str = "password") -> None:
    key = f"auth_activity:{user_id}"
    entry = {
        "timestamp_ist": datetime.now(IST_TZ).strftime("%d %b %Y, %I:%M:%S %p IST"),
        "ip": get_client_ip(request),
        "device": _summarize_user_agent(request.headers.get("user-agent", "")),
        "method": method,
    }
    try:
        redis_client.lpush(key, json.dumps(entry))
        redis_client.ltrim(key, 0, 9)
        redis_client.expire(key, 30 * 24 * 3600)
    except RedisError:
        return


def _validate_strong_password(password: str, username: str = "", email: str = "") -> None:
    if len(password) < 8:
        raise HTTPException(
            status_code=400, detail="Password must be at least 8 characters long."
        )
    if password.lower() in COMMON_WEAK_PASSWORDS:
        raise HTTPException(
            status_code=400,
            detail="This password is too common. Please choose a more unique password.",
        )
    if not re.search(r"[A-Z]", password):
        raise HTTPException(
            status_code=400,
            detail="Password must include at least one uppercase letter (A-Z).",
        )
    if not re.search(r"[a-z]", password):
        raise HTTPException(
            status_code=400,
            detail="Password must include at least one lowercase letter (a-z).",
        )
    if not re.search(r"\d", password):
        raise HTTPException(
            status_code=400,
            detail="Password must include at least one number (0-9).",
        )
    if not re.search(r"[^A-Za-z0-9]", password):
        raise HTTPException(
            status_code=400,
            detail="Password must include at least one symbol (e.g. ! @ # $ %).",
        )
    pw_low = password.lower()
    if username and len(username) >= 3 and username.lower() in pw_low:
        raise HTTPException(
            status_code=400,
            detail="Password must not contain your username.",
        )
    if email and "@" in email:
        local = email.split("@", 1)[0].lower()
        if len(local) >= 3 and local in pw_low:
            raise HTTPException(
                status_code=400,
                detail="Password must not contain your email name.",
            )


def _legacy_hash_recovery_code(user_id: int, code: str) -> str:
    normalized = re.sub(r"[^A-Z0-9]", "", code.upper())
    return hashlib.sha256(f"{user_id}:{normalized}".encode("utf-8")).hexdigest()


def _hash_recovery_code(user_id: int, code: str) -> str:
    """Hash recovery code using HMAC-SHA256 peppered with SECRET_KEY."""
    normalized = re.sub(r"[^A-Z0-9]", "", code.upper())
    msg = f"recovery-v2:{user_id}:{normalized}".encode("utf-8")
    return hmac.new(SECRET_KEY.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _generate_recovery_codes(user_id: int) -> tuple[list[str], str]:
    # Alphabet excludes ambiguous chars (0, O, 1, I)
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    plain_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = "".join(secrets.choice(alphabet) for _ in range(8))
        formatted = f"{raw[:4]}-{raw[4:]}"
        plain_codes.append(formatted)
        hashed_codes.append(_hash_recovery_code(user_id, formatted))
    return plain_codes, json.dumps(hashed_codes)


def _load_recovery_hashes(user: User) -> list[str]:
    raw = getattr(user, "recovery_code_hashes", None)
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except (ValueError, TypeError):
        return []


def _set_session_cookie(request: Request, response: Response, user: User) -> str:
    tv = int(getattr(user, "token_version", 0) or 0)
    token = create_access_token({"sub": str(user.id), "tv": tv})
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
    return token


def _find_user_by_identifier(db: Session, identifier: str) -> Optional[User]:
    clean = identifier.strip()
    if "@" in clean:
        return db.query(User).filter(func.lower(User.email) == clean.lower()).first()
    return db.query(User).filter(User.username == clean).first()


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    website: str = ""  # Hidden honeypot anti-bot field (must stay empty)
    form_started_at: Optional[float] = None  # Client timestamp for anti-bot speed check


class RecoverPasswordRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=120)
    recovery_code: str = Field(..., min_length=8, max_length=20)
    new_password: str = Field(..., min_length=8, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class CurrentPasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)


@router.post("/register")
def register(
    data: RegisterRequest, request: Request, db: Session = Depends(get_db)
):
    client_ip = get_client_ip(request)
    _auth_rate_limit("register", client_ip, REGISTER_LIMIT_PER_MIN)

    # Zero-CAPTCHA built-in anti-bot checks
    if data.website and data.website.strip():
        raise HTTPException(status_code=400, detail="Automated signup rejected")
    if data.form_started_at is not None:
        elapsed = time.time() - float(data.form_started_at)
        if 0 <= elapsed < MIN_SIGNUP_FILL_SECONDS:
            raise HTTPException(
                status_code=400,
                detail="Submission was too fast. Please wait a moment and try again.",
            )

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

    _validate_strong_password(data.password, username=username, email=email)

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
        token_version=0,
    )

    db.add(user)
    db.flush()  # Obtain user.id to salt recovery code hashes

    recovery_codes, hashes_json = _generate_recovery_codes(user.id)
    user.recovery_code_hashes = hashes_json

    db.commit()
    db.refresh(user)

    return {
        "message": "User registered successfully",
        "username": user.username,
        "recovery_codes": recovery_codes,
    }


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
    _check_account_lockout(identifier)

    user = _find_user_by_identifier(db, identifier)

    if not user or not verify_password(form_data.password, user.hashed_password):
        _record_login_failure(identifier)
        if user and user.username.lower() != identifier.lower():
            _record_login_failure(user.username)
        raise HTTPException(status_code=401, detail="Invalid username/email or password")

    _clear_login_failures(identifier)
    _clear_login_failures(user.username)
    _clear_login_failures(user.email)
    _record_login_activity(user.id, request, method="password")

    token = _set_session_cookie(request, response, user)
    return {"access_token": token, "token_type": "bearer"}


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"message": "Logged out"}


@router.post("/logout-all")
def logout_all_devices(
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Instantly revoke every active JWT & cookie session across all devices."""
    current_user.token_version = int(getattr(current_user, "token_version", 0) or 0) + 1
    db.commit()
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"message": "Signed out from all devices"}


@router.post("/recover")
def recover_password(
    data: RecoverPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Reset password using a built-in one-time recovery code (no email needed)."""
    client_ip = get_client_ip(request)
    _auth_rate_limit("recover", f"{client_ip}:{data.identifier.strip().lower()}", RECOVER_LIMIT_PER_MIN)

    user = _find_user_by_identifier(db, data.identifier)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid account or recovery code")

    hashes = _load_recovery_hashes(user)
    candidate_hash = _hash_recovery_code(user.id, data.recovery_code)
    legacy_hash = _legacy_hash_recovery_code(user.id, data.recovery_code)
    matched_idx = -1
    for idx, stored in enumerate(hashes):
        if hmac.compare_digest(stored, candidate_hash) or hmac.compare_digest(
            stored, legacy_hash
        ):
            matched_idx = idx
            break

    if matched_idx < 0:
        raise HTTPException(status_code=401, detail="Invalid account or recovery code")

    _validate_strong_password(data.new_password, username=user.username, email=user.email)

    # Consume the used recovery code so it can never be reused
    hashes.pop(matched_idx)
    user.recovery_code_hashes = json.dumps(hashes)
    user.hashed_password = hash_password(data.new_password)
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    db.commit()

    _clear_login_failures(user.username)
    _clear_login_failures(user.email)
    _record_login_activity(user.id, request, method="recovery_code")

    return {
        "message": "Password reset successfully. All old sessions were signed out.",
        "remaining_recovery_codes": len(hashes),
    }


@router.post("/change-password")
def change_password(
    data: ChangePasswordRequest,
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Change password, invalidate all other sessions, and refresh current cookie."""
    if not verify_password(data.current_password, current_user.hashed_password):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if hmac.compare_digest(data.current_password, data.new_password):
        raise HTTPException(
            status_code=400, detail="New password must be different from current password"
        )

    _validate_strong_password(
        data.new_password, username=current_user.username, email=current_user.email
    )

    current_user.hashed_password = hash_password(data.new_password)
    current_user.token_version = int(getattr(current_user, "token_version", 0) or 0) + 1
    db.commit()

    _set_session_cookie(request, response, current_user)
    return {"message": "Password updated. Other devices have been signed out."}


@router.post("/recovery-codes/regenerate")
def regenerate_recovery_codes(
    data: CurrentPasswordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Generate a fresh set of one-time recovery codes (replaces previous unused codes)."""
    if not verify_password(data.current_password, current_user.hashed_password):
        raise HTTPException(status_code=401, detail="Current password is incorrect")

    codes, hashes_json = _generate_recovery_codes(current_user.id)
    current_user.recovery_code_hashes = hashes_json
    db.commit()

    return {
        "recovery_codes": codes,
        "remaining_recovery_codes": len(codes),
    }


@router.get("/activity")
def get_login_activity(
    current_user: User = Depends(get_current_user),
):
    """Return recent built-in login history (IST) and remaining recovery code count."""
    key = f"auth_activity:{current_user.id}"
    events: list[dict] = []
    try:
        raw_items = redis_client.lrange(key, 0, 9)
        for item in raw_items:
            try:
                events.append(json.loads(item))
            except (ValueError, TypeError):
                continue
    except RedisError:
        events = []

    return {
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role,
        "remaining_recovery_codes": len(_load_recovery_hashes(current_user)),
        "recent_logins": events,
    }
