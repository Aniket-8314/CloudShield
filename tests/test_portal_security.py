from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base, get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.user import User


@pytest.fixture()
def db_session():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = TestingSessionLocal()

    def override_get_db():
        try:
            yield session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield session
    finally:
        app.dependency_overrides.pop(get_db, None)
        session.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client(db_session):
    return TestClient(app)


class FakeRedis:
    def __init__(self):
        self.counts: dict[str, int] = {}

    def incr(self, key: str) -> int:
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]

    def expire(self, key: str, ttl: int) -> bool:
        return True


def _make_user(db_session, username: str, role: str = "user"):
    user = User(
        username=username,
        email=f"{username}@example.com",
        hashed_password=hash_password("strongpass123"),
        role=role,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user, {"Authorization": f"Bearer {create_access_token({'sub': str(user.id)})}"}


def test_audit_debug_count_requires_admin(client, db_session):
    _, user_headers = _make_user(db_session, "regular_u", role="user")
    _, admin_headers = _make_user(db_session, "admin_u", role="admin")

    assert client.get("/audit/debug/count", headers=user_headers).status_code == 403
    ok = client.get("/audit/debug/count", headers=admin_headers)
    assert ok.status_code == 200
    assert "audit_log_count" in ok.json()


def test_register_validation_and_duplicate_email(client, db_session):
    fake_redis = FakeRedis()
    with patch("app.api.auth.redis_client", fake_redis):
        short_pw = client.post(
            "/auth/register",
            json={"username": "shortpw", "email": "short@example.com", "password": "123"},
        )
        assert short_pw.status_code == 422

        bad_email = client.post(
            "/auth/register",
            json={"username": "bademail", "email": "not-an-email", "password": "strongpassword1"},
        )
        assert bad_email.status_code == 400

        first = client.post(
            "/auth/register",
            json={"username": "alice_sec", "email": "alice@example.com", "password": "strongpassword1"},
        )
        assert first.status_code == 200

        dup_email = client.post(
            "/auth/register",
            json={"username": "alice_sec2", "email": "alice@example.com", "password": "strongpassword1"},
        )
        assert dup_email.status_code == 400
        assert "email" in dup_email.json()["detail"].lower()


def test_login_rate_limiting_blocks_brute_force(client, db_session):
    _make_user(db_session, "target_user")
    fake_redis = FakeRedis()
    with patch("app.api.auth.redis_client", fake_redis):
        for _ in range(10):
            r = client.post(
                "/auth/login",
                data={"username": "target_user", "password": "wrongpassword"},
            )
            assert r.status_code == 401

        blocked = client.post(
            "/auth/login",
            data={"username": "target_user", "password": "wrongpassword"},
        )
        assert blocked.status_code == 429


def test_webhook_secret_masked_and_preserved_on_update(client, db_session):
    _, headers = _make_user(db_session, "hook_owner")
    raw_secret_hook = "https://api.telegram.org/bot999999:SUPER_SECRET_TOKEN/sendMessage?chat_id=42"

    with patch("app.services.alerts.validate_webhook_url", return_value=None):
        ws = client.post(
            "/workspaces/",
            headers=headers,
            json={"name": "HookWS", "slug": "hook-ws", "alert_webhook_url": raw_secret_hook},
        ).json()

    assert "SUPER_SECRET_TOKEN" not in str(ws)
    assert ws["has_alert_webhook"] is True

    # Saving settings with masked placeholder preserves original webhook
    updated = client.put(
        f"/workspaces/{ws['id']}",
        headers=headers,
        json={"rate_limit_per_minute": 45, "alert_webhook_url": ws["alert_webhook_url"]},
    ).json()
    assert updated["rate_limit_per_minute"] == 45
    assert updated["has_alert_webhook"] is True
    assert "SUPER_SECRET_TOKEN" not in str(updated)

    # Explicit clear removes it
    cleared = client.put(
        f"/workspaces/{ws['id']}",
        headers=headers,
        json={"clear_alert_webhook": True},
    ).json()
    assert cleared["has_alert_webhook"] is False


def test_security_headers_and_dashboard_xss_protection(client, monkeypatch):
    monkeypatch.setenv("ENV", "production")
    resp = client.get("/dashboard")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    assert "camera=()" in resp.headers.get("Permissions-Policy", "")
    assert "max-age=31536000" in resp.headers.get("Strict-Transport-Security", "")
    assert "frame-ancestors 'none'" in resp.headers.get("Content-Security-Policy", "")

    html = Path("app/static/dashboard.html").read_text(encoding="utf-8")
    assert "function esc(" in html
    assert "esc(a.resource)" in html
    assert "unbanIp('${b.ip}')" not in html
    assert 'localStorage.setItem("cs_token"' not in html


def test_httponly_cookie_auth_csrf_and_logout(client, db_session):
    _make_user(db_session, "cookie_user")
    fake_redis = FakeRedis()
    with patch("app.api.auth.redis_client", fake_redis):
        login_resp = client.post(
            "/auth/login",
            data={"username": "cookie_user", "password": "strongpass123"},
        )
    assert login_resp.status_code == 200
    set_cookie = login_resp.headers.get("set-cookie", "").lower()
    assert "cs_session=" in set_cookie
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie

    # Authenticated using HttpOnly cookie alone (no Bearer header)
    me_resp = client.get("/users/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "cookie_user"

    # Cross-origin state-changing cookie request is blocked by CSRF guard
    csrf_resp = client.post(
        "/workspaces/",
        headers={"Origin": "https://evil.example.com"},
        json={"name": "EvilWS"},
    )
    assert csrf_resp.status_code == 403

    # Logout clears session cookie
    logout_resp = client.post("/auth/logout")
    assert logout_resp.status_code == 200
    assert client.get("/users/me").status_code == 401


def test_dns_pinning_blocks_rebinding_and_preserves_sni():
    from app.services.proxy import _apply_dns_pin
    from app.services.upstream_manager import validate_and_pin_upstream

    # Public IP is pinned cleanly
    fake_public = [(2, 1, 6, "", ("93.184.216.34", 0))]
    with patch("app.services.upstream_manager.socket.getaddrinfo", return_value=fake_public):
        pinned = validate_and_pin_upstream("https://api.example.com/v1")
    assert pinned == "93.184.216.34"

    # Metadata/private IP is blocked
    fake_meta = [(2, 1, 6, "", ("169.254.169.254", 0))]
    with patch("app.services.upstream_manager.socket.getaddrinfo", return_value=fake_meta):
        with pytest.raises(Exception) as exc_info:
            validate_and_pin_upstream("https://rebind.example.com")
        assert exc_info.value.status_code == 400

    # URL rewritten to pinned IP while preserving Host & TLS SNI hostname
    headers = {}
    pinned_url, extensions = _apply_dns_pin(
        "https://api.example.com:8443/orders?x=1", "93.184.216.34", headers
    )
    assert pinned_url == "https://93.184.216.34:8443/orders?x=1"
    assert headers["Host"] == "api.example.com:8443"
    assert extensions == {"sni_hostname": b"api.example.com"}


def test_register_blocks_disposable_email_and_login_accepts_email(client, db_session):
    fake_redis = FakeRedis()
    with patch("app.api.auth.redis_client", fake_redis):
        disposable = client.post(
            "/auth/register",
            json={
                "username": "burner_user",
                "email": "temp123@mailinator.com",
                "password": "strongpassword1",
            },
        )
        assert disposable.status_code == 400
        assert "disposable" in disposable.json()["detail"].lower()

        bad_username = client.post(
            "/auth/register",
            json={
                "username": "bad user!!",
                "email": "good@example.com",
                "password": "strongpassword1",
            },
        )
        assert bad_username.status_code == 400

        ok_reg = client.post(
            "/auth/register",
            json={
                "username": "email_login_user",
                "email": "EmailLogin@Example.com",
                "password": "strongpassword1",
            },
        )
        assert ok_reg.status_code == 200

        # Login case-insensitively with email
        email_login = client.post(
            "/auth/login",
            data={"username": "emaillogin@example.com", "password": "strongpassword1"},
        )
        assert email_login.status_code == 200
        assert client.get("/users/me").json()["username"] == "email_login_user"

        # Case-insensitive duplicate username blocked
        dup_case = client.post(
            "/auth/register",
            json={
                "username": "EMAIL_LOGIN_USER",
                "email": "other@example.com",
                "password": "strongpassword1",
            },
        )
        assert dup_case.status_code == 400

        # Wrong password still rejected
        wrong_pw = client.post(
            "/auth/login",
            data={"username": "emaillogin@example.com", "password": "wrongpassword"},
        )
        assert wrong_pw.status_code == 401
