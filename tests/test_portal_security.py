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
        self.kv: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.lists: dict[str, list[str]] = {}

    def incr(self, key: str) -> int:
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]

    def expire(self, key: str, ttl: int) -> bool:
        self.ttls[key] = ttl
        return True

    def ttl(self, key: str) -> int:
        return self.ttls.get(key, -2) if key in self.kv else -2

    def get(self, key: str):
        return self.kv.get(key)

    def set(self, key: str, value: str, ex=None) -> bool:
        self.kv[key] = str(value)
        if ex is not None:
            self.ttls[key] = int(ex)
        return True

    def delete(self, *keys):
        for key in keys:
            self.kv.pop(key, None)
            self.counts.pop(key, None)
            self.ttls.pop(key, None)
        return True

    def lpush(self, key: str, value: str) -> int:
        self.lists.setdefault(key, []).insert(0, value)
        return len(self.lists[key])

    def ltrim(self, key: str, start: int, end: int) -> bool:
        if key in self.lists:
            self.lists[key] = self.lists[key][start : end + 1]
        return True

    def lrange(self, key: str, start: int, end: int) -> list[str]:
        return self.lists.get(key, [])[start : end + 1]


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
            json={"username": "bademail", "email": "not-an-email", "password": "StrongPassword!1"},
        )
        assert bad_email.status_code == 400

        first = client.post(
            "/auth/register",
            json={"username": "alice_sec", "email": "alice@example.com", "password": "StrongPassword!1"},
        )
        assert first.status_code == 200
        assert len(first.json()["recovery_codes"]) == 6

        dup_email = client.post(
            "/auth/register",
            json={"username": "alice_sec2", "email": "alice@example.com", "password": "StrongPassword!1"},
        )
        assert dup_email.status_code == 400
        assert "email" in dup_email.json()["detail"].lower()


def test_login_rate_limiting_blocks_brute_force(client, db_session):
    _make_user(db_session, "target_user")
    fake_redis = FakeRedis()
    with patch("app.api.auth.redis_client", fake_redis):
        # First 5 wrong attempts hit 401; next attempts are locked out (423) before hitting 429
        for i in range(10):
            r = client.post(
                "/auth/login",
                data={"username": "target_user", "password": "wrongpassword"},
            )
            assert r.status_code == (401 if i < 5 else 423)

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
    assert "connect-src 'self'" in resp.headers.get("Content-Security-Policy", "")
    assert "form-action 'self'" in resp.headers.get("Content-Security-Policy", "")
    assert "frame-src 'none'" in resp.headers.get("Content-Security-Policy", "")
    assert "upgrade-insecure-requests" in resp.headers.get("Content-Security-Policy", "")
    assert resp.headers.get("X-XSS-Protection") == "0"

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
                "password": "StrongPassword!1",
            },
        )
        assert disposable.status_code == 400
        assert "disposable" in disposable.json()["detail"].lower()

        bad_username = client.post(
            "/auth/register",
            json={
                "username": "bad user!!",
                "email": "good@example.com",
                "password": "StrongPassword!1",
            },
        )
        assert bad_username.status_code == 400

        ok_reg = client.post(
            "/auth/register",
            json={
                "username": "email_login_user",
                "email": "EmailLogin@Example.com",
                "password": "StrongPassword!1",
            },
        )
        assert ok_reg.status_code == 200

        # Login case-insensitively with email
        email_login = client.post(
            "/auth/login",
            data={"username": "emaillogin@example.com", "password": "StrongPassword!1"},
        )
        assert email_login.status_code == 200
        assert client.get("/users/me").json()["username"] == "email_login_user"

        # Case-insensitive duplicate username blocked
        dup_case = client.post(
            "/auth/register",
            json={
                "username": "EMAIL_LOGIN_USER",
                "email": "other@example.com",
                "password": "StrongPassword!1",
            },
        )
        assert dup_case.status_code == 400

        # Wrong password still rejected
        wrong_pw = client.post(
            "/auth/login",
            data={"username": "emaillogin@example.com", "password": "wrongpassword"},
        )
        assert wrong_pw.status_code == 401


def test_builtin_password_policy_antibot_recovery_and_logout_all(client, db_session):
    import time

    fake_redis = FakeRedis()
    with patch("app.api.auth.redis_client", fake_redis):
        # Weak password rejected server-side
        no_sym = client.post(
            "/auth/register",
            json={"username": "dev_policy", "email": "devp@example.com", "password": "WeakPassword12"},
        )
        assert no_sym.status_code == 400

        # Password containing username rejected
        has_user = client.post(
            "/auth/register",
            json={"username": "dev_policy", "email": "devp@example.com", "password": "Dev_policy!99"},
        )
        assert has_user.status_code == 400

        # Honeypot filled -> rejected
        bot_hp = client.post(
            "/auth/register",
            json={
                "username": "bot_user",
                "email": "bot@example.com",
                "password": "StrongPassword!9",
                "website": "https://spam.example.com",
            },
        )
        assert bot_hp.status_code == 400

        # Submitted unrealistically fast -> rejected
        bot_fast = client.post(
            "/auth/register",
            json={
                "username": "fast_bot",
                "email": "fast@example.com",
                "password": "StrongPassword!9",
                "form_started_at": time.time(),
            },
        )
        assert bot_fast.status_code == 400

        # Valid registration returns 6 one-time recovery codes
        reg = client.post(
            "/auth/register",
            json={
                "username": "safe_dev",
                "email": "safedev@example.com",
                "password": "InitialStrong!1",
                "form_started_at": time.time() - 5,
            },
        )
        assert reg.status_code == 200
        codes = reg.json()["recovery_codes"]
        assert len(codes) == 6

        # Login captures old token & activity history
        login_resp = client.post(
            "/auth/login",
            data={"username": "safe_dev", "password": "InitialStrong!1"},
        )
        assert login_resp.status_code == 200
        old_token = login_resp.json()["access_token"]
        old_headers = {"Authorization": f"Bearer {old_token}"}

        activity = client.get("/auth/activity", headers=old_headers).json()
        assert activity["remaining_recovery_codes"] == 6
        assert len(activity["recent_logins"]) == 1
        assert "IST" in activity["recent_logins"][0]["timestamp_ist"]

        # Recover password using first one-time code -> invalidates old token!
        rec = client.post(
            "/auth/recover",
            json={
                "identifier": "safedev@example.com",
                "recovery_code": codes[0],
                "new_password": "RecoveredStrong!2",
            },
        )
        assert rec.status_code == 200
        assert rec.json()["remaining_recovery_codes"] == 5
        assert client.get("/users/me", headers=old_headers).status_code == 401

        # Reusing the burned recovery code fails
        reuse = client.post(
            "/auth/recover",
            json={
                "identifier": "safe_dev",
                "recovery_code": codes[0],
                "new_password": "AnotherStrong!3",
            },
        )
        assert reuse.status_code == 401

        # Login with recovered password & test change-password + logout-all
        login2 = client.post(
            "/auth/login",
            data={"username": "safe_dev", "password": "RecoveredStrong!2"},
        )
        assert login2.status_code == 200
        tok2 = login2.json()["access_token"]

        cp = client.post(
            "/auth/change-password",
            headers={"Authorization": f"Bearer {tok2}"},
            json={"current_password": "RecoveredStrong!2", "new_password": "FinalStrong!4"},
        )
        assert cp.status_code == 200
        # Old Bearer token revoked, fresh cookie still works
        assert client.get("/users/me", headers={"Authorization": f"Bearer {tok2}"}).status_code == 401
        assert client.get("/users/me").status_code == 200

        # Regenerate recovery codes replaces old codes with 6 fresh ones
        regen = client.post(
            "/auth/recovery-codes/regenerate",
            json={"current_password": "FinalStrong!4"},
        )
        assert regen.status_code == 200
        assert len(regen.json()["recovery_codes"]) == 6

        # Logout all devices clears cookie and invalidates session
        la = client.post("/auth/logout-all")
        assert la.status_code == 200
        assert client.get("/users/me").status_code == 401


def test_workspace_secrets_encrypted_at_rest_and_legacy_readable(client, db_session):
    from sqlalchemy import text
    from app.core.crypto import ENC_PREFIX
    from app.models.workspace import Workspace

    _, headers = _make_user(db_session, "crypto_owner")
    raw_hook = "https://discord.com/api/webhooks/12345/SUPER_SECRET_HOOK"
    with patch("app.services.alerts.validate_webhook_url", return_value=None):
        ws = client.post(
            "/workspaces/",
            headers=headers,
            json={"name": "CryptoWS", "slug": "crypto-ws", "alert_webhook_url": raw_hook},
        ).json()

    raw_row = db_session.execute(
        text("SELECT signing_secret, alert_webhook_url FROM workspaces WHERE id = :id"),
        {"id": ws["id"]},
    ).fetchone()
    assert raw_row[0].startswith(ENC_PREFIX)
    assert raw_row[1].startswith(ENC_PREFIX)
    assert "whsec_" not in raw_row[0]
    assert "SUPER_SECRET_HOOK" not in raw_row[1]

    # ORM decrypts transparently
    db_session.expire_all()
    ws_obj = db_session.query(Workspace).filter(Workspace.id == ws["id"]).first()
    assert ws_obj.signing_secret.startswith("whsec_")
    assert ws_obj.alert_webhook_url == raw_hook

    # Legacy plaintext row remains readable without error
    db_session.execute(
        text("UPDATE workspaces SET signing_secret = :s WHERE id = :id"),
        {"s": "whsec_legacy_plaintext", "id": ws["id"]},
    )
    db_session.commit()
    db_session.expire_all()
    ws_legacy = db_session.query(Workspace).filter(Workspace.id == ws["id"]).first()
    assert ws_legacy.signing_secret == "whsec_legacy_plaintext"


def test_lockout_fails_closed_in_prod_nonce_replay_and_legacy_recovery(
    client, db_session, monkeypatch
):
    import json
    from unittest.mock import MagicMock
    from redis.exceptions import RedisError
    from app.api.auth import _hash_recovery_code, _legacy_hash_recovery_code
    from app.services.signing import sign_upstream_request, verify_upstream_signature

    # 1. Lockout check fails closed (503) in production if Redis is down
    _make_user(db_session, "prod_lock_user")
    failing_redis = MagicMock()
    failing_redis.incr.return_value = 1
    failing_redis.expire.return_value = True
    failing_redis.ttl.side_effect = RedisError("redis down")
    monkeypatch.setenv("ENV", "production")
    with patch("app.api.auth.redis_client", failing_redis):
        resp = client.post(
            "/auth/login",
            data={"username": "prod_lock_user", "password": "StrongPassword!1"},
        )
        assert resp.status_code == 503
    monkeypatch.delenv("ENV", raising=False)

    # 2. HMAC intra-30s replay nonce rejects duplicate request ID
    seen: set[str] = set()

    class NonceRedis:
        def set(self, key, value, nx=False, ex=None):
            if nx and key in seen:
                return None
            seen.add(key)
            return True

    ts, sig = sign_upstream_request("whsec_test", "GET", "/orders", request_id="req-once-1")
    with patch("app.core.redis.redis_client", NonceRedis()):
        assert verify_upstream_signature(
            "whsec_test", "GET", "/orders", "req-once-1", ts, sig, enforce_nonce=True
        ) is True
        # Exact same signed request replayed within 30s is rejected!
        assert verify_upstream_signature(
            "whsec_test", "GET", "/orders", "req-once-1", ts, sig, enforce_nonce=True
        ) is False

    # 3. Recovery code hash is HMAC-peppered, and legacy SHA-256 hash still verifies
    user, _ = _make_user(db_session, "legacy_rec_user")
    code = "ABCD-EFGH"
    assert _hash_recovery_code(user.id, code) != _legacy_hash_recovery_code(user.id, code)
    user.recovery_code_hashes = json.dumps([_legacy_hash_recovery_code(user.id, code)])
    db_session.commit()
    fake_redis = FakeRedis()
    with patch("app.api.auth.redis_client", fake_redis):
        rec = client.post(
            "/auth/recover",
            json={
                "identifier": "legacy_rec_user",
                "recovery_code": code,
                "new_password": "NewStrongPassword!9",
            },
        )
        assert rec.status_code == 200
        assert rec.json()["remaining_recovery_codes"] == 0
