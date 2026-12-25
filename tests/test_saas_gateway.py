import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base, get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.api_key import ApiKey
from app.models.audit import AuditLog
from app.models.user import User
from app.services.signing import verify_upstream_signature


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

    def incr(self, key: str) -> int:
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]

    def expire(self, key: str, ttl: int) -> bool:
        return True

    def get(self, key: str):
        return self.kv.get(key)

    def set(self, key: str, value: str, ex=None) -> bool:
        self.kv[key] = str(value)
        return True

    def delete(self, *keys):
        for key in keys:
            self.kv.pop(key, None)
        return True


def _create_user_headers(db_session, username="dev1", role="user"):
    user = User(
        username=username,
        email=f"{username}@example.com",
        hashed_password=hash_password("pass1234"),
        role=role,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    token = create_access_token({"sub": str(user.id)})
    return user, {"Authorization": f"Bearer {token}"}


def test_dashboard_served(client):
    resp = client.get("/dashboard")
    assert resp.status_code == 200
    assert "CloudShield" in resp.text

    home = client.get("/")
    assert home.status_code == 200
    assert "Request Pipeline" in home.text

    guide = client.get("/guide")
    assert guide.status_code == 200
    assert "Step-by-Step Setup Guide" in guide.text

    status_resp = client.get("/api/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["status"] == "running"


def test_self_serve_workspace_api_key_wildcard_policy_and_hmac_proxy(client, db_session):
    user, headers = _create_user_headers(db_session, "founder")

    # 1. Create workspace with locked CORS origin
    ws_resp = client.post(
        "/workspaces/",
        headers=headers,
        json={
            "name": "Acme Shop",
            "slug": "acme-shop",
            "allowed_origins": "https://acme.vercel.app",
            "rate_limit_per_minute": 25,
        },
    )
    assert ws_resp.status_code == 201
    ws = ws_resp.json()
    ws_id = ws["id"]
    assert ws["gateway_path"] == "/g/acme-shop"

    # 2. Register upstream (mock DNS to public IP)
    with patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]):
        up_resp = client.post(
            f"/workspaces/{ws_id}/upstreams",
            headers=headers,
            json={"url": "https://acme-backend.onrender.com"},
        )
    assert up_resp.status_code == 201

    # 3. Add wildcard policy allowing GET /api/* for member
    pol_resp = client.post(
        f"/workspaces/{ws_id}/policies",
        headers=headers,
        json={
            "name": "Allow API GET",
            "role": "member",
            "resource": "/api/*",
            "action": "GET",
            "effect": "ALLOW",
            "priority": 10,
        },
    )
    assert pol_resp.status_code == 201

    # 4. Generate API key (raw key shown once, stored hashed)
    key_resp = client.post(
        f"/workspaces/{ws_id}/api-keys",
        headers=headers,
        json={"name": "vercel-app", "role": "member"},
    )
    assert key_resp.status_code == 201
    raw_key = key_resp.json()["raw_key"]
    key_id = key_resp.json()["id"]
    assert raw_key.startswith("cs_live_")

    stored_key = db_session.query(ApiKey).filter(ApiKey.id == key_id).first()
    assert stored_key is not None
    assert stored_key.key_hash != raw_key

    # 5. Fetch signing secret for backend verification check
    sec_resp = client.get(f"/workspaces/{ws_id}/secret", headers=headers)
    assert sec_resp.status_code == 200
    signing_secret = sec_resp.json()["signing_secret"]

    # 6. Proxy request through /g/acme-shop/api/orders using X-API-Key & allowed Origin
    fake_redis = FakeRedis()
    mock_upstream_resp = MagicMock()
    mock_upstream_resp.status_code = 200
    mock_upstream_resp.content = json.dumps({"orders": [1, 2]}).encode()
    mock_upstream_resp.headers = {"content-type": "application/json"}

    captured = {}

    async def fake_forward(
        method,
        upstream_url,
        path,
        request,
        extra_headers=None,
        query_string="",
        forward_authorization=False,
        pinned_ip=None,
    ):
        captured["method"] = method
        captured["upstream_url"] = upstream_url
        captured["path"] = path
        captured["extra_headers"] = extra_headers
        captured["query_string"] = query_string
        captured["forward_authorization"] = forward_authorization
        captured["pinned_ip"] = pinned_ip
        return mock_upstream_resp

    with (
        patch("app.services.rate_limiter.redis_client", fake_redis),
        patch("app.services.circuit_breaker.redis_client", fake_redis),
        patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]),
        patch("app.services.upstream_manager.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]),
        patch("app.api.gateway.forward_request", side_effect=fake_forward),
    ):
        proxy_resp = client.get(
            "/g/acme-shop/api/orders?limit=5",
            headers={
                "X-API-Key": raw_key,
                "Origin": "https://acme.vercel.app",
            },
        )
        # Also verify Bearer JWT auth works through /g/{slug}/* (no missing-request TypeError)
        jwt_proxy_resp = client.get(
            "/g/acme-shop/api/orders",
            headers={
                **headers,
                "Origin": "https://acme.vercel.app",
            },
        )
    assert jwt_proxy_resp.status_code == 403  # owner is admin, policy allows GET for member; must NOT 500

    assert proxy_resp.status_code == 200
    assert proxy_resp.json() == {"orders": [1, 2]}
    assert proxy_resp.headers.get("Access-Control-Allow-Origin") == "https://acme.vercel.app"

    # Verify HMAC signature attached to forwarded request is valid
    extra = captured["extra_headers"]
    assert captured["path"] == "/api/orders"
    assert captured["query_string"] == "limit=5"
    assert verify_upstream_signature(
        signing_secret=signing_secret,
        method="GET",
        path="/api/orders",
        request_id=extra["X-CloudShield-Request-Id"],
        timestamp=extra["X-CloudShield-Timestamp"],
        signature=extra["X-CloudShield-Signature"],
    )

    # 7. Disallowed Origin is blocked with 403
    bad_origin_resp = client.get(
        "/g/acme-shop/api/orders",
        headers={"X-API-Key": raw_key, "Origin": "https://evil.example.com"},
    )
    assert bad_origin_resp.status_code == 403

    # 8. Unmatched action (POST when only GET allowed) is denied and logged
    with patch("app.services.rate_limiter.redis_client", fake_redis):
        deny_resp = client.post(
            "/g/acme-shop/api/orders",
            headers={"X-API-Key": raw_key},
        )
    assert deny_resp.status_code == 403

    # 9. Revoke API key -> immediately returns 401
    del_resp = client.delete(f"/workspaces/{ws_id}/api-keys/{key_id}", headers=headers)
    assert del_resp.status_code == 204
    revoked_resp = client.get("/g/acme-shop/api/orders", headers={"X-API-Key": raw_key})
    assert revoked_resp.status_code == 401

    # 10. Workspace-scoped audit logs contain ALLOW, policy DENY, and revoked-key DENY entries
    logs_resp = client.get(f"/workspaces/{ws_id}/audit-logs", headers=headers)
    assert logs_resp.status_code == 200
    logs = logs_resp.json()
    assert len(logs) == 4
    decisions = {entry["decision"] for entry in logs}
    reasons = {entry["reason"] for entry in logs}
    assert decisions == {"ALLOW", "DENY"}
    assert "auth_failed" in reasons
    assert "policy_denied:jwt" in reasons


def test_production_rejects_plain_http_upstream(client, db_session, monkeypatch):
    _, headers = _create_user_headers(db_session, "produser")
    ws = client.post(
        "/workspaces/", headers=headers, json={"name": "Prod WS"}
    ).json()

    monkeypatch.setenv("ENV", "production")
    with patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]):
        resp = client.post(
            f"/workspaces/{ws['id']}/upstreams",
            headers=headers,
            json={"url": "http://insecure-backend.onrender.com"},
        )
    assert resp.status_code == 400
    assert "https" in resp.json()["detail"].lower()
