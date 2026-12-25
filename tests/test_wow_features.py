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
from app.models.user import User
from app.services.alerts import (
    _build_webhook_payload,
    should_trigger_attack_alert,
    validate_webhook_url,
)
from app.services.circuit_breaker import (
    FAILURE_THRESHOLD,
    get_circuit_status,
    record_failure,
    reset_circuit,
)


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


class FullFakeRedis:
    def __init__(self):
        self.kv: dict[str, str] = {}
        self.sets: dict[str, set[str]] = {}

    def get(self, key: str):
        return self.kv.get(key)

    def set(self, key: str, value: str, ex=None):
        self.kv[key] = str(value)
        return True

    def incr(self, key: str) -> int:
        val = int(self.kv.get(key, 0)) + 1
        self.kv[key] = str(val)
        return val

    def expire(self, key: str, ttl: int) -> bool:
        return True

    def delete(self, *keys):
        for k in keys:
            self.kv.pop(k, None)
            self.sets.pop(k, None)
        return True

    def sadd(self, key: str, member: str):
        self.sets.setdefault(key, set()).add(member)
        return 1

    def smembers(self, key: str):
        return self.sets.get(key, set())


def _setup_workspace(client, db_session, **ws_overrides):
    user = User(
        username="owner_wow",
        email="owner_wow@example.com",
        hashed_password=hash_password("pass1234"),
        role="user",
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    headers = {"Authorization": f"Bearer {create_access_token({'sub': str(user.id)})}"}

    ws_payload = {
        "name": "WowApp",
        "slug": "wow-app",
        "allowed_origins": "https://wow.vercel.app",
        "rate_limit_per_minute": 60,
        "cache_enabled": True,
        "cache_ttl_seconds": 30,
        **ws_overrides,
    }
    ws = client.post("/workspaces/", headers=headers, json=ws_payload).json()
    ws_id = ws["id"]

    with patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]):
        client.post(
            f"/workspaces/{ws_id}/upstreams",
            headers=headers,
            json={"url": "https://wow-backend.onrender.com"},
        )

    client.post(
        f"/workspaces/{ws_id}/policies",
        headers=headers,
        json={
            "name": "Allow Analytics",
            "role": "member",
            "resource": "/analytics/*",
            "action": "GET",
            "effect": "ALLOW",
            "priority": 10,
        },
    )
    key_resp = client.post(
        f"/workspaces/{ws_id}/api-keys",
        headers=headers,
        json={"name": "frontend", "role": "member", "expires_in_days": 90},
    )
    raw_key = key_resp.json()["raw_key"]
    return ws, headers, raw_key


def test_response_cache_hit_miss_and_analytics(client, db_session):
    ws, headers, raw_key = _setup_workspace(client, db_session)
    fake_redis = FullFakeRedis()

    call_count = 0
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.content = json.dumps({"total": 42}).encode()
    mock_resp.headers = {"content-type": "application/json"}

    async def fake_forward(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        return mock_resp

    with (
        patch("app.services.rate_limiter.redis_client", fake_redis),
        patch("app.services.response_cache.redis_client", fake_redis),
        patch("app.services.circuit_breaker.redis_client", fake_redis),
        patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]),
        patch("app.services.upstream_manager.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]),
        patch("app.api.gateway.forward_request", side_effect=fake_forward),
    ):
        r1 = client.get("/g/wow-app/analytics/summary", headers={"X-API-Key": raw_key})
        r2 = client.get("/g/wow-app/analytics/summary", headers={"X-API-Key": raw_key})
        r_deny = client.get("/g/wow-app/secret", headers={"X-API-Key": raw_key})

        assert r1.status_code == 200 and r1.headers.get("X-Cache") == "MISS"
        assert r2.status_code == 200 and r2.headers.get("X-Cache") == "HIT"
        assert r_deny.status_code == 403
        assert call_count == 1  # Second GET served from Redis cache!

        # Analytics reflects all 3 requests including cache hit & deny
        analytics = client.get(f"/workspaces/{ws['id']}/analytics", headers=headers).json()
        assert analytics["total_requests"] == 3
        assert analytics["allowed"] == 2
        assert analytics["denied"] == 1
        assert analytics["cache_hits"] == 1
        assert analytics["circuit_breaker"]["state"] == "CLOSED"

        # Purge cache clears stored entries
        purged = client.post(f"/workspaces/{ws['id']}/cache/purge", headers=headers).json()
        assert purged["cleared_entries"] == 1


def test_circuit_breaker_trips_open_and_resets(client, db_session):
    ws, headers, raw_key = _setup_workspace(client, db_session, cache_enabled=False)
    fake_redis = FullFakeRedis()

    with patch("app.services.circuit_breaker.redis_client", fake_redis):
        for _ in range(FAILURE_THRESHOLD):
            state = record_failure(ws["id"])
        assert state == "OPEN"
        assert get_circuit_status(ws["id"])["state"] == "OPEN"

        with (
            patch("app.services.rate_limiter.redis_client", fake_redis),
            patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]),
        ):
            blocked = client.get("/g/wow-app/analytics/summary", headers={"X-API-Key": raw_key})
            assert blocked.status_code == 503
            assert blocked.headers.get("X-Circuit-Breaker") == "OPEN"

        reset_resp = client.post(f"/workspaces/{ws['id']}/circuit-breaker/reset", headers=headers)
        assert reset_resp.status_code == 200
        assert reset_resp.json()["state"] == "CLOSED"


def test_security_posture_check_scores_protected_vs_exposed(client, db_session):
    ws, headers, _ = _setup_workspace(client, db_session)

    # Protected backend returns 403 on unsigned direct call -> 100/100 Grade A
    resp_403 = MagicMock()
    resp_403.status_code = 403
    mock_client_ok = AsyncMock()
    mock_client_ok.__aenter__.return_value.get = AsyncMock(return_value=resp_403)

    with (
        patch("app.services.security_check.validate_upstream_url", return_value=None),
        patch("app.services.security_check.httpx.AsyncClient", return_value=mock_client_ok),
    ):
        report = client.get(f"/workspaces/{ws['id']}/security-check", headers=headers).json()
    assert report["score"] == 100
    assert report["grade"] == "A"

    # Unprotected backend returns 200 on unsigned direct call -> fails anti_bypass
    resp_200 = MagicMock()
    resp_200.status_code = 200
    mock_client_bad = AsyncMock()
    mock_client_bad.__aenter__.return_value.get = AsyncMock(return_value=resp_200)

    with (
        patch("app.services.security_check.validate_upstream_url", return_value=None),
        patch("app.services.security_check.httpx.AsyncClient", return_value=mock_client_bad),
    ):
        report_bad = client.get(f"/workspaces/{ws['id']}/security-check", headers=headers).json()
    assert report_bad["score"] == 75
    anti = next(c for c in report_bad["checks"] if c["id"] == "anti_bypass")
    assert anti["status"] == "fail"


def test_attack_alert_validation_and_cooldown():
    fake_redis = FullFakeRedis()

    # Rejects non-HTTPS webhook
    with pytest.raises(Exception) as exc_info:
        validate_webhook_url("http://discord.com/api/webhooks/123/abc")
    assert exc_info.value.status_code == 400

    # Formats Discord and Telegram payloads properly
    assert "content" in _build_webhook_payload("https://discord.com/api/webhooks/1/a", "hi")
    assert "text" in _build_webhook_payload("https://api.telegram.org/bot123/sendMessage", "hi")

    # Triggers once when threshold reached, then respects cooldown
    with patch("app.services.alerts.redis_client", fake_redis):
        assert should_trigger_attack_alert(1, threshold=3)[0] is False
        assert should_trigger_attack_alert(1, threshold=3)[0] is False
        assert should_trigger_attack_alert(1, threshold=3)[0] is True
        assert should_trigger_attack_alert(1, threshold=3)[0] is False
