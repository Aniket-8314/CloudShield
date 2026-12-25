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
from app.services.circuit_breaker import FAILURE_THRESHOLD, record_failure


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

    def ttl(self, key: str) -> int:
        return 600 if key in self.kv else -2

    def delete(self, *keys):
        for k in keys:
            self.kv.pop(k, None)
            self.sets.pop(k, None)
        return True

    def sadd(self, key: str, member: str):
        self.sets.setdefault(key, set()).add(member)
        return 1

    def srem(self, key: str, member: str):
        self.sets.get(key, set()).discard(member)
        return 1

    def smembers(self, key: str):
        return self.sets.get(key, set())


def _create_ws(client, db_session, **overrides):
    user = User(
        username="enh_user",
        email="enh@example.com",
        hashed_password=hash_password("pass1234"),
        role="user",
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    headers = {"Authorization": f"Bearer {create_access_token({'sub': str(user.id)})}"}

    with patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]):
        ws = client.post(
            "/workspaces/",
            headers=headers,
            json={
                "name": "EnhWS",
                "slug": "enh-ws",
                "allowed_origins": "https://enh.vercel.app",
                **overrides,
            },
        ).json()
        ws_id = ws["id"]
        client.post(
            f"/workspaces/{ws_id}/upstreams",
            headers=headers,
            json={"url": "https://primary.onrender.com"},
        )

    client.post(
        f"/workspaces/{ws_id}/policies",
        headers=headers,
        json={
            "name": "Allow Data",
            "role": "member",
            "resource": "/data",
            "action": "GET",
            "effect": "ALLOW",
            "priority": 10,
        },
    )
    raw_key = client.post(
        f"/workspaces/{ws_id}/api-keys",
        headers=headers,
        json={"name": "client", "role": "member", "expires_in_days": 30},
    ).json()["raw_key"]
    return ws, headers, raw_key


def test_kill_switch_maintenance_mode(client, db_session):
    ws, headers, raw_key = _create_ws(client, db_session, maintenance_mode=True)
    resp = client.get("/g/enh-ws/data", headers={"X-API-Key": raw_key})
    assert resp.status_code == 503
    assert resp.headers.get("X-CloudShield-Maintenance") == "active"

    # Badge reflects maintenance mode
    badge = client.get("/badge/enh-ws.svg")
    assert badge.status_code == 200
    assert "image/svg+xml" in badge.headers["content-type"]
    assert "Maintenance" in badge.text


def test_mini_fail2ban_bans_lists_and_unbans(client, db_session):
    ws, headers, _ = _create_ws(
        client, db_session, auto_ban_enabled=True, auto_ban_threshold=3, auto_ban_minutes=10
    )
    fake_redis = FullFakeRedis()

    with patch("app.services.ip_ban.redis_client", fake_redis):
        for _ in range(3):
            r = client.get(
                "/g/enh-ws/data",
                headers={"X-Forwarded-For": "203.0.113.9", "X-API-Key": "cs_live_wrong"},
            )
            assert r.status_code == 401

        banned_resp = client.get(
            "/g/enh-ws/data",
            headers={"X-Forwarded-For": "203.0.113.9", "X-API-Key": "cs_live_wrong"},
        )
        assert banned_resp.status_code == 403
        assert "fail2ban" in banned_resp.json()["detail"].lower()

        listed = client.get(f"/workspaces/{ws['id']}/banned-ips", headers=headers).json()
        assert len(listed) == 1 and listed[0]["ip"] == "203.0.113.9"

        unban = client.delete(f"/workspaces/{ws['id']}/banned-ips/203.0.113.9", headers=headers)
        assert unban.status_code == 204
        assert client.get(f"/workspaces/{ws['id']}/banned-ips", headers=headers).json() == []


def test_backup_upstream_failover_when_circuit_open(client, db_session):
    with patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]):
        ws, headers, raw_key = _create_ws(
            client, db_session, backup_upstream_url="https://backup.onrender.com"
        )
    fake_redis = FullFakeRedis()

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.content = json.dumps({"from": "backup"}).encode()
    mock_resp.headers = {"content-type": "application/json"}
    captured_urls = []

    async def fake_forward(method, upstream_url, *args, **kwargs):
        captured_urls.append(upstream_url)
        return mock_resp

    with (
        patch("app.services.circuit_breaker.redis_client", fake_redis),
        patch("app.services.rate_limiter.redis_client", fake_redis),
        patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]),
        patch("app.services.upstream_manager.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]),
        patch("app.api.gateway.forward_request", side_effect=fake_forward),
    ):
        for _ in range(FAILURE_THRESHOLD):
            record_failure(ws["id"])

        resp = client.get("/g/enh-ws/data", headers={"X-API-Key": raw_key})
        assert resp.status_code == 200
        assert resp.headers.get("X-CloudShield-Upstream") == "backup"
        assert captured_urls == ["https://backup.onrender.com"]


def test_audit_search_csv_export_warmup_and_badge_grade(client, db_session):
    ws, headers, raw_key = _create_ws(client, db_session)
    fake_redis = FullFakeRedis()

    with patch("app.services.rate_limiter.redis_client", fake_redis):
        client.get("/g/enh-ws/forbidden-path", headers={"X-API-Key": raw_key})

    # Search & filter audit logs
    denied = client.get(
        f"/workspaces/{ws['id']}/audit-logs?decision=DENY&search=forbidden",
        headers=headers,
    ).json()
    assert len(denied) == 1

    # Export CSV
    csv_resp = client.get(
        f"/workspaces/{ws['id']}/audit-logs/export?decision=DENY",
        headers=headers,
    )
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "/forbidden-path" in csv_resp.text

    # Warm-up endpoint
    warm_mock_resp = MagicMock()
    warm_mock_resp.status_code = 200
    mock_warm_client = AsyncMock()
    mock_warm_client.__aenter__.return_value.get = AsyncMock(return_value=warm_mock_resp)
    with (
        patch("app.services.keep_alive.validate_upstream_url", return_value=None),
        patch("app.services.keep_alive.httpx.AsyncClient", return_value=mock_warm_client),
    ):
        warm = client.post(f"/workspaces/{ws['id']}/warm-up", headers=headers).json()
    assert warm["warm"] is True and warm["status_code"] == 200

    # Security check updates workspace grade & badge SVG reflects it
    sec_resp = MagicMock()
    sec_resp.status_code = 403
    mock_sec_client = AsyncMock()
    mock_sec_client.__aenter__.return_value.get = AsyncMock(return_value=sec_resp)
    with (
        patch("app.services.security_check.validate_upstream_url", return_value=None),
        patch("app.services.security_check.httpx.AsyncClient", return_value=mock_sec_client),
    ):
        report = client.get(f"/workspaces/{ws['id']}/security-check", headers=headers).json()
    assert report["score"] == 100

    badge = client.get("/badge/enh-ws.svg")
    assert badge.status_code == 200
    assert "Grade A (100)" in badge.text
