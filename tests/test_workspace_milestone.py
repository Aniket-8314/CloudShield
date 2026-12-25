from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import RedisError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base, get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.audit import AuditLog
from app.models.membership import Membership
from app.models.policy import Policy
from app.models.upstream import Upstream
from app.models.user import User
from app.models.workspace import Workspace
from app.services.rate_limiter import RATE_LIMIT, check_rate_limit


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


def _seed_workspaces(db):
    ws1 = Workspace(name="workspace-one")
    ws2 = Workspace(name="workspace-two")
    db.add_all([ws1, ws2])
    db.flush()

    user1 = User(
        username="alice",
        email="alice@example.com",
        hashed_password=hash_password("secret123"),
        role="user",
        workspace_id=ws1.id,
    )
    user2 = User(
        username="bob",
        email="bob@example.com",
        hashed_password=hash_password("secret123"),
        role="user",
        workspace_id=ws2.id,
    )
    db.add_all([user1, user2])
    db.flush()

    m1 = Membership(user_id=user1.id, workspace_id=ws1.id, role="member")
    m2 = Membership(user_id=user2.id, workspace_id=ws2.id, role="member")
    db.add_all([m1, m2])

    up1 = Upstream(workspace_id=ws1.id, url="https://example.com", is_active=True)
    up2 = Upstream(workspace_id=ws2.id, url="https://example.org", is_active=True)
    db.add_all([up1, up2])

    p1 = Policy(
        name="WS1 Allow",
        workspace_id=ws1.id,
        role="member",
        resource=f"/{ws1.id}/internal/data",
        action="GET",
        effect="ALLOW",
        priority=10,
        enabled=True,
    )
    db.add(p1)
    db.commit()
    return ws1, ws2, user1, user2, m1, m2, up1, up2


def _auth_header(user: User) -> dict[str, str]:
    token = create_access_token({"sub": str(user.id)})
    return {"Authorization": f"Bearer {token}"}


class FakeRedis:
    def __init__(self):
        self.counts: dict[str, int] = {}
        self.expiries: dict[str, int] = {}

    def incr(self, key: str) -> int:
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]

    def expire(self, key: str, ttl: int) -> bool:
        self.expiries[key] = ttl
        return True


def test_workspace_isolation_blocks_cross_workspace_access(client, db_session):
    ws1, ws2, user1, user2, *_ = _seed_workspaces(db_session)
    fake_redis = FakeRedis()

    with patch("app.services.rate_limiter.redis_client", fake_redis):
        resp = client.get(
            f"/gateway/{ws2.id}/internal/data",
            headers=_auth_header(user1),
        )
    assert resp.status_code == 403
    assert "not a member" in resp.json()["detail"].lower()


def test_membership_revocation_denies_subsequent_request(client, db_session):
    ws1, ws2, user1, user2, m1, *_ = _seed_workspaces(db_session)
    fake_redis = FakeRedis()
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"ok": True}

    with (
        patch("app.services.rate_limiter.redis_client", fake_redis),
        patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]),
        patch("app.services.upstream_manager.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]),
        patch("app.api.gateway.forward_request", new=AsyncMock(return_value=mock_resp)),
    ):
        allowed_resp = client.get(
            f"/gateway/{ws1.id}/internal/data",
            headers=_auth_header(user1),
        )
        assert allowed_resp.status_code == 200

        # Revoke membership
        db_session.delete(m1)
        db_session.commit()

        revoked_resp = client.get(
            f"/gateway/{ws1.id}/internal/data",
            headers=_auth_header(user1),
        )
        assert revoked_resp.status_code == 403


def test_rate_limit_namespacing_per_workspace():
    fake_redis = FakeRedis()
    with patch("app.services.rate_limiter.redis_client", fake_redis):
        for _ in range(RATE_LIMIT):
            check_rate_limit(user_id=1, workspace_id=101)

        # Workspace 101 is now at limit
        with pytest.raises(Exception) as exc_info:
            check_rate_limit(user_id=1, workspace_id=101)
        assert exc_info.value.status_code == 429

        # Workspace 202 for the same user has an independent counter
        check_rate_limit(user_id=1, workspace_id=202)
        assert fake_redis.counts["rate_limit:101:user:1"] == RATE_LIMIT + 1
        assert fake_redis.counts["rate_limit:202:user:1"] == 1


def test_redis_outage_returns_503(client, db_session):
    ws1, _, user1, *_ = _seed_workspaces(db_session)
    failing_redis = MagicMock()
    failing_redis.incr.side_effect = RedisError("connection refused")

    with patch("app.services.rate_limiter.redis_client", failing_redis):
        resp = client.get(
            f"/gateway/{ws1.id}/internal/data",
            headers=_auth_header(user1),
        )
    assert resp.status_code == 503
    assert "unavailable" in resp.json()["detail"].lower()


def test_audit_log_records_workspace_request_and_upstream_id(client, db_session):
    ws1, ws2, user1, user2, _, _, up1, _ = _seed_workspaces(db_session)
    fake_redis = FakeRedis()
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"data": "secret"}

    with (
        patch("app.services.rate_limiter.redis_client", fake_redis),
        patch("app.services.upstream_manager._resolve_hostname", return_value=["93.184.216.34"]),
        patch("app.services.upstream_manager.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]),
        patch("app.api.gateway.forward_request", new=AsyncMock(return_value=mock_resp)),
    ):
        # 1. ALLOW request in ws1
        resp_allow = client.get(
            f"/gateway/{ws1.id}/internal/data",
            headers=_auth_header(user1),
        )
        assert resp_allow.status_code == 200
        req_id_allow = resp_allow.headers.get("X-Request-Id")
        assert req_id_allow

        # 2. DENY request in ws2 (user2 is a member of ws2, but no ALLOW policy exists)
        resp_deny = client.get(
            f"/gateway/{ws2.id}/internal/data",
            headers=_auth_header(user2),
        )
        assert resp_deny.status_code == 403
        req_id_deny = resp_deny.headers.get("X-Request-Id")
        assert req_id_deny

    logs = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert len(logs) == 2

    allow_log, deny_log = logs
    assert allow_log.decision == "ALLOW"
    assert allow_log.workspace_id == ws1.id
    assert allow_log.upstream_id == up1.id
    assert allow_log.request_id == req_id_allow

    assert deny_log.decision == "DENY"
    assert deny_log.workspace_id == ws2.id
    assert deny_log.upstream_id is None
    assert deny_log.request_id == req_id_deny
