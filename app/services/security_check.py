from urllib.parse import urlparse

import httpx
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.api_key import ApiKey
from app.models.policy import Policy
from app.models.upstream import Upstream
from app.models.workspace import Workspace
from app.services.upstream_manager import validate_upstream_url


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


async def run_workspace_security_check(db: Session, workspace: Workspace) -> dict:
    """Probe and audit a workspace's live security posture (score out of 100)."""
    checks: list[dict] = []

    upstream = (
        db.query(Upstream)
        .filter(Upstream.workspace_id == workspace.id, Upstream.is_active.is_(True))
        .first()
    )

    # 1. Anti-bypass HMAC check (25 pts)
    if not upstream:
        checks.append(
            {
                "id": "anti_bypass",
                "name": "Direct Bypass Protection (HMAC)",
                "status": "warn",
                "points": 0,
                "max_points": 25,
                "detail": "No active backend origin registered yet.",
                "fix": "Add your backend URL in Tab 2 and install the HMAC middleware from Tab 5.",
            }
        )
    else:
        try:
            validate_upstream_url(upstream.url)
            probe_url = f"{upstream.url.rstrip('/')}/"
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(12.0, connect=5.0), follow_redirects=False
            ) as client:
                resp = await client.get(probe_url)
            if resp.status_code in (401, 403):
                checks.append(
                    {
                        "id": "anti_bypass",
                        "name": "Direct Bypass Protection (HMAC)",
                        "status": "pass",
                        "points": 25,
                        "max_points": 25,
                        "detail": f"Direct unsigned probe was blocked with HTTP {resp.status_code}.",
                        "fix": None,
                    }
                )
            else:
                checks.append(
                    {
                        "id": "anti_bypass",
                        "name": "Direct Bypass Protection (HMAC)",
                        "status": "fail",
                        "points": 0,
                        "max_points": 25,
                        "detail": f"Backend responded HTTP {resp.status_code} to an unsigned direct call — attackers can bypass CloudShield!",
                        "fix": "Paste the HMAC middleware from Tab 5 into your backend and set CLOUDSHIELD_SIGNING_SECRET.",
                    }
                )
        except HTTPException as exc:
            checks.append(
                {
                    "id": "anti_bypass",
                    "name": "Direct Bypass Protection (HMAC)",
                    "status": "fail",
                    "points": 0,
                    "max_points": 25,
                    "detail": f"Upstream failed SSRF/URL validation: {exc.detail}",
                    "fix": "Update your backend origin to a valid public HTTPS URL.",
                }
            )
        except httpx.RequestError as exc:
            checks.append(
                {
                    "id": "anti_bypass",
                    "name": "Direct Bypass Protection (HMAC)",
                    "status": "warn",
                    "points": 10,
                    "max_points": 25,
                    "detail": f"Could not reach backend directly ({type(exc).__name__}); it may be cold-starting or private.",
                    "fix": "Retry in a few seconds once the backend is awake.",
                }
            )

    # 2. HTTPS Transport (20 pts)
    if upstream and urlparse(upstream.url).scheme == "https":
        checks.append(
            {
                "id": "https_transport",
                "name": "HTTPS Upstream Encryption",
                "status": "pass",
                "points": 20,
                "max_points": 20,
                "detail": "Upstream uses HTTPS (TLS protected against MITM).",
                "fix": None,
            }
        )
    else:
        checks.append(
            {
                "id": "https_transport",
                "name": "HTTPS Upstream Encryption",
                "status": "fail",
                "points": 0,
                "max_points": 20,
                "detail": "Upstream is missing or not using HTTPS.",
                "fix": "Use an https:// URL for your backend origin.",
            }
        )

    # 3. Locked CORS Origins (15 pts)
    origins = (workspace.allowed_origins or "*").strip()
    if origins and origins != "*" and "*" not in [o.strip() for o in origins.split(",")]:
        checks.append(
            {
                "id": "cors_locked",
                "name": "CORS Origin Lock",
                "status": "pass",
                "points": 15,
                "max_points": 15,
                "detail": f"Restricted to: {origins}",
                "fix": None,
            }
        )
    else:
        checks.append(
            {
                "id": "cors_locked",
                "name": "CORS Origin Lock",
                "status": "warn",
                "points": 5,
                "max_points": 15,
                "detail": "Allowed origins include wildcard '*'.",
                "fix": "Restrict Allowed Frontend Origins in Tab 1 to your exact site URL.",
            }
        )

    # 4. RBAC Policy Hygiene (15 pts)
    policies = (
        db.query(Policy)
        .filter(Policy.workspace_id == workspace.id, Policy.enabled.is_(True))
        .all()
    )
    if not policies:
        checks.append(
            {
                "id": "policies",
                "name": "RBAC Policy Coverage",
                "status": "warn",
                "points": 5,
                "max_points": 15,
                "detail": "No enabled policies (default-deny blocks all requests).",
                "fix": "Add least-privilege ALLOW rules in Tab 3.",
            }
        )
    elif any(p.resource in ("*", "/*") and p.action == "*" and p.effect.upper() == "ALLOW" for p in policies):
        checks.append(
            {
                "id": "policies",
                "name": "RBAC Policy Coverage",
                "status": "warn",
                "points": 10,
                "max_points": 15,
                "detail": "Broad wildcard ALLOW (/*, *) detected — consider scoping per path or method.",
                "fix": "Replace /* with specific prefixes like /issues/* or add higher-priority DENY rules for admin routes.",
            }
        )
    else:
        checks.append(
            {
                "id": "policies",
                "name": "RBAC Policy Coverage",
                "status": "pass",
                "points": 15,
                "max_points": 15,
                "detail": f"{len(policies)} scoped policy rule(s) active.",
                "fix": None,
            }
        )

    # 5. API Key Hygiene (15 pts)
    active_keys = (
        db.query(ApiKey)
        .filter(ApiKey.workspace_id == workspace.id, ApiKey.is_active.is_(True))
        .all()
    )
    non_expiring = [k for k in active_keys if k.expires_at is None]
    if not non_expiring:
        checks.append(
            {
                "id": "api_key_expiry",
                "name": "API Key Expiry Hygiene",
                "status": "pass",
                "points": 15,
                "max_points": 15,
                "detail": "All active API keys have an expiration date configured."
                if active_keys
                else "No active API keys without expiry.",
                "fix": None,
            }
        )
    else:
        checks.append(
            {
                "id": "api_key_expiry",
                "name": "API Key Expiry Hygiene",
                "status": "warn",
                "points": 7,
                "max_points": 15,
                "detail": f"{len(non_expiring)} active key(s) never expire.",
                "fix": "Set 'Expires In (days)' (e.g., 90) when generating new API keys in Tab 4.",
            }
        )

    # 6. Rate Limit Protection (10 pts)
    if 1 <= workspace.rate_limit_per_minute <= 300:
        checks.append(
            {
                "id": "rate_limit",
                "name": "Rate Limit Guardrail",
                "status": "pass",
                "points": 10,
                "max_points": 10,
                "detail": f"Configured at {workspace.rate_limit_per_minute} req/min (fail-closed Redis).",
                "fix": None,
            }
        )
    else:
        checks.append(
            {
                "id": "rate_limit",
                "name": "Rate Limit Guardrail",
                "status": "warn",
                "points": 5,
                "max_points": 10,
                "detail": f"High limit configured ({workspace.rate_limit_per_minute} req/min).",
                "fix": "Lower rate limit to <= 300 req/min for better burst protection.",
            }
        )

    score = sum(c["points"] for c in checks)
    grade = _grade(score)
    workspace.last_security_score = score
    workspace.last_security_grade = grade
    db.commit()
    return {
        "workspace_id": workspace.id,
        "slug": workspace.slug,
        "score": score,
        "max_score": 100,
        "grade": grade,
        "checks": checks,
    }
