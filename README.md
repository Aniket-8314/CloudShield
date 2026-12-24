# CloudShield — Zero-Trust Secure Access Gateway & Developer Portal

[![CI](https://github.com/Aniket-8314/CloudShield/actions/workflows/ci.yml/badge.svg)](https://github.com/Aniket-8314/CloudShield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**CloudShield** is a self-serve, multi-tenant **Zero-Trust Secure Access Gateway** built with FastAPI, PostgreSQL, Redis, HTTPX, and Docker. Developers can register in the built-in web dashboard (`/dashboard`), connect their backend origins (Render, Railway, VPS), issue hashed API keys, configure RBAC policies, verify anti-bypass HMAC signatures, and monitor live security analytics — all at zero cost on free-tier infrastructure.

---

## Example Deployment Pattern

- **Frontend:** Hosted on Vercel / Netlify / mobile app (`https://my-app.vercel.app`)
- **Gateway:** CloudShield deployed on Render / Railway / Docker (`https://your-gateway.onrender.com/dashboard`)
- **Backend:** Any protected FastAPI / Express / Go API (`https://my-api.onrender.com`)
  - Direct bypass attempt `GET https://my-api.onrender.com/` → **`403 Forbidden`** (`{"detail":"Direct backend access forbidden"}`)
  - Authenticated gateway call via `https://your-gateway.onrender.com/g/my-app/...` → **`200 OK`** with `X-Request-Id`, `X-Cache`, `X-Circuit-Breaker`, and SQL audit logging (`ALLOW | policy_allowed:api_key`)

---

## Architecture

```text
  Browser (Vercel / SPA / Client)
              │
              ▼  HTTPS + X-API-Key or Bearer JWT
  ┌──────────────────────────────────────────────────────────┐
  │                 CloudShield Gateway                      │
  │                                                          │
  │  1. Request ID (X-Request-Id) & 6 MiB Size Cap           │
  │  2. Kill Switch (Maintenance Mode 503)                   │
  │  3. Mini Fail2Ban (Auto IP Temp-Ban in Redis)            │
  │  4. Strict Per-Workspace CORS Origin Lock                │
  │  5. Auth: Hashed API Key or JWT + Live Membership Check  │
  │  6. Workspace-Scoped Redis Rate Limiter (503 Fail-Closed)│
  │  7. Wildcard, Priority-Ordered Default-Deny RBAC Engine  │
  │  8. Redis GET Response Cache (X-Cache: HIT / MISS)       │
  │  9. Circuit Breaker (CLOSED → OPEN → HALF_OPEN)          │
  │ 10. SSRF Validation + HMAC-SHA256 Origin Signing         │
  │ 11. Audit Log (PostgreSQL) + Discord/Telegram Alerts     │
  └──────────────┬─────────────────────────┬─────────────────┘
                 │ Primary                 │ Failover (when OPEN)
                 ▼                         ▼
         Primary Backend            Backup Backend
     (verifies X-CloudShield-*)   (verifies X-CloudShield-*)
```

---

## Features

### Zero-Trust Security
- **JWT + Instant Revocation:** Live DB membership checks and hashed `cs_live_...` API keys (SHA-256 + constant-time compare, shown once in a dismissible modal pop-up, revocable immediately).
- **HMAC-SHA256 Anti-Bypass Origin Signing:** Every forwarded request is signed (`X-CloudShield-Timestamp`, `X-CloudShield-Request-Id`, `X-CloudShield-Signature`) with a 30s replay window. Copy-paste Express.js and FastAPI verification middleware included in the dashboard.
- **SSRF & Proxy Hardening:** Blocks private/metadata CIDRs (`10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, etc.), enforces HTTPS-only upstreams in production, validates cross-host `3xx` redirects, strips credential/hop-by-hop headers (with optional per-workspace `forward_authorization` for apps with their own JWT login), and caps request/response payloads at `6 MiB`.
- **Mini Fail2Ban:** Automatic temporary IP bans in Redis after repeated `401`/`403`/`429` hits, with live banned-IP list and one-click unban.
- **Live Security Posture Checker:** One-click workspace audit (`GET /workspaces/{id}/security-check`) probing direct bypass protection, HTTPS, CORS lock, policy hygiene, API key expiry, and rate limits — scored **0–100 (Grade A–F)**.

### Resilience & Free-Tier Optimization
- **Circuit Breaker:** `CLOSED → OPEN → HALF_OPEN` state machine in Redis with manual reset.
- **Primary + Backup Upstream Failover:** Automatically routes traffic to a backup backend (`X-CloudShield-Upstream: backup`) when the primary trips `OPEN` or times out.
- **Redis `GET` Response Cache:** Per-workspace caching with TTL, isolated by workspace/role/auth-context hash, `X-Cache: HIT/MISS`, and one-click purge.
- **Cold-Start Warmer:** Optional 12-minute keep-alive ping to free-tier `/health` endpoints + manual **Warm Up Now** button with latency display.
- **One-Click Kill Switch:** Instant per-workspace `503 Maintenance Mode`.

### Observability & Developer Portal (`/dashboard`)
- **Dark / Light Mode UI:** Modern tech grid theme with sun/moon icon toggle (`localStorage`-persisted).
- **Traffic Analytics & Audit Logs:** KPI summary cards (`Total`, `Allowed`, `Blocked`, `429`, `Cache Hits`), 12-hour traffic trend chart, top requested routes, live search/filter (`ALLOW`/`DENY`/route/`request_id`), and **Export CSV**.
- **Free Attack Alerts:** Discord and Telegram webhook alerts with 5-minute cooldown and **Send Test Alert** button.
- **Embeddable README Badge:** Dynamic SVG badge at `/badge/{workspace_slug}.svg` displaying the workspace's latest security grade.

---

## Tech Stack

- **Backend:** Python 3.11, FastAPI, Starlette, Uvicorn, SQLAlchemy 2.x, HTTPX, Pydantic v2
- **Data & Caching:** PostgreSQL (`psycopg` v3; SQLite fallback for local dev), Redis 7
- **Security:** JWT (`python-jose`), `bcrypt` (`passlib`), HMAC-SHA256, SHA-256 hashed API keys
- **Frontend Portal:** Zero-build single-page HTML/CSS/JS dashboard served at `/dashboard`
- **Deployment & Testing:** Docker, Docker Compose, Render Blueprint ([render.yaml](render.yaml)), `pytest`

---

## Quickstart

### 1. Run Locally with Docker Compose

```bash
git clone https://github.com/Aniket-8314/CloudShield.git
cd CloudShield
docker compose up -d --build
```

- **Developer Dashboard:** `http://127.0.0.1:8000/dashboard`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`
- **Health Check:** `http://127.0.0.1:8000/health`

### 2. Deploy Free on Render (One-Click Blueprint)

1. Go to [Render Dashboard](https://dashboard.render.com) → **New +** → **Blueprint**.
2. Connect this repository — Render reads [render.yaml](render.yaml) and provisions:
   - `cloudshield-gateway` (Docker Web Service, `ENV=production`, auto-generated `SECRET_KEY`, `/health` check)
   - `cloudshield-db` (PostgreSQL)
   - `cloudshield-redis` (Key Value / Redis)

### 3. Run the Automated Test Suite

```bash
pip install -r requirements.txt
pytest -v
```

*(Covers authentication, workspace isolation, membership revocation, API keys, wildcard RBAC, HMAC origin signing, Redis rate limiting & `503` outages, circuit breaker, `GET` response cache, traffic analytics, security posture checks, Fail2Ban IP bans, kill switch, backup failover, CSV export, keep-alive warm-up, header sanitization, request IDs, and SVG badges.)*

---

## License

MIT License
