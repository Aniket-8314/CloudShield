# CloudShield

[![CI](https://github.com/Aniket-8314/CloudShield/actions/workflows/ci.yml/badge.svg)](https://github.com/Aniket-8314/CloudShield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

CloudShield is a Zero-Trust-inspired secure access gateway built with
FastAPI, PostgreSQL, Redis, Docker and JWT authentication.

The system authenticates users, evaluates access policies, applies
rate limits, records security audit logs, and securely forwards
authorized requests to internal services.

---

## Architecture

    Client
    |
    v
    CloudShield Gateway :8000
    |
    +--> JWT Authentication
    |
    +--> Redis Rate Limiting
    |
    +--> Policy Engine
    |
    +--> Audit Logging
    |       |
    |       v
    |   PostgreSQL
    |
    v
    Reverse Proxy
    |
    v
    Internal Backend :9000


Supporting Services:

Redis       -> Rate limiting
PostgreSQL  -> Users, policies and audit logs
Backend     -> Internal service
Docker      -> Containerization
Docker Compose -> Service orchestration

---

## Features

- JWT-based authentication
- Role-based access control
- Policy-based authorization
- Redis-backed rate limiting
- Reverse proxy / gateway
- PostgreSQL persistence
- Security audit logging
- Admin-only audit log access
- Security response headers
- Dockerized services
- Automated tests

---

## Technology Stack

### Backend

- Python
- FastAPI
- SQLAlchemy
- HTTPX

### Security

- JWT
- bcrypt
- Role-based access control
- Policy-based authorization
- Rate limiting
- Audit logging

### Infrastructure

- Docker
- Docker Compose
- PostgreSQL
- Redis

### Testing

- pytest
- FastAPI TestClient

---

## Request Flow

A request to a protected internal resource follows this flow:

1. Client sends a request.
2. JWT authentication verifies the user's identity.
3. Redis checks the user's request rate.
4. Policy engine evaluates the user's role, resource and action.
5. The request is allowed or denied.
6. The decision is recorded in the audit log.
7. Authorized requests are forwarded to the internal service.
8. The internal service returns the response through the gateway.

---

## Example

Request:

GET /gateway/internal/data

Authentication:
JWT Bearer Token

Authorization:

Role: user
Resource: /internal/data
Action: GET

If the policy allows the request:

    ALLOW
    |
    v
    Reverse Proxy
    |
    v
    Internal Service

If the policy denies the request:

    DENY
    |
    v
    HTTP 403

The decision is recorded in PostgreSQL.

---

## Running Locally

### 1. Clone the repository

```bash
git clone https://github.com/Aniket-8314/CloudShield
cd cloudshield
```

### 2. Run with Docker Compose

```bash
docker compose up -d --build
```

### 3. Run the Test Suite

```bash
pip install -r requirements.txt
pytest -v
```

*(16 automated tests covering authentication, workspace isolation, policy evaluation, header sanitization, request IDs, and gateway routing.)*

---

## Key Design Decisions

- **Fail-closed rate limiting:** Redis outages raise HTTP `503` instead of silently allowing unthrottled traffic, and keys are namespaced per workspace (`rate_limit:{workspace_id}:user:{user_id}`).
- **Multi-tenant policy engine:** Policies are scoped by `workspace_id`, `role`, `resource`, and `action`, evaluated in descending priority order.
- **Header sanitization on proxy:** Hop-by-hop headers (`connection`, `upgrade`, etc.) and credential headers (`authorization`, `cookie`, `x-forwarded-for`, `x-real-ip`) are stripped before forwarding to upstream services; only an explicit allowlist is forwarded.
- **Request tracing & payload guards:** Middleware attaches request IDs, sets security response headers, and enforces request size limits.
