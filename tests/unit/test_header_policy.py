# tests/unit/test_header_policy.py
"""Unit tests for the header sanitisation logic in ``app.services.proxy``.

The proxy must **not** forward hop‑by‑hop, credential, or any header that is not
explicitly whitelisted in ``SAFE_HEADERS``.
"""

import pytest
from starlette.datastructures import Headers
from app.services.proxy import _sanitize_headers, SAFE_HEADERS, HOP_BY_HOP, CREDENTIAL_HEADERS

@pytest.fixture
def sample_headers():
    return {
        "Accept": "application/json",
        "User-Agent": "test-client",
        "X-Custom-Header": "allowed",
        "Connection": "keep-alive",
        "Authorization": "Bearer secret",
        "Cookie": "session=abcd",
        "X-Forwarded-For": "1.2.3.4",
        "X-Real-IP": "5.6.7.8",
        "Unexpected": "value",
    }

def test_sanitize_keeps_safe_headers(sample_headers):
    hdrs = Headers(sample_headers)
    out = _sanitize_headers(hdrs)
    # Only safe whitelisted headers should survive
    for name in SAFE_HEADERS:
        assert name in out or name.title() in out
    # Ensure values are preserved
    assert out.get("Accept") == sample_headers["Accept"]
    assert out.get("User-Agent") == sample_headers["User-Agent"]
    assert out.get("X-Custom-Header") == sample_headers["X-Custom-Header"]

def test_sanitize_strips_hop_by_hop_and_credentials(sample_headers):
    hdrs = Headers(sample_headers)
    out = _sanitize_headers(hdrs)
    for name in HOP_BY_HOP | CREDENTIAL_HEADERS:
        assert name not in (k.lower() for k in out)
    # Unexpected header not in whitelist should also be dropped
    assert "Unexpected" not in out
