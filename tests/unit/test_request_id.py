# tests/unit/test_request_id.py
"""Tests for request ID middleware and its propagation to responses and error handling."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.middleware.request_id import request_id_ctx, get_current_request_id
from app.main import app

# Add a temporary endpoint that raises an exception to trigger the error handler
@app.get("/test-error")
async def trigger_error_endpoint():
    raise RuntimeError("unexpected failure")

client = TestClient(app)

def test_request_id_header_present():
    response = client.get("/")
    assert response.status_code == 200
    assert "X-Request-Id" in response.headers
    # Ensure the request ID is a non‑empty string
    rid = response.headers["X-Request-Id"]
    assert isinstance(rid, str) and len(rid) > 0

def test_error_response_contains_request_id():
    response = client.get("/test-error")
    assert response.status_code == 500
    json_body = response.json()
    assert "request_id" in json_body
    # The request_id in the body should match the header sent back
    assert json_body["request_id"] == response.headers.get("X-Request-Id")
