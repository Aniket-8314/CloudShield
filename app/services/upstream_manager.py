import ipaddress
import os
import socket
from urllib.parse import urlparse

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.upstream import Upstream

# Simple in-memory DNS cache to avoid repeated lookups
_dns_cache: dict[str, list[str]] = {}


def _resolve_hostname(host: str) -> list[str]:
    """Return a list of IP address strings for *host* using a cache.
    Raises HTTPException(400) on DNS failure.
    """
    if host in _dns_cache:
        return _dns_cache[host]
    try:
        infos = socket.getaddrinfo(host, None)
        ips = list({info[4][0] for info in infos})
        _dns_cache[host] = ips
        return ips
    except socket.gaierror as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unable to resolve upstream host: {host}",
        ) from exc


def _is_ip_forbidden(ip: str) -> bool:
    """Check if *ip* falls into any of the configured forbidden networks."""
    addr = ipaddress.ip_address(ip)
    for net in settings.FORBIDDEN_NETWORKS:
        if addr in ipaddress.ip_network(net):
            return True
    return False


def validate_and_pin_upstream(url: str) -> str:
    """Validate *url* against SSRF/transport rules and return the pinned IP string.

    Resolving and validating once here lets ``forward_request`` connect straight
    to the returned IP (with original ``Host`` + TLS ``sni_hostname``), closing
    the DNS-rebinding TOCTOU window.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upstream URL must use http or https scheme",
        )
    env_name = os.getenv("ENV", getattr(settings, "ENV", "development")).lower()
    if env_name == "production" and parsed.scheme != "https":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upstream URL must use https in production",
        )
    if not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upstream URL must contain a hostname",
        )

    # Localhost handling
    if parsed.hostname in ("localhost", "127.0.0.1"):
        if not settings.DEV_ALLOW_LOCAL_UPSTREAM:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Localhost upstreams are not allowed in this environment",
            )
        if env_name != "development":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Localhost upstreams are disallowed in production",
            )
        return parsed.hostname

    # Resolve host freshly for pinning and verify every returned IP is safe
    try:
        infos = socket.getaddrinfo(parsed.hostname, None)
        ips = list({info[4][0] for info in infos})
    except socket.gaierror:
        ips = _resolve_hostname(parsed.hostname)
    if not ips:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unable to resolve upstream host: {parsed.hostname}",
        )
    for ip in ips:
        if _is_ip_forbidden(ip):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Upstream resolves to forbidden network {ip}",
            )
    # Prefer IPv4 address for broadest upstream compatibility
    ipv4 = [ip for ip in ips if ":" not in ip]
    return ipv4[0] if ipv4 else ips[0]


def validate_upstream_url(url: str) -> None:
    """Validate *url* against SSRF and transport rules.

    - Must be a valid absolute URL with HTTP/HTTPS scheme.
    - In production (``ENV=production``), requires ``https`` to prevent MITM.
    - Hostname resolves to IPs that are **not** in FORBIDDEN_NETWORKS.
    - ``localhost`` and ``127.*`` are only allowed when ``DEV_ALLOW_LOCAL_UPSTREAM`` is True **and** the environment is development.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upstream URL must use http or https scheme",
        )
    env_name = os.getenv("ENV", getattr(settings, "ENV", "development")).lower()
    if env_name == "production" and parsed.scheme != "https":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upstream URL must use https in production",
        )
    if not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upstream URL must contain a hostname",
        )

    # Localhost handling
    if parsed.hostname in ("localhost", "127.0.0.1"):
        if not settings.DEV_ALLOW_LOCAL_UPSTREAM:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Localhost upstreams are not allowed in this environment",
            )
        if env_name != "development":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Localhost upstreams are disallowed in production",
            )

    # Resolve host and check IPs
    ips = _resolve_hostname(parsed.hostname)
    for ip in ips:
        if _is_ip_forbidden(ip):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Upstream resolves to forbidden network {ip}",
            )


def resolve_upstream(db: Session, workspace_id: int, path: str) -> Upstream:
    """Return an active ``Upstream`` for the given *workspace_id*.

    The function also validates the stored URL via ``validate_upstream_url``.
    """
    upstream = (
        db.query(Upstream)
        .filter(
            Upstream.workspace_id == workspace_id,
            Upstream.is_active.is_(True),
        )
        .first()
    )
    if not upstream:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active upstream configured for this workspace",
        )
    validate_upstream_url(upstream.url)
    return upstream
