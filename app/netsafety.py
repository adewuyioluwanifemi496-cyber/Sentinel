import ipaddress
import socket
from urllib.parse import urlsplit

from . import config


def validate_public_url(url: str) -> None:
    """Reject URLs that would make Sentinel call internal addresses (SSRF protection)."""
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("URL must start with http:// or https://")
    if config.ALLOW_PRIVATE_TARGETS:
        return
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValueError("Host could not be resolved")
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("Target resolves to a private or internal address")
