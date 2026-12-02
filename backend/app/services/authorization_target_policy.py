import ipaddress
from urllib.parse import urlsplit

from app.domain.models.http_transaction import HttpTransaction

_LOCAL = {("127.0.0.1", 9020), ("localhost", 9020)}
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def target_allowed(transaction: HttpTransaction) -> bool:
    parts = urlsplit(transaction.request.url)
    host = (parts.hostname or "").lower()
    if parts.scheme == "http" and (host, parts.port) in _LOCAL:
        return True
    return parts.scheme == "https" and host.endswith(".web-security-academy.net")


def is_loopback_or_academy(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"} or not host or port == 0:
        return False
    if parts.username is not None or parts.password is not None:
        return False
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        if ipaddress.ip_address(host).is_loopback:
            return True
    except ValueError:
        pass
    return parts.scheme == "https" and host.endswith(".web-security-academy.net")
