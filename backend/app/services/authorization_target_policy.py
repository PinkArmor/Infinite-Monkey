from urllib.parse import urlsplit

from app.domain.models.http_transaction import HttpTransaction

_LOCAL = {("127.0.0.1", 9020), ("localhost", 9020)}


def target_allowed(transaction: HttpTransaction) -> bool:
    parts = urlsplit(transaction.request.url)
    host = (parts.hostname or "").lower()
    if parts.scheme == "http" and (host, parts.port) in _LOCAL:
        return True
    return parts.scheme == "https" and host.endswith(".web-security-academy.net")
