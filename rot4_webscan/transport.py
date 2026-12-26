"""Minimal HTTP transport with an explicitly pinned connection."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import http.client
import socket
import ssl
import threading
from urllib.parse import urljoin
from . import __version__
from .target import Target, ScanError, parse_target, resolve_public

@dataclass
class Response:
    status: int
    headers: list[tuple[str, str]]
    tls: dict = field(default_factory=dict)

class PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, target, ip, timeout):
        super().__init__(target.host, target.port, timeout=timeout)
        self.ip = ip
    def connect(self):
        self.sock = socket.create_connection((self.ip, self.port), self.timeout)

class PinnedHTTPS(PinnedHTTP):
    def connect(self):
        super().connect()
        try:
            context = ssl.create_default_context()
            # Preserve SNI and hostname verification while connecting to the pinned IP.
            self.sock = context.wrap_socket(self.sock, server_hostname=self.host)
        except BaseException:
            self.sock.close()
            raise

def fetch(target: Target, timeout: float = 8) -> Response:
    ip = resolve_public(target)
    connection = (PinnedHTTPS if target.scheme == "https" else PinnedHTTP)(target, ip, timeout)
    tls = {}
    deadline = None
    try:
        connection.connect()
        if target.scheme == "https":
            peer = connection.sock.getpeercert()
            expiration = peer.get("notAfter")
            expires = (datetime.fromtimestamp(ssl.cert_time_to_seconds(expiration), tz=timezone.utc)
                       if expiration else None)
            tls = {"verified": True, "protocol": connection.sock.version(),
                   "expires_at": expires.isoformat() if expires else None,
                   "days_remaining": (expires - datetime.now(timezone.utc)).days if expires else None}
        # A slow trickle of header bytes must not hold the request indefinitely.
        def abort_response():
            try:
                if connection.sock:
                    connection.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        deadline = threading.Timer(timeout, abort_response)
        deadline.daemon = True
        deadline.start()
        connection.request("GET", target.path, headers={
            "User-Agent": f"ROT4-WebSecurityScanner/{__version__}",
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.1",
            "Accept-Encoding": "identity", "Connection": "close"
        })
        response = connection.getresponse()
        # Never read or persist the response body; no cookies or credentials are sent.
        return Response(response.status, response.getheaders(), tls)
    except ssl.SSLCertVerificationError as exc:
        raise ScanError("TLS certificate verification failed. No insecure retry was attempted.") from exc
    except (ssl.SSLError, OSError, http.client.HTTPException) as exc:
        raise ScanError("Connection, TLS handshake or HTTP response failed.") from exc
    finally:
        if deadline is not None:
            deadline.cancel()
        connection.close()

def header_values(response, name):
    return [value for key, value in response.headers if key.lower() == name.lower()]

def walk(target, getter=fetch, max_redirects=3):
    current = target
    hops = []
    seen = set()
    while True:
        if current.url in seen:
            return current, None, hops, "Redirect loop detected."
        seen.add(current.url)
        try:
            response = getter(current)
        except ScanError as exc:
            return current, None, hops, str(exc)
        hops.append({"url": current.url, "status": response.status})
        if response.status not in (301, 302, 303, 307, 308):
            return current, response, hops, None
        locations = header_values(response, "location")
        if len(locations) != 1:
            return current, response, hops, "Redirect has no single valid Location header."
        if len(hops) > max_redirects:
            return current, response, hops, "Redirect limit reached."
        try:
            nxt = parse_target(urljoin(current.url, locations[0]))
        except ScanError:
            return current, response, hops, "Redirect blocked by URL safety policy."
        if nxt.host != current.host:
            return current, response, hops, "Cross-host redirect not followed; scan the destination separately if authorized."
        if current.scheme == "https" and nxt.scheme == "http":
            return current, response, hops, "HTTPS-to-HTTP downgrade blocked."
        current = nxt
