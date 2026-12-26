"""Target validation and DNS pinning rules."""
from dataclasses import dataclass
import ipaddress
import re
import socket
from urllib.parse import urlsplit, urlunsplit

class ScanError(Exception):
    """A safe, actionable scan failure."""

@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    path: str
    @property
    def port(self):
        return 443 if self.scheme == "https" else 80
    @property
    def url(self):
        return urlunsplit((self.scheme, self.host, self.path, "", ""))

def parse_target(raw: str) -> Target:
    if not raw or len(raw) > 2048 or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ScanError("Control characters are not permitted in URLs.")
    raw = raw.strip(" ")
    if not raw or any(c.isspace() for c in raw):
        raise ScanError("Enter a hostname or URL without spaces or control characters.")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        p = urlsplit(raw)
        host = (p.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        port = p.port
    except (ValueError, UnicodeError) as exc:
        raise ScanError("Invalid URL.") from exc
    if p.scheme not in ("http", "https") or p.username is not None or p.password is not None:
        raise ScanError("Only HTTP/HTTPS URLs without credentials are allowed.")
    if p.query or p.fragment or "\\" in raw:
        raise ScanError("Queries, fragments and backslashes are not permitted.")
    if port is not None and port != (443 if p.scheme == "https" else 80):
        raise ScanError("Only standard HTTP/HTTPS ports are supported.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScanError("Use an authorized public hostname, not an IP literal.")
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or labels[-1].isdigit() or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    ):
        raise ScanError("Invalid public hostname.")
    path = p.path or "/"
    if path.startswith("//") or not path.isascii():
        raise ScanError("Use a normal ASCII URL path (percent-encode other characters).")
    return Target(p.scheme, host, path)

# IPv6 transition ranges are excluded to avoid reaching embedded IPv4 targets.
TRANSITION = tuple(ipaddress.ip_network(n) for n in (
    "::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
    "2001::/32", "2002::/16", "fec0::/10"
))
def public_address(raw: str) -> bool:
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if not addr.is_global or addr.is_multicast or addr.is_reserved or addr.is_loopback or addr.is_link_local:
        return False
    if addr.version == 6 and any(addr in net for net in TRANSITION):
        return False
    return True

def resolve_public(target: Target, resolver=socket.getaddrinfo) -> str:
    try:
        answers = resolver(target.host, target.port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScanError("DNS resolution failed.") from exc
    ips = list(dict.fromkeys(item[4][0] for item in answers))
    if not ips or not all(public_address(ip) for ip in ips):
        raise ScanError("Target blocked: DNS returned no address or a non-public address.")
    # The exact validated IP is used for the subsequent TCP connection.
    return ips[0]
