"""Audit orchestration, public report schema, and offline demonstration."""
from datetime import datetime, timezone
from .target import parse_target
from .transport import fetch, walk, Response
from .checks import assess
from . import __version__

def scan(raw, getter=fetch, *, demo=False):
    target = parse_target(raw)
    end, response, hops, error = walk(target, getter)
    findings = assess(end, response, error) if response else []
    if not response:
        findings.append({"id":"TRANSPORT_ERROR","category":"Transport","title":"Response unavailable","status":"unknown",
                         "evidence":error or "No HTTP response.","recommendation":"Check network access, DNS and TLS trust; no protection can be inferred."})
    states = ("pass","review","info","unknown","not_applicable")
    return {"scanner": "ROT4 Web Security Scanner", "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "mode": "synthetic-demo" if demo else "live-public-configuration",
            "requested_url": target.url, "final_url": end.url,
            "http_status": response.status if response else None, "redirects": hops,
            "completed": response is not None and error is None, "limitation": error,
            "summary": {s: sum(f["status"] == s for f in findings) for s in states},
            "findings": findings,
            "scope": "Read-only GET response metadata and verified HTTPS handshake. No exploitation, credential use, response bodies, port scanning or full TLS enumeration."}

def demo_report():
    def synthetic(target):
        return Response(200, [
            ("Content-Type","text/html; charset=utf-8"),
            ("Strict-Transport-Security","max-age=31536000"),
            ("X-Content-Type-Options","nosniff"),
            ("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'"),
            ("Referrer-Policy","strict-origin-when-cross-origin"),
            ("Set-Cookie","demo=synthetic; Secure; HttpOnly; SameSite=Lax"),
            ("Server","synthetic"),
        ], {"verified":True,"protocol":"TLSv1.3","days_remaining":62})
    return scan("https://example.test/", synthetic, demo=True)
