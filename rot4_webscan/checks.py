"""Context-aware configuration observations. Not a vulnerability exploit engine."""
import re
from dataclasses import asdict, dataclass
from .transport import header_values

@dataclass(frozen=True)
class Finding:
    id: str
    category: str
    title: str
    status: str
    evidence: str
    recommendation: str

def assess(target, response, redirect_note=None):
    out = []
    def add(id, category, title, status, evidence, rec):
        out.append(Finding(id, category, title, status, evidence, rec))
    def hs(name):
        return header_values(response, name)
    def text(name):
        return ", ".join(hs(name)).strip()
    def present(name):
        return bool(hs(name) and text(name))
    html = any(x.split(";")[0].strip().lower() in (
        "text/html", "application/xhtml+xml") for x in hs("content-type"))
    webpage = html and 200 <= response.status < 300 and not redirect_note
    https = target.scheme == "https"
    if redirect_note:
        add("REDIRECT", "Transport", "Redirect policy", "review", redirect_note,
            "Review the redirect destination and scan it separately if authorized.")
    if https and response.tls.get("verified"):
        add("TLS", "Transport", "TLS certificate trust", "pass", "Certificate and hostname verified.",
            "Keep certificate renewal and trust chain monitored.")
        days = response.tls.get("days_remaining")
        add("TLS_EXPIRY", "Transport", "Certificate expiry", "unknown" if days is None else ("review" if days < 30 else "pass"),
            "Expiry metadata unavailable." if days is None else f"{days} full days remaining.",
            "Automate renewal and monitor expiration.")
        ver = response.tls.get("protocol")
        add("TLS_VERSION", "Transport", "Negotiated protocol", "pass" if ver in ("TLSv1.2", "TLSv1.3") else "review",
            ver or "Unavailable.", "Prefer current TLS; one handshake does not enumerate enabled protocol versions.")
    else:
        add("TLS", "Transport", "HTTPS transport", "review", "Final response uses HTTP.",
            "Serve sensitive content via HTTPS; configure a safe redirect.")
    if https:
        hsts = hs("strict-transport-security")
        ages = re.findall(r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)", hsts[0], re.I) if len(hsts) == 1 else []
        age = int(ages[0]) if len(ages) == 1 and len(ages[0]) <= 12 else None
        add("HSTS", "Headers", "HTTP Strict Transport Security", "pass" if age and age >= 15552000 else "review",
            f"max-age={age} seconds." if age is not None else "Missing, duplicate or unrecognized policy.",
            "Review HTTPS coverage before setting a durable HSTS policy; include subdomains only after validation.")
    else:
        add("HSTS", "Headers", "HTTP Strict Transport Security", "not_applicable", "HTTP response.", "HSTS is honored over HTTPS.")
    xcto = text("x-content-type-options")
    add("NOSNIFF", "Headers", "MIME sniffing protection", "pass" if xcto.lower() == "nosniff" else "review",
        "nosniff observed." if xcto.lower() == "nosniff" else "Missing or nonstandard value.",
        "Set X-Content-Type-Options: nosniff with correct Content-Type.")
    if webpage:
        csp = hs("content-security-policy")
        # Record only coarse facts; never persist nonce values or raw policy URLs.
        combined = ";".join(csp)
        introspected = bool(re.search(r"(?:^|;)\s*(?:default-src|script-src)\s+", combined, re.I))
        risky = bool(re.search(r"'unsafe-inline'|'unsafe-eval'|(?:^|\s)\*(?:\s|;|$)", combined, re.I))
        add("CSP", "Headers", "Content Security Policy",
            "pass" if csp and introspected and not risky else "review",
            ("Enforced policy observed; restrictive behavior not proven." if csp else
             "Report-only policy observed." if present("content-security-policy-report-only") else "No enforced policy observed.") +
            (" Permissive token observed; context matters." if risky else ""),
            "Design and test a restrictive CSP using report-only rollout; review script sources and nonce/hash handling.")
        ancestors = re.findall(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", combined, re.I)
        restricted = bool(ancestors and all(a.strip().lower() in ("'none'", "'self'") for a in ancestors))
        xfo = text("x-frame-options").lower()
        # An enforced frame-ancestors policy takes precedence over XFO.
        framed = restricted if ancestors else xfo in ("deny", "sameorigin")
        add("FRAME", "Headers", "Framing protection", "pass" if framed else "review",
            "Restrictive framing directive observed." if framed else "No recognized restrictive frame policy.",
            "Use CSP frame-ancestors with an appropriate allowlist; X-Frame-Options may provide legacy fallback.")
        ref = text("referrer-policy").lower().split(",")[-1].strip()
        strict = ref in ("no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin")
        add("REFERRER", "Headers", "Referrer policy", "pass" if strict else "review",
            "Recognized privacy-oriented policy." if strict else "No recognized explicit privacy-oriented policy; browser defaults may apply.",
            "Choose an explicit referrer policy consistent with business requirements.")
        add("PERMISSIONS", "Headers", "Permissions Policy", "info",
            "Header present; semantics not evaluated." if present("permissions-policy") else "Header not observed.",
            "Review browser feature permissions; restrictions depend on the application.")
    else:
        for id,title in (("CSP","Content Security Policy"),("FRAME","Framing protection"),("REFERRER","Referrer policy"),("PERMISSIONS","Permissions Policy")):
            add(id,"Headers",title,"not_applicable","No successful HTML document was established.","Evaluate on the intended HTML response.")
    cookies = hs("set-cookie")
    missing_secure = missing_httponly = missing_samesite = invalid_none = prefix_review = 0
    for cookie in cookies:
        parts = [p.strip() for p in cookie.split(";")]
        name = parts[0].split("=",1)[0]
        attrs = {}
        for part in parts[1:]:
            k, _, v = part.partition("=")
            attrs[k.lower().strip()] = v.lower().strip()
        missing_secure += "secure" not in attrs
        missing_httponly += "httponly" not in attrs
        missing_samesite += attrs.get("samesite") not in ("lax","strict","none")
        invalid_none += attrs.get("samesite") == "none" and "secure" not in attrs
        prefix_review += (name.startswith("__Host-") and
                          ("secure" not in attrs or "domain" in attrs or attrs.get("path") != "/")) or (
                              name.startswith("__Secure-") and "secure" not in attrs)
    if cookies:
        add("COOKIE","Cookies","Set-Cookie attribute review","review" if any((missing_secure,missing_httponly,missing_samesite,invalid_none,prefix_review)) else "pass",
            f"{len(cookies)} cookie(s); missing Secure: {missing_secure}; missing HttpOnly: {missing_httponly}; "
            f"missing/unknown SameSite: {missing_samesite}; SameSite=None without Secure: {invalid_none}; prefix issues: {prefix_review}. "
            "Names and values omitted.",
            "Review sensitive/session cookies for Secure and HttpOnly; select SameSite based on legitimate cross-site flows.")
    else:
        add("COOKIE","Cookies","Set-Cookie attribute review","not_applicable","No Set-Cookie header on this response.","Review authenticated flows separately.")
    cors = text("access-control-allow-origin")
    credentialed = text("access-control-allow-credentials").lower() == "true"
    add("CORS","Exposure","Observed CORS policy","review" if cors == "*" or credentialed else "info",
        "Wildcard origin observed." if cors == "*" else "Credential allowance observed." if credentialed else
        "CORS origin header present." if cors else "No CORS origin header in this request.",
        "Review cross-origin data sensitivity and allowlists; this single response does not test origin reflection or prove exploitability.")
    disclosure = present("server") or present("x-powered-by")
    add("DISCLOSURE","Exposure","Technology disclosure","info","Server or framework header present; value omitted." if disclosure else "No Server/X-Powered-By header observed.",
        "Reduce unnecessary version disclosure; keep dependencies patched regardless.")
    return [asdict(f) for f in out]
