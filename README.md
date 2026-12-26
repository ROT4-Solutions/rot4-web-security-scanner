# ROT4 Web Security Scanner

**A bounded, read-only web configuration reviewer** for IT administrators, security teams and website owners. Inspect an authorized public website's response headers and verified HTTPS connection, then generate polished local HTML and JSON evidence reports.

[![Tests](https://github.com/ROT4-Solutions/rot4-web-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/ROT4-Solutions/rot4-web-security-scanner/actions/workflows/ci.yml)

## Desktop interface

Run the local desktop interface with Python 3.11+ and Tkinter (included with many Python desktop installations; on Linux install the OS Tk package if needed). No web server or third-party runtime dependencies.

```bash
python -m rot4_webscan.gui
```

Enter an authorized public URL, confirm permission, and select **Run audit**. The UI displays findings and allows exporting unique report folders. **Offline demo** uses synthetic data. On Windows, you may also double-click `launch-windows.cmd` if the Python launcher is installed. On headless machines use the CLI instead.

## Quick start

Requires Python 3.11+; Windows, Linux or macOS. No third-party runtime dependencies.

```bash
git clone https://github.com/ROT4-Solutions/rot4-web-security-scanner.git
cd rot4-web-security-scanner
python -m rot4_webscan --demo --output demo-report
```

Open `demo-report/report.html` in your browser, or download the [example HTML report](examples/demo-report.html). The demo is synthetic and makes no network requests.

For a website you own or have permission to review:

```bash
python -m rot4_webscan https://example.com --authorized --output scan-report
```

Use `--json` to print machine-readable output. Existing report files are not overwritten. An incomplete or blocked scan returns exit code 2; a completed scan returns 0 even when findings require review.

## Capabilities

| Area | Observations |
|---|---|
| HTTPS | Verified certificate and hostname, negotiated TLS version, remaining certificate lifetime |
| Redirects | Up to three same-host redirects; detects loops, blocks downgrade and cross-host redirects |
| Security headers | HSTS, nosniff, CSP (including report-only distinction), framing, Referrer-Policy, Permissions-Policy |
| Cookies | Aggregate counts for Secure, HttpOnly, SameSite and prefix configuration |
| Exposure | Observed CORS headers and presence of technology disclosure headers |
| Reporting | Contextual status, evidence and recommendations; local, printable HTML and JSON |

### Security and privacy by design

- Explicit authorization flag before live use; public hostnames only, standard HTTP(S) ports, no credentials or query strings.
- Rejects private, loopback, link-local, special and IPv6 transition addresses. Rejects mixed public/private DNS results. Connects to the validated numerical IP while preserving TLS hostname verification and SNI.
- No insecure TLS retry, no cross-host redirects, no HTTPS-to-HTTP downgrade, no proxy support, no credentials, no cookies sent.
- Only a small bounded sequence of GET requests; response bodies are not read. Socket timeouts and a response-header deadline. DNS uses the system resolver, whose timeout is OS-controlled.
- No stored response bodies, raw cookie names/values, raw CSP policies/nonces or framework banner values. Reports contain the requested path and observed URLs; do not scan URLs containing sensitive path tokens or share reports without review.
- No hosted proxy, browser automation, exploit payloads, brute force, directory enumeration or port scanning. No telemetry.
- HTML report escapes target-derived content and sets a restrictive document CSP.

### Interpretation and limitations

"Observed" is not a vulnerability-free certification. Findings describe the observed response only. "Review" means a configuration deserves human judgment; absence of a header does not necessarily imply exploitability. HTML-only controls are assessed only for successful HTML responses. CSP is checked heuristically, not parsed as a complete browser policy. Cookie attributes are context-sensitive. CORS is observed without injecting origins or testing reflection. TLS version is a single negotiated version, not an enumeration of protocols or cipher suites. HSTS uses a 180-day review heuristic, not an RFC compliance threshold. The tool does not assess authenticated endpoints, active vulnerabilities, DNSSEC, every server path or application logic.

## Development

```bash
python -m unittest discover -s tests -v
python -m compileall -q rot4_webscan
```

Tests exercise network boundaries, redirects, contextual checks, report escaping and secret redaction. CI runs on Python 3.11, 3.12 and 3.13. See [SECURITY.md](SECURITY.md) for responsible disclosure and [CONTRIBUTING.md](CONTRIBUTING.md) for development standards.

## Methodology

- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Secure Headers Project](https://secure-headers-project.owasp.org/)
- [Python SSL documentation](https://docs.python.org/3/library/ssl.html)

MIT License · [ROT4 Advanced Technology Solutions](https://rot4.com.eg)

## Browser-based web application

Run `python -m rot4_webscan.webserver` from the source directory, then open
`http://127.0.0.1:8765` in a browser (Windows: `launch-web.cmd`).
The live engine only listens on loopback, requires same-origin requests and explicit authorization.
Do not expose this development server through a reverse proxy or public tunnel.
The static web UI can be deployed as a public sample-only preview using the included GitHub Actions workflow. Enable GitHub Pages with the GitHub Actions source in repository settings.
The static site cannot run live assessments; for that, use the local web engine.
