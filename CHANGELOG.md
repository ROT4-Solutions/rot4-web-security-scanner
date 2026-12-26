# Changelog

## [1.2.0] - 2026-12-26

- Local browser interface in addition to the desktop/CLI workflow; loopback-only live engine and explicit authorization.
- Public GitHub Pages preview is synthetic and cannot run live scans. Reports include observed HTTP/TLS configuration, not proof of vulnerability status.
- Version metadata aligned to v1.2.0; preserve prior desktop preview history.
- CI action references pinned to commit SHAs, restricted checkout credentials, workflow timeouts and Dependabot update proposals.

## 1.1.0

- Local desktop GUI with asynchronous scans, explicit authorization, findings table and export.
- Unique report folders and additional session lifecycle tests.

## 1.0.0

- Initial bounded web configuration scanner with verified TLS, response-header analysis and redacted cookie observations.
- HTML and JSON outputs, synthetic demo, public target validation and automated tests.
