"""Local, dependency-free reports; context-escape every dynamic value."""
from html import escape
from pathlib import Path
import json

def html_report(report):
    def e(v):
        return escape(str(v), quote=True)
    statuses={"pass":"Observed","review":"Review","info":"Information","unknown":"Unknown","not_applicable":"Not applicable"}
    groups={}
    for f in report["findings"]:
        groups.setdefault(f["category"], []).append(f)
    counts="".join(f'<div class="metric"><span>{e(statuses[k])}</span><strong class="{e(k)}">{e(v)}</strong></div>' for k,v in report["summary"].items())
    body=[]
    for group, rows in groups.items():
        findings=[]
        for f in rows:
            status = f["status"]
            findings.append(f'<article><div class="finding"><div><div class="id">{e(f["id"])}</div><h3>{e(f["title"])}</h3></div><span class="pill {e(status)}">{e(statuses.get(status,status))}</span></div><p class="evidence">{e(f["evidence"])}</p><p class="rec">{e(f["recommendation"])}</p></article>')
        body.append(f'<section class="group"><h2>{e(group)}</h2><div class="grid">{"".join(findings)}</div></section>')
    hops="".join(f'<tr><td>{e(h["status"])}</td><td>{e(h["url"])}</td></tr>' for h in report["redirects"])
    demo = '<div class="banner">SYNTHETIC DEMO — no live network requests were made.</div>' if report["mode"] == "synthetic-demo" else ""
    caveat = f'<div class="banner">{e(report["limitation"])}</div>' if report["limitation"] else ""
    css = """
:root{color-scheme:dark;--bg:#0b1322;--panel:#132035;--border:#2a3b53;--fg:#edf4f9;--muted:#aabbd0;--mint:#55d9c4;--amber:#f3c37d;--slate:#abbbcd}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,sans-serif}main{max-width:1120px;margin:auto;padding:32px 22px 48px}header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--border);padding:0 0 20px}.brand{font-size:28px;font-weight:900;letter-spacing:-2px}.brand span,.pass{color:var(--mint)}.eyebrow{font-size:11px;letter-spacing:1.7px;color:var(--mint);font-weight:700}.version,.meta,.rec,footer,.id{color:var(--muted)}.hero{padding:26px 0 18px}h1{font-size:clamp(30px,4vw,49px);line-height:1.05;letter-spacing:-1.4px;margin:8px 0}h2{font-size:21px;margin:0 0 12px}h3{font-size:16px;margin:2px 0 0}.url{font:14px ui-monospace,monospace;overflow-wrap:anywhere;color:var(--mint)}.meta{font-size:12px}.summary{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px;margin:12px 0 27px}.metric,article,.route{border:1px solid var(--border);border-radius:12px;background:var(--panel);padding:15px}.metric span{font-size:12px;color:var(--muted);display:block}.metric strong{font-size:29px;display:block}.review{color:var(--amber)}.info,.unknown,.not_applicable{color:var(--slate)}.group{margin:28px 0}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.finding{display:flex;justify-content:space-between;gap:8px;align-items:flex-start}.pill{border:1px solid var(--border);border-radius:99px;padding:4px 9px;font-size:11px;white-space:nowrap}.id{font-size:10px;letter-spacing:.7px}.evidence{font-weight:550;margin:12px 0 6px}.rec{font-size:13px;margin:0;overflow-wrap:anywhere}.banner{color:var(--amber);background:#392d20;padding:12px;border-radius:8px;margin:12px 0}.route table{border-collapse:collapse;width:100%;font-size:13px}.route td,.route th{text-align:left;border-bottom:1px solid var(--border);padding:8px;overflow-wrap:anywhere}.route td:first-child{width:80px}footer{border-top:1px solid var(--border);padding-top:15px;margin-top:28px;font-size:12px}a{color:var(--mint)}@media(max-width:650px){.grid{grid-template-columns:1fr}.summary{grid-template-columns:repeat(2,1fr)}main{padding:20px 12px}}@media print{:root{color-scheme:light;--bg:white;--panel:white;--border:#ced6de;--fg:#142133;--muted:#42566c;--mint:#0b7568;--amber:#945b00;--slate:#526175}body{font-size:12px}article,.metric{break-inside:avoid}main{padding:0}.grid{gap:8px}.banner{background:#fff3d8}}
"""
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>ROT4 | Web security review</title><style>{css}</style></head><body><main>
<header><div class="brand">ROT<span>4</span></div><div class="version">Web Security Scanner · v{e(report["version"])}</div></header>
<div class="hero"><div class="eyebrow">WEB CONFIGURATION REVIEW</div><h1>Security assessment</h1><div class="url">{e(report["requested_url"])}</div><p class="meta">Final response: {e(report["final_url"])} · HTTP {e(report["http_status"] or "unknown")} · {e(report["generated_at"])}</p></div>{demo}{caveat}
<div class="summary">{counts}</div><p class="meta">Observed means a configuration indicator was present, not that the website is certified secure. Review items require context; no vulnerability is asserted.</p>
{"".join(body)}<section class="route"><h2>Request path</h2><table><thead><tr><th>Status</th><th>URL</th></tr></thead><tbody>{hops or '<tr><td colspan="2">No HTTP response.</td></tr>'}</tbody></table></section>
<footer>{e(report["scope"])}<p>ROT4 Advanced Technology Solutions · <a href="https://rot4.com.eg">rot4.com.eg</a> · Methodology: <a href="https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html">OWASP HTTP Headers Cheat Sheet</a></p></footer></main></body></html>'''

def write_report(report, destination):
    directory=Path(destination)
    directory.mkdir(parents=True, exist_ok=True)
    # Refuse to overwrite existing reports or follow existing output-file symlinks.
    for filename in ("report.json", "report.html"):
        target = directory / filename
        if target.exists() or target.is_symlink():
            raise FileExistsError(f"Report file already exists: {target}")
    for filename, content in (("report.json", json.dumps(report, indent=2, ensure_ascii=False)+"\n"),
                              ("report.html", html_report(report))):
        with (directory/filename).open("x", encoding="utf-8") as f:
            f.write(content)
    return directory
