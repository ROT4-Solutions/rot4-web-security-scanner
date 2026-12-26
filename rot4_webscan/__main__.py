"""Command-line entry point."""
import argparse
import json
import sys
from .scanner import scan, demo_report
from .report import write_report
from .target import ScanError
from . import __version__

def main(argv=None):
    parser=argparse.ArgumentParser(prog="rot4-webscan",description="Read-only public web security configuration review.")
    parser.add_argument("target",nargs="?",help="Authorized public hostname or HTTP(S) URL, without query parameters")
    parser.add_argument("--authorized",action="store_true",help="Confirm permission to review the target")
    parser.add_argument("--demo",action="store_true",help="Use synthetic offline example")
    parser.add_argument("--output",help="Directory for new report.json and report.html (will not overwrite)")
    parser.add_argument("--json",action="store_true",help="Print JSON on stdout")
    parser.add_argument("--version",action="version",version=__version__)
    opts=parser.parse_args(argv)
    if opts.demo and opts.target:
        parser.error("--demo cannot be combined with a live target")
    if not opts.demo and (not opts.target or not opts.authorized):
        parser.error("Provide a target and --authorized, or run --demo.")
    try:
        report=demo_report() if opts.demo else scan(opts.target)
        if opts.output:
            write_report(report,opts.output)
        if opts.json:
            print(json.dumps(report,indent=2,ensure_ascii=False))
        else:
            print(f'ROT4 Web Security Scanner v{__version__} | {report["mode"]}')
            print(report["requested_url"])
            for f in report["findings"]:
                print(f'{f["status"].upper():16} {f["title"]}: {f["evidence"]}')
            if opts.output:
                print("HTML and JSON reports saved to",opts.output)
            if report["limitation"]:
                print("Scan limitation:",report["limitation"])
        return 0 if report["completed"] else 2
    except (ScanError,OSError) as exc:
        print(f"Error: {exc}",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
