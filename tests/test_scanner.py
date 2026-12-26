import unittest
from unittest.mock import Mock, patch
import socket
from rot4_webscan.target import parse_target, public_address, resolve_public, ScanError
from rot4_webscan.transport import Response, walk, fetch
from rot4_webscan.scanner import scan, demo_report
from rot4_webscan.report import html_report, write_report
from rot4_webscan.checks import assess
from tempfile import TemporaryDirectory
from pathlib import Path

class TargetTests(unittest.TestCase):
    def test_host_normalization(self):
        self.assertEqual(parse_target("EXAMPLE.COM").url,"https://example.com/")
    def test_bad_inputs(self):
        for u in ("http://127.0.0.1","http://[::1]","https://user:p@host.com","file:///etc/passwd","https://host.com:8443","https://host.com/?token=x","https://host.com/#a","https://host.com/\n","https://localhost","https://0x7f000001","https://host.com//evil","https://host.com/a\\b"):
            with self.subTest(u=u), self.assertRaises(ScanError):
                parse_target(u)
    def test_private_and_special_ip(self):
        for ip in ("127.0.0.1","10.0.0.1","169.254.169.254","192.168.1.1","100.64.0.1","224.1.1.1","::1","::ffff:127.0.0.1","64:ff9b::7f00:1","2002:7f00:1::1","fe80::1","fc00::1","192.0.2.1","198.18.0.1"):
            with self.subTest(ip=ip): self.assertFalse(public_address(ip))
    def test_public_ip(self):
        self.assertTrue(public_address("8.8.8.8"))
        self.assertTrue(public_address("2606:4700:4700::1111"))
    def test_mixed_dns_blocked(self):
        fake=lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443)),(socket.AF_INET,socket.SOCK_STREAM,6,"",("127.0.0.1",443))]
        with self.assertRaises(ScanError):resolve_public(parse_target("example.com"),fake)
    def test_dns_pinned(self):
        fake=lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443))]
        self.assertEqual(resolve_public(parse_target("example.com"),fake),"8.8.8.8")
    def test_transport_pin_and_no_response_body(self):
        sock=Mock()
        conn=Mock()
        conn.sock=sock
        sock.getpeercert.return_value={}
        sock.version.return_value="TLSv1.3"
        conn.getresponse.return_value.status=200
        conn.getresponse.return_value.getheaders.return_value=[("Content-Type","text/html")]
        with patch("rot4_webscan.transport.resolve_public",return_value="8.8.8.8"),patch("rot4_webscan.transport.PinnedHTTPS",return_value=conn) as cls:
            r=fetch(parse_target("example.com"))
            cls.assert_called_once_with(parse_target("example.com"),"8.8.8.8",8)
            self.assertEqual(r.status,200)
            conn.getresponse.return_value.read.assert_not_called()
            conn.close.assert_called_once()

class RedirectTests(unittest.TestCase):
    def test_same_host_upgrade(self):
        t=parse_target("http://example.com")
        def get(x):
            return Response(301,[("Location","https://example.com/")]) if x.scheme=="http" else Response(200,[])
        end,r,hops,error=walk(t,get)
        self.assertEqual(end.scheme,"https");self.assertEqual(len(hops),2);self.assertIsNone(error)
    def test_cross_host_blocked(self):
        get=Mock(return_value=Response(302,[("Location","https://other.com")]))
        _,_,_,error=walk(parse_target("example.com"),get)
        self.assertIn("Cross-host",error);get.assert_called_once()
    def test_downgrade_blocked(self):
        _,_,_,error=walk(parse_target("example.com"),lambda t:Response(302,[("Location","http://example.com")]))
        self.assertIn("downgrade",error)
    def test_redirect_to_private_blocked_before_request(self):
        get=Mock(return_value=Response(302,[("Location","http://169.254.169.254/")]))
        _,_,_,error=walk(parse_target("example.com"),get)
        self.assertIn("blocked",error);get.assert_called_once()
    def test_redirect_loop(self):
        _,_,_,error=walk(parse_target("example.com"),lambda t:Response(302,[("Location","/")]))
        self.assertIn("loop",error)
    def test_redirect_limit(self):
        i=iter(("/a","/b","/c","/d","/e"))
        _,_,hops,error=walk(parse_target("example.com"),lambda t:Response(302,[("Location",next(i))]))
        self.assertEqual(len(hops),4);self.assertIn("limit",error)

class FindingsTests(unittest.TestCase):
    def findings(self,headers,status=200):
        return {f["id"]:f for f in assess(parse_target("example.com"),Response(status,headers,{"verified":True,"protocol":"TLSv1.3","days_remaining":40}))}
    def test_api_does_not_fail_html_controls(self):
        f=self.findings([("Content-Type","application/json")])
        self.assertEqual(f["CSP"]["status"],"not_applicable")
    def test_csp_frame_priority(self):
        f=self.findings([("Content-Type","text/html"),("Content-Security-Policy","default-src 'self'; frame-ancestors *"),("X-Frame-Options","DENY")])
        self.assertEqual(f["FRAME"]["status"],"review")
    def test_report_only_not_enforced(self):
        f=self.findings([("Content-Type","text/html"),("Content-Security-Policy-Report-Only","default-src 'self'")])
        self.assertEqual(f["CSP"]["status"],"review")
    def test_cookie_values_not_retained(self):
        f=self.findings([("Set-Cookie","session_secret=TOPSECRET; SameSite=None")])
        self.assertEqual(f["COOKIE"]["status"],"review")
        self.assertNotIn("TOPSECRET",str(f));self.assertNotIn("session_secret",str(f))
    def test_csp_nonce_not_retained(self):
        f=self.findings([("Content-Type","text/html"),("Content-Security-Policy","script-src 'nonce-HIDDEN'")])
        self.assertNotIn("HIDDEN",str(f))
    def test_hsts_duplicate(self):
        f=self.findings([("Strict-Transport-Security","max-age=31536000"),("Strict-Transport-Security","max-age=0")])
        self.assertEqual(f["HSTS"]["status"],"review")
    def test_cookie_secure_prefix(self):
        f=self.findings([("Set-Cookie","__Host-session=secret; Secure; HttpOnly; SameSite=Lax; Domain=example.com")])
        self.assertIn("prefix issues: 1",f["COOKIE"]["evidence"])
    def test_failed_connection_is_unknown(self):
        def fail(t):raise ScanError("TLS verification failed.")
        r=scan("example.com",fail)
        self.assertFalse(r["completed"]);self.assertEqual(r["findings"][0]["status"],"unknown")
    def test_demo_is_explicit(self):
        r=demo_report()
        self.assertEqual(r["mode"],"synthetic-demo")
        self.assertIn("SYNTHETIC DEMO",html_report(r))
    def test_html_escape(self):
        r=demo_report();r["findings"][0]["evidence"]="<script>alert(1)</script>"
        s=html_report(r)
        self.assertNotIn("<script>alert(1)</script>",s);self.assertIn("&lt;script&gt;",s)
    def test_reports_no_overwrite(self):
        with TemporaryDirectory() as d:
            write_report(demo_report(),d)
            old=(Path(d)/"report.json").read_bytes()
            with self.assertRaises(FileExistsError):write_report(demo_report(),d)
            self.assertEqual((Path(d)/"report.json").read_bytes(),old)

if __name__=="__main__": unittest.main()
