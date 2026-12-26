import http.client
import json
import threading
import unittest
from http.server import HTTPServer
from unittest.mock import patch
from rot4_webscan.webserver import Handler
from rot4_webscan.scanner import demo_report

class WebServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method, path, data=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            conn.request(method, path, data, headers or {})
            res = conn.getresponse()
            return res.status, res.read(), dict(res.getheaders())
        finally:
            conn.close()

    def test_static_and_security_headers(self):
        status, body, headers = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"Web security scanner", body)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_unknown_path(self):
        self.assertEqual(self.request("GET", "/../webserver.py")[0], 404)

    def test_status(self):
        self.assertEqual(json.loads(self.request("GET", "/api/status")[1]), {"live": True})

    def test_host_rejected(self):
        self.assertEqual(self.request("GET", "/", headers={"Host":"evil.test"})[0], 403)

    def test_origin_and_authorization(self):
        body = json.dumps({"target":"https://example.test","authorized":False})
        headers = {"Content-Type":"application/json","Origin":self.origin}
        self.assertEqual(self.request("POST", "/api/scan", body, headers)[0], 400)
        headers["Origin"] = "https://evil.test"
        self.assertEqual(self.request("POST", "/api/scan", body, headers)[0], 403)

    @patch("rot4_webscan.webserver.scan", return_value=demo_report())
    def test_scan_dispatch(self, mock_scan):
        body = json.dumps({"target":"https://example.test","authorized":True})
        status, result, _ = self.request("POST", "/api/scan", body, {"Content-Type":"application/json","Origin":self.origin})
        self.assertEqual(status, 200)
        self.assertIn("findings", json.loads(result))
        mock_scan.assert_called_once_with("https://example.test")
