"""Real loopback HTTP fixture; safety boundary is patched only in this test."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from types import SimpleNamespace
from unittest import TestCase, mock
from rot4_webscan.transport import fetch

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.observed_host = self.headers.get("Host")
        self.server.observed_cookie = self.headers.get("Cookie")
        self.send_response(200)
        self.send_header("Content-Type","text/html")
        self.send_header("X-Content-Type-Options","nosniff")
        self.end_headers()
        # The scanner needs no response body.
    def log_message(self,*args):
        pass

class LocalIntegration(TestCase):
    def test_http_transport_real_socket(self):
        server=HTTPServer(("127.0.0.1",0),Handler)
        worker=Thread(target=server.serve_forever,daemon=True)
        worker.start()
        try:
            # Public target validation is independently tested. Mocked only here
            # to exercise the actual socket exchange with a local fixture.
            target=SimpleNamespace(host="example.test",scheme="http",port=server.server_port,path="/")
            with mock.patch("rot4_webscan.transport.resolve_public",return_value="127.0.0.1"):
                result=fetch(target,timeout=3)
            self.assertEqual(result.status,200)
            self.assertIn(("X-Content-Type-Options","nosniff"),result.headers)
            self.assertTrue(server.observed_host.startswith("example.test"))
            self.assertIsNone(server.observed_cookie)
        finally:
            server.shutdown()
            worker.join(timeout=3)
            server.server_close()
