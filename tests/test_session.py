from unittest import TestCase
from unittest.mock import Mock
from threading import Event
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from rot4_webscan.session import ScanSession, export_to_new_folder
from rot4_webscan.scanner import demo_report
from rot4_webscan.target import ScanError

def wait_for(session):
    deadline=monotonic()+3
    while monotonic()<deadline:
        value=session.poll()
        if value:return value
        sleep(.01)
    raise AssertionError("Worker did not return an event")

class SessionTests(TestCase):
    def test_requires_authorization(self):
        live=Mock()
        s=ScanSession(live=live)
        with self.assertRaises(ScanError):s.start("example.com")
        live.assert_not_called()
    def test_invalid_target_rejected_before_worker(self):
        live=Mock()
        s=ScanSession(live=live)
        with self.assertRaises(ScanError):s.start("http://127.0.0.1",authorized=True)
        live.assert_not_called()
    def test_demo_does_not_call_live(self):
        live=Mock()
        s=ScanSession(live=live)
        s.start(demo=True)
        kind,report=wait_for(s)
        self.assertEqual(kind,"report")
        self.assertEqual(report["mode"],"synthetic-demo")
        self.assertFalse(s.running)
        live.assert_not_called()
    def test_busy_rejected(self):
        release=Event()
        def blocked(_url):
            release.wait(2)
            return demo_report()
        s=ScanSession(live=blocked)
        s.start("example.com",authorized=True)
        try:
            with self.assertRaises(ScanError):s.start(demo=True)
        finally:release.set()
        self.assertEqual(wait_for(s)[0],"report")
    def test_worker_error_is_redacted(self):
        s=ScanSession(live=Mock(side_effect=RuntimeError("secret-value")))
        s.start("example.com",authorized=True)
        kind,message=wait_for(s)
        self.assertEqual(kind,"error")
        self.assertNotIn("secret-value",message)
    def test_unique_export(self):
        with TemporaryDirectory() as d:
            a=export_to_new_folder(demo_report(),d)
            b=export_to_new_folder(demo_report(),d)
            self.assertNotEqual(a,b)
            self.assertTrue((a/"report.html").is_file())
            self.assertTrue((b/"report.json").is_file())
