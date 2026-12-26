"""Thread-safe coordination for the local desktop UI.

The worker never touches UI widgets. The UI consumes messages on its own thread.
"""
from pathlib import Path
from queue import Queue, Empty
from threading import Lock, Thread
from tempfile import mkdtemp
from .scanner import scan, demo_report
from .target import parse_target, ScanError
from .report import write_report

class ScanSession:
    def __init__(self, live=scan, demo=demo_report):
        self._live = live
        self._demo = demo
        self._events = Queue()
        self._lock = Lock()
        self._running = False

    @property
    def running(self):
        with self._lock:
            return self._running

    def start(self, target="", *, authorized=False, demo=False):
        with self._lock:
            if self._running:
                raise ScanError("An audit is already running.")
            if not demo:
                if not authorized:
                    raise ScanError("Confirm you are authorized to review this website.")
                target = parse_target(target).url
            self._running = True
        def work():
            try:
                self._events.put(("report", self._demo() if demo else self._live(target)))
            except ScanError as exc:
                self._events.put(("error", str(exc)))
            except Exception:
                # Avoid exposing possibly sensitive exception details in the interface.
                self._events.put(("error", "The audit could not be completed. Consult the CLI for troubleshooting."))
        Thread(target=work, daemon=True, name="rot4-scan-worker").start()

    def poll(self):
        try:
            event = self._events.get_nowait()
        except Empty:
            return None
        with self._lock:
            self._running = False
        return event

def export_to_new_folder(report, parent):
    """Export to a unique directory beneath the explicitly chosen parent."""
    base = Path(parent)
    if not base.is_dir():
        raise OSError("Choose an existing output directory.")
    destination = Path(mkdtemp(prefix="ROT4-WebScan-", dir=base))
    write_report(report, destination)
    return destination
