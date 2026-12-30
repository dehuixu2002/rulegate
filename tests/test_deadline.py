"""Replay cancellation against a loopback-only, deliberately stalled lab."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]


class DeadlineTests(unittest.TestCase):
    def stalled(self, phase, cancel=False, trickle=False):
        reached = threading.Event()
        release = threading.Event()
        sent = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path.startswith("/v1/traces/"):
                    if phase == "dispatch":
                        self.send_error(404)
                        return
                else:
                    sent.append(1)
                reached.set()
                if trickle:
                    self.send_response(200)
                    self.send_header("Content-Length", "200")
                    self.end_headers()
                    try:
                        while not release.wait(0.03):
                            self.wfile.write(b"x")
                    except OSError:
                        pass
                else:
                    release.wait(5)

        with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.02,))
            thread.start()
            url = f"http://127.0.0.1:{server.server_port}"
            folder = Path(tmp) / "stalled"
            corpus = Path(tmp) / "cases.json"
            corpus.write_text(json.dumps({"items": [
                {"label": "benign", "route": "profile", "method": "GET", "path": "/api/v1/profile"}
            ]}))
            args = [
                sys.executable, "scripts/gate_cli.py", "run", "--run-id", folder.name,
                "--corpus", str(corpus), "--edge", url, "--control", url,
                "--repeat", "6", "--concurrency", "2", "--fresh-connections",
                "--out", tmp, "--timeout", "10" if cancel else "0.4",
            ]
            with subprocess.Popen(args, cwd=ROOT, stdout=subprocess.DEVNULL) as proc:
                try:
                    self.assertTrue(reached.wait(4))
                    started = time.monotonic()
                    if cancel:
                        proc.send_signal(signal.SIGTERM)
                    code = proc.wait(timeout=1.8)
                    self.assertEqual(code, 2)
                    self.assertLess(time.monotonic() - started, 1.8)
                    fail = json.loads((folder / "incomplete.json").read_text())
                    self.assertEqual((fail["stage"], fail["decision"]), (phase, "INCONCLUSIVE"))
                    self.assertFalse((folder / "complete.json").exists())
                    self.assertLessEqual(len(sent), 2)
                finally:
                    release.set()
                    if proc.poll() is None:
                        proc.kill()
                    server.shutdown()
                    thread.join()

    def test_precheck_timeout(self):
        self.stalled("reserve")

    def test_queued_timeout(self):
        self.stalled("dispatch")

    def test_cancel(self):
        self.stalled("reserve", cancel=True)

    def test_cancel_queued(self):
        self.stalled("dispatch", cancel=True)

    def test_trickling_response_obeys_total_budget(self):
        self.stalled("dispatch", trickle=True)
