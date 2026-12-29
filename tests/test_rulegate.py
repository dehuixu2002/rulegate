from contextlib import closing
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "control-plane"))
from api import create_app
from upstreams import app, sink


class Correlation(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(tmp) / "events.sqlite"
        self.client = self.enterContext(TestClient(create_app(str(self.path))))

    def push(self, node="baseline", **changes):
        event = dict(trace_id="demo", node=node, policy_version="a"*64,
                     method="POST", route="articles", verdict="allow",
                     waf_eval_us=40, rule_ids=[])
        return self.client.post("/v1/events", json=event | changes)

    def read(self):
        return self.client.get("/v1/traces/demo")

    def test_order(self):
        self.assertEqual(self.read().status_code, 404)
        self.push("canary", waf_eval_us=23, verdict="block", rule_ids=[100002])
        self.assertEqual(self.read().json()["state"], "pending")
        self.push()
        pair = self.read().json()
        self.assertEqual(pair["transition"], "allow->block")
        self.assertEqual(pair["delta_us"], -17)

    def test_retries(self):
        self.assertTrue(self.push().json()["inserted"])
        self.assertFalse(self.push().json()["inserted"])
        self.assertEqual(self.push(verdict="block").status_code, 409)
        self.assertEqual(self.read().json()["events"]["baseline"]["verdict"], "allow")

    def test_invalid(self):
        self.push()
        self.push("canary", route="orders")
        self.assertEqual(self.read().json()["state"], "invalid")

    def test_inspection_failure(self):
        self.push()
        self.push("canary", verdict="error")
        self.assertEqual(self.read().json()["state"], "invalid")

    def test_validation(self):
        for bad in (dict(body="private"), dict(trace_id="..?"), dict(node="other"),
                    dict(waf_eval_us=-1), dict(rule_ids=["oops"])):
            self.assertEqual(self.push(**bad).status_code, 422)

    def test_persistence(self):
        self.push()
        with TestClient(create_app(str(self.path))) as reopened:
            self.assertEqual(reopened.get("/v1/traces/demo").json()["state"], "pending")
        with closing(sqlite3.connect(self.path)) as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")


class Isolation(unittest.TestCase):
    def test_sink(self):
        with TestClient(sink) as shadow, TestClient(app) as primary:
            path = "/api/v1/orders"
            self.assertEqual(shadow.post(path).status_code, 204)
            self.assertEqual(primary.post(path).json(), {"served_by": "primary"})

    def test_networks(self):
        services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
        for a, b in (("canary", "app"), ("baseline", "sink")):
            self.assertTrue(set(services[a]["networks"]).isdisjoint(services[b]["networks"]))
        for name, spec in services.items():
            for port in spec.get("ports", []):
                self.assertIn(name, ("edge", "control"))
                self.assertTrue(port.startswith("127.0.0.1:"))

    def test_mirror(self):
        resources = yaml.safe_load((ROOT / "envoy/envoy.yaml").read_text())["static_resources"]
        config = resources["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        routes = config["route_config"]["virtual_hosts"][0]["routes"]
        self.assertEqual(routes[0]["route"]["cluster"], "baseline")
        self.assertEqual(routes[0]["route"]["request_mirror_policies"],
                         [{"cluster": "canary", "disable_shadow_host_suffix_append": True}])
        self.assertEqual(routes[1]["direct_response"]["status"], 404)
