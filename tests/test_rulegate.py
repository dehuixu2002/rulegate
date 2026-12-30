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
        self.assertEqual(self.read().json()["conflicts"], {})
        self.assertEqual(self.push(verdict="block").status_code, 409)
        self.assertEqual(self.push(verdict="block").status_code, 409)
        rec = self.read().json()
        self.assertEqual(rec["events"]["baseline"]["verdict"], "allow")
        self.assertEqual(rec["conflicts"], {"baseline": 2})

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
                    dict(waf_eval_us=-1), dict(rule_ids=["oops"]),
                    dict(run_id="../bad"), dict(inbound_anomaly_score=-1),
                    dict(rule_meta=[dict(id=1, phase=1, severity=2, tags=["secret=val"])]),
                    dict(rule_meta=[dict(id=1, phase=1, severity=2, message="leak")])):
            self.assertEqual(self.push(**bad).status_code, 422)

    def test_redacted_metadata_and_run_id(self):
        meta = [dict(id=920230, phase=2, severity=4, tags=["paranoia-level/2", "attack-protocol", "OWASP_CRS"])]
        resp = self.push(run_id="run-01", inbound_anomaly_score=6, rule_ids=[920230], rule_meta=meta)
        self.assertEqual(resp.status_code, 200)
        # Identical retry remains idempotent without recording a conflict.
        retry = self.push(run_id="run-01", inbound_anomaly_score=6, rule_ids=[920230], rule_meta=meta)
        self.assertFalse(retry.json()["inserted"])
        self.assertEqual(self.read().json()["conflicts"], {})
        # Different run_id on same (trace, node) triggers 409 and records conflict.
        reuse = self.push(run_id="run-02", inbound_anomaly_score=6, rule_ids=[920230], rule_meta=meta)
        self.assertEqual(reuse.status_code, 409)
        self.assertEqual(self.read().json()["conflicts"], {"baseline": 1})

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
            before = primary.get("/_stats").json()
            self.assertEqual(shadow.post(path, content=b'{"a":1}').status_code, 204)
            self.assertEqual(primary.get("/_stats").json()["requests_total"], before["requests_total"])
            self.assertEqual(primary.post(path, content=b'{"a":1}').json(), {"served_by": "primary"})
            after = primary.get("/_stats").json()
            self.assertEqual(after["requests_total"], before["requests_total"] + 1)
            self.assertEqual(after["last_body_bytes"], len(b'{"a":1}'))
            self.assertEqual(after["corpus_label_seen_total"], before["corpus_label_seen_total"])
            self.assertEqual(shadow.get("/_stats").status_code, 404)

    def test_networks(self):
        services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
        for a, b in (("canary", "app"), ("baseline", "sink")):
            self.assertTrue(set(services[a]["networks"]).isdisjoint(services[b]["networks"]))
        for name, spec in services.items():
            for port in spec.get("ports", []):
                self.assertIn(name, ("edge", "control"))
                self.assertTrue(port.startswith("127.0.0.1:"))

    def test_idle_delivery_needs_both_original_nodes(self):
        from scripts.idle_check import delivered

        row = dict(enqueued=200, sent_ok=200, queue_full=0, send_failed=0,
                   send_rejected=0, send_conflict=0, inflight=0)
        nodes = {name: dict(row, instance=name) for name in ("baseline", "canary")}
        self.assertTrue(delivered(nodes, nodes, 200))
        self.assertFalse(delivered(nodes, {"baseline": nodes["baseline"]}, 200))
        for change in (dict(enqueued=199, sent_ok=199), dict(instance="restart"),
                       dict(inflight=1), dict(queue_full=1), dict(send_conflict=1)):
            with self.subTest(change=change):
                later = dict(nodes, canary=dict(nodes["canary"], **change))
                self.assertFalse(delivered(nodes, later, 200))

    def test_upstream_idle_deadline_precedes_gateway(self):
        resources = yaml.safe_load((ROOT / "envoy/envoy.yaml").read_text())["static_resources"]
        clusters = {c["name"]: c for c in resources["clusters"]}
        key = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
        for name in ("baseline", "canary"):
            with self.subTest(name=name):
                options = clusters[name]["typed_extension_protocol_options"][key]
                self.assertEqual(options["common_http_protocol_options"]["idle_timeout"], "3s")
                self.assertEqual(options["explicit_http_config"], {"http_protocol_options": {}})

    def test_mirror(self):
        resources = yaml.safe_load((ROOT / "envoy/envoy.yaml").read_text())["static_resources"]
        config = resources["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        routes = config["route_config"]["virtual_hosts"][0]["routes"]
        self.assertEqual(routes[0]["route"]["cluster"], "baseline")
        self.assertEqual(routes[0]["route"]["request_mirror_policies"],
                         [{"cluster": "canary", "disable_shadow_host_suffix_append": True}])
        self.assertEqual(routes[1]["direct_response"]["status"], 404)
