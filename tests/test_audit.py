import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from test_gate import make_pair, base_manifest, evaluate_run, GateBudget, VER_ALT, VER_C
from revalidation import compare_runs
from api import create_app
from fastapi.testclient import TestClient


def fixture(run="run-1", version=VER_C, lost=False, missing=False, latency=110):
    items = []
    observations = {}
    for label in ("benign", "attack"):
        tid = run + label
        items.append(dict(trace_id=tid, label=label, method="POST", route="orders"))
        verdict = "allow" if lost or label == "benign" else "block"
        if label == "benign" and missing:
            continue
        observations[tid] = make_pair(
            tid, "allow", verdict, c_ver=version, c_us=latency, b_run=run, c_run=run
        )
    return base_manifest(
        items, run_id=run, expected_canary_version=version, corpus_sha256="d" * 64
    ), observations


def replay(*args, **kwargs):
    return evaluate_run(*fixture(*args, **kwargs), GateBudget(max_p99_delta_us=50, require_run_id=True))


class Audit(unittest.TestCase):
    def test_invalid_observations(self):
        for field, value in (
            ("trace_id", "other"),
            ("node", "canary"),
            ("policy_version", None),
            ("waf_eval_us", -1),
            ("waf_eval_us", True),
            ("state", "pending"),
        ):
            manifest, obs = fixture()
            with self.subTest(field=field, value=value):
                row = obs["run-1benign"]
                target = row if field == "state" else row["events"]["baseline"]
                target[field] = value
                self.assertNotEqual(evaluate_run(manifest, obs)["decision"], "PASS")

    def test_bad_budget(self):
        for value in (float("nan"), float("inf"), -1, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                GateBudget(max_delta_fpr=value)

    def test_partial_client(self):
        self.assertEqual(
            evaluate_run(*fixture(), client_e2e_us={"run-1benign": 1})["decision"], "INCONCLUSIVE"
        )

    def test_rollback_latency(self):
        result = compare_runs(replay(), replay("candidate", VER_ALT), replay("rollback", latency=550))
        self.assertEqual(result["decision"], "FAIL")
        self.assertTrue(result["policy_restored"])
        self.assertEqual(result["rollback_health"], "FAIL")

    def test_independent_loss(self):
        result = compare_runs(replay(), replay("candidate", VER_ALT, lost=True, missing=True))
        self.assertEqual(result["decision"], "FAIL")
        self.assertEqual(result["protected_regressions"], [1])

    def test_unknown(self):
        m, obs = fixture()
        del obs["run-1attack"]
        self.assertEqual(evaluate_run(m, obs)["metrics"]["attack"]["canary_fn"], 0)

    def test_legacy(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "old.db")
            event = make_pair("old", "allow", "allow")["events"]["baseline"]
            for key in ("run_id", "rule_meta", "inbound_anomaly_score"):
                del event[key]
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE events(trace TEXT,node TEXT,payload TEXT,PRIMARY KEY(trace,node))")
                db.execute("INSERT INTO events VALUES (?,?,?)", ("old", "baseline", json.dumps(event)))
            with TestClient(create_app(path)) as client:
                self.assertEqual(client.post("/v1/events", json=event).json(), {"inserted": False})

    def test_batch_and_revision(self):
        with tempfile.TemporaryDirectory() as td, TestClient(create_app(str(Path(td) / "new.db"))) as client:
            run = "/v1/runs/audit"
            self.assertEqual(client.post(run, json={}).status_code, 200)
            self.assertEqual(client.post(run, json={}).status_code, 409)
            event = make_pair("check", "allow", "allow", b_run="audit")["events"]["baseline"]
            endpoint = "/v1/events/batch"
            receipts = client.post(endpoint, json=[event, {"unknown": "private-marker"}, event]).json()
            self.assertEqual([r["status"] for r in receipts], [200, 422, 200])
            self.assertNotIn("private-marker", json.dumps(receipts))
            self.assertFalse(receipts[2]["inserted"])
            url = run + "/observations"
            rev = client.get(url).json()["revision"]
            conflict = dict(event, waf_eval_us=event["waf_eval_us"] + 1)
            self.assertEqual(client.post(endpoint, json=[conflict]).json()[0]["status"], 409)
            self.assertEqual(client.get(url, params={"revision": rev}).status_code, 409)
            self.assertEqual(client.get("/v1/traces/check").status_code, 200)

    def test_raw_counter_snapshot(self):
        import hashlib
        from gate_cli import validate_snapshot, ROUTE_HASH

        stats = dict(
            node="canary",
            instance="abc",
            policy_version="a" * 64,
            modules="test",
            build_sha256=hashlib.sha256(b"test").hexdigest(),
            routes_sha256=ROUTE_HASH,
        )
        stats.update(
            dict.fromkeys(
                "enqueued sent_ok queue_full send_failed send_rejected send_conflict policy_reload_ok policy_reload_rejected batches attempts retried inflight queue_high".split(),
                0,
            )
        )
        validate_snapshot("canary", stats)
        for invalid in [None, False, -1, 0.1]:
            with self.assertRaises(ValueError):
                validate_snapshot("canary", dict(stats, send_failed=invalid))
        del stats["send_failed"]
        with self.assertRaises(ValueError):
            validate_snapshot("canary", stats)
