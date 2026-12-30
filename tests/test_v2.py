import json
import tempfile
import unittest
from pathlib import Path
from test_audit import replay, make_pair, VER_ALT, VER_C, compare_runs, TestClient, create_app
from contracts import load_routes, RAW


class ContractTests(unittest.TestCase):
    def test_mixed_batch_matches_sequential_revisions(self):
        events = list(make_pair("mixed", "allow", "block", b_run="one", c_run="two")["events"].values())
        for ordered in (events, events[::-1]):
            with tempfile.TemporaryDirectory() as td, TestClient(create_app(str(Path(td) / "db"))) as c:
                for _ in range(2):
                    receipts = c.post("/v1/events/batch", json=ordered).json()
                    self.assertEqual([ack["status"] for ack in receipts], [200, 200])
                    for event, expected in zip(ordered, (2, 1)):
                        page = c.get(f"/v1/runs/{event['run_id']}/observations").json()
                        self.assertEqual(page["revision"], expected)
                        self.assertEqual(set(page["observations"]["mixed"]["events"]), {event["node"]})

    def test_partial_restore(self):
        result = compare_runs(
            replay(), replay("trial", VER_ALT), replay("restore", VER_C, lost=True, missing=True)
        )
        self.assertEqual(result["decision"], "FAIL")
        self.assertEqual(result["rollback_protected_regressions"], [1])
        self.assertIn("rollback:incomplete_gate_evidence", result["reasons"])

    def test_media(self):
        trial = replay("trial", VER_ALT)
        trial["fixture_results"][0]["media"] = "application/json"
        self.assertEqual(compare_runs(replay(), trial)["decision"], "INCONCLUSIVE")

    def test_routes(self):
        with self.assertRaises(ValueError):
            load_routes(json.dumps(dict(json.loads(RAW), unknown=1)))

    def test_run_isolation(self):
        with tempfile.TemporaryDirectory() as td, TestClient(create_app(str(Path(td) / "test"))) as c:
            pair = make_pair("test", "allow", "block", b_run="one", c_run="two")["events"]
            for e in pair.values():
                self.assertEqual(c.post("/v1/events", json=e).status_code, 200)
            row = c.get("/v1/runs/one/observations").json()["observations"]["test"]
            self.assertEqual(row["state"], "invalid")
            self.assertEqual(set(row["events"]), {"baseline"})

    def test_rule_mapping(self):
        with tempfile.TemporaryDirectory() as td, TestClient(create_app(str(Path(td) / "test"))) as c:
            ev = make_pair("test", "allow", "block")["events"]["canary"]
            ev.update(rule_ids=[1], rule_meta=[dict(id=2, severity=2, phase=2, tags=[])])
            self.assertEqual(c.post("/v1/events", json=ev).status_code, 422)

    def test_seal_revocation(self):
        with tempfile.TemporaryDirectory() as td, TestClient(create_app(str(Path(td) / "test"))) as c:
            url = "/v1/runs/one"
            pair = list(make_pair("test", "allow", "block", b_run="one", c_run="one")["events"].values())
            c.post("/v1/events/batch", json=pair)
            body = dict(revision=2, traces=["test"], sent={"baseline": 1, "canary": 1})
            self.assertEqual(c.post(url + "/seal", json=body).status_code, 200)
            c.post("/v1/events/batch", json=pair)
            self.assertEqual(c.post(url + "/seal", json=body).status_code, 200)
            c.post("/v1/events", json=dict(pair[0], waf_eval_us=77))
            self.assertEqual(c.post(url + "/seal", json=body).status_code, 409)
            self.assertEqual(c.get(url + "/observations").json()["state"], "revoked")

    def test_page_sizes_restart_and_indexes(self):
        import sqlite3

        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "lab.sqlite")
            url = "/v1/runs/pages"
            with TestClient(create_app(path)) as c:
                self.assertEqual(c.post(url, json={"exclusive": True}).status_code, 200)
                self.assertEqual(c.post("/v1/runs/other", json={"exclusive": True}).status_code, 409)
                self.assertEqual(c.get(url + "/observations").json()["observations"], {})
                entries = [
                    event
                    for i in range(101)
                    for event in make_pair(f"t{i:03}", "allow", "block", b_run="pages", c_run="pages")[
                        "events"
                    ].values()
                ]
                for offset in range(0, len(entries), 100):
                    acks = c.post("/v1/events/batch", json=entries[offset : offset + 100]).json()
                    self.assertTrue(all(r["status"] == 200 for r in acks))
                for size in (1, 99, 100):
                    page = c.get(url + "/observations", params=dict(limit=size)).json()
                    self.assertEqual(len(page["observations"]), size)
                    self.assertEqual(page["revision"], 202)
                    self.assertEqual(page["next"], f"t{size - 1:03}")
                self.assertEqual(c.get(url + "/observations?limit=101").status_code, 422)
                self.assertEqual(c.get(url + "/observations?cursor=t099").status_code, 422)
                tail = c.get(url + "/observations?cursor=t099&revision=202").json()
                self.assertIsNone(tail["next"])
                self.assertEqual(list(tail["observations"]), ["t100"])
                seal = {
                    "traces": [f"t{i:03}" for i in range(101)],
                    "sent": {"baseline": 101, "canary": 101},
                    "revision": 202,
                }
                self.assertEqual(c.post(url + "/seal", json=seal).status_code, 200)
                self.assertEqual(c.post("/v1/runs/other", json={"exclusive": True}).status_code, 200)
            with TestClient(create_app(path)) as c:
                self.assertEqual(c.get(url + "/observations").json()["state"], "sealed")
                c.post("/v1/events", json=dict(entries[0], trace_id="late"))
                self.assertEqual(c.get(url + "/observations?cursor=t099&revision=202").status_code, 409)
                self.assertEqual(c.get(url + "/observations").json()["state"], "revoked")
                db = sqlite3.connect(path)
                try:
                    plan = db.execute(
                        "EXPLAIN QUERY PLAN SELECT DISTINCT trace FROM events WHERE run_id=? AND trace>? ORDER BY trace LIMIT 100",
                        ("pages", ""),
                    ).fetchall()
                    self.assertIn("run_trace", str(plan))
                    db.execute("BEGIN IMMEDIATE")
                    self.assertEqual(c.post("/v1/events", json=entries[0]).status_code, 503)
                finally:
                    db.close()

    def test_explicit_rule_loss(self):
        before = replay()
        after = replay("trial", VER_ALT)
        for r in (before, after):
            r["fixture_results"][1].update(required_rules=[100032], canary_rules=[100032])
        self.assertEqual(compare_runs(before, after)["decision"], "PASS")
        after["fixture_results"][1]["canary_rules"] = []
        result = compare_runs(before, after)
        self.assertEqual(result["decision"], "FAIL")
        self.assertIn("candidate:required_rule_missing", result["reasons"])

    def test_wrong_policy_does_not_prove_loss(self):
        lost = replay("trial", VER_ALT, missing=True, lost=True)
        lost["policy_versions"]["expected"]["canary"] = VER_C
        self.assertEqual(compare_runs(replay(), lost)["decision"], "INCONCLUSIVE")

    def test_release_propagates_inconclusive(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        import acceptance

        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            run = folder / (folder.name + "-release")
            run.mkdir()
            (run / "complete.json").write_text("{}")
            with (
                patch.object(acceptance, "_lab_url", return_value="http://127.0.0.1:1"),
                patch.object(acceptance.subprocess, "run", return_value=SimpleNamespace(returncode=2)),
                patch.object(
                    acceptance,
                    "verified_file",
                    return_value=dict(decision="INCONCLUSIVE", exit_code=2, reasons=["missing"]),
                ),
            ):
                self.assertEqual(acceptance.replay(folder, "release", "synthetic_v1")["exit_code"], 2)
