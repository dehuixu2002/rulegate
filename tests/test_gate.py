import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "control-plane"))
sys.path.insert(0, str(ROOT / "scripts"))

from gate import GateBudget, evaluate_run, percentile_nearest_rank, render_markdown  # noqa: E402
from revalidation import compare_runs  # noqa: E402
from review import check_scope  # noqa: E402
import gate_cli  # noqa: E402

VER_B = "a" * 64
VER_C = "b" * 64
VER_ALT = "c" * 64


def make_event(
    trace_id: str,
    node: str,
    verdict: str,
    *,
    method: str = "POST",
    route: str = "orders",
    waf_eval_us: int = 100,
    version: str | None = None,
    run_id: str | None = "run-1",
    rule_ids: list[int] | None = None,
    rule_meta: list[dict] | None = None,
) -> dict:
    return {
        "trace_id": trace_id,
        "node": node,
        "policy_version": version or (VER_B if node == "baseline" else VER_C),
        "method": method,
        "route": route,
        "verdict": verdict,
        "waf_eval_us": waf_eval_us,
        "rule_ids": rule_ids if rule_ids is not None else ([100002] if verdict == "block" else []),
        "run_id": run_id,
        "inbound_anomaly_score": 5 if verdict == "block" else 0,
        "rule_meta": rule_meta or [],
    }


def make_pair(trace_id: str, bv: str, cv: str, **kw) -> dict:
    b_us = kw.pop("b_us", 100)
    c_us = kw.pop("c_us", 120)
    b_ver = kw.pop("b_ver", VER_B)
    c_ver = kw.pop("c_ver", VER_C)
    b_run = kw.pop("b_run", "run-1")
    c_run = kw.pop("c_run", "run-1")
    route = kw.pop("route", "orders")
    b_route = kw.pop("b_route", route)
    c_route = kw.pop("c_route", route)
    b_ev = make_event(trace_id, "baseline", bv, waf_eval_us=b_us, version=b_ver, run_id=b_run, route=b_route, **kw)
    c_ev = make_event(trace_id, "canary", cv, waf_eval_us=c_us, version=c_ver, run_id=c_run, route=c_route, **kw)
    invalid = (b_ev["method"], b_ev["route"]) != (c_ev["method"], c_ev["route"]) or "error" in (bv, cv)
    return {
        "state": "invalid" if invalid else "paired",
        "events": {"baseline": b_ev, "canary": c_ev},
        "conflicts": {},
    }


def base_manifest(items: list[dict], **kw) -> dict:
    return {
        "run_id": "run-1",
        "corpus_name": "unit",
        "corpus_kind": "synthetic_pipeline_check",
        "expected_baseline_version": VER_B,
        "expected_canary_version": VER_C,
        "items": items,
        **kw,
    }


class GateEvaluationTests(unittest.TestCase):
    def test_pass_all_four_transitions_and_metrics(self):
        items = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "b2", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "b3", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
            {"trace_id": "a2", "label": "attack", "method": "POST", "route": "orders"},
        ]
        obs = {
            "b1": make_pair("b1", "allow", "allow", b_us=100, c_us=110),
            "b2": make_pair("b2", "block", "allow", b_us=90, c_us=100),  # resolved FP
            "b3": make_pair("b3", "allow", "block", b_us=100, c_us=115),  # new FP (net delta FPR = 0)
            "a1": make_pair("a1", "block", "block", b_us=80, c_us=95),
            "a2": make_pair("a2", "allow", "block", b_us=110, c_us=130,
                            rule_meta=[{"id": 100002, "phase": 1, "severity": 2, "tags": ["paranoia-level/2"]}]),
        }
        rep = evaluate_run(
            base_manifest(items),
            obs,
            GateBudget(max_delta_fpr=0.0, max_p99_delta_us=50, require_run_id=True),
            client_e2e_us={i["trace_id"]: 500 for i in items},
        )
        self.assertEqual(rep["decision"], "PASS")
        self.assertEqual(rep["exit_code"], 0)
        self.assertEqual(rep["transitions"]["overall"], {
            "allow->allow": 1, "allow->block": 2, "block->allow": 1, "block->block": 1
        })
        self.assertEqual(rep["metrics"]["benign"]["new_fp"], 1)
        self.assertEqual(rep["metrics"]["benign"]["resolved_fp"], 1)
        self.assertAlmostEqual(rep["metrics"]["benign"]["delta_fpr"], 0.0)
        self.assertEqual(rep["metrics"]["attack"]["new_leak"], 0)
        self.assertEqual(rep["metrics"]["attack"]["newly_detected"], 1)
        self.assertAlmostEqual(rep["metrics"]["attack"]["delta_detection_rate"], 0.5)
        self.assertEqual(rep["newly_blocking_rules"][0]["id"], 100002)
        md = render_markdown(rep)
        self.assertIn("PASS", md)
        self.assertIn("nearest-rank", md)
        self.assertIn("Synthetic pipeline check", md)

    def test_new_leak_fails_immediately_even_if_incomplete(self):
        items = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
        ]
        obs = {
            "b1": None,  # missing both
            "a1": make_pair("a1", "block", "allow"),  # confirmed leak!
        }
        rep = evaluate_run(base_manifest(items), obs, GateBudget(require_run_id=True))
        self.assertEqual(rep["decision"], "FAIL")
        self.assertEqual(rep["exit_code"], 1)
        self.assertIn("new_leak_detected:1", rep["reasons"])
        self.assertIn("missing_both:1", rep["reasons"])

    def test_false_positive_clusters_group_matches_and_count_protected_overlap(self):
        rules = [
            {"id": 920200, "severity": 2},
            {"id": 932236, "severity": 2},
            {"id": 949110, "severity": 0},
            {"id": 901100, "severity": 0},
        ]
        items = [
            {"trace_id": tid, "label": label, "method": "POST", "route": route}
            for tid, label, route in (
                ("b2", "benign", "articles"), ("b1", "benign", "articles"),
                ("b3", "benign", "orders"), ("a1", "attack", "articles"),
                ("a2", "attack", "articles"), ("a3", "attack", "articles"),
                ("a4", "attack", "articles"), ("a5", "attack", "orders"),
            )
        ]
        obs = {
            "b2": make_pair("b2", "allow", "block", route="articles", rule_meta=rules),
            "b1": make_pair("b1", "allow", "block", route="articles", rule_meta=rules[::-1] + rules[:1]),
            "b3": make_pair("b3", "allow", "block", rule_meta=rules),
            "a1": make_pair("a1", "block", "block", route="articles", rule_ids=[920200, 932236]),
            "a2": make_pair("a2", "allow", "allow", route="articles", rule_ids=[932236]),
            "a3": make_pair("a3", "allow", "block", route="articles", rule_meta=rules[2:]),
            "a4": None,
            "a5": make_pair("a5", "block", "block", rule_meta=rules),
        }
        report = evaluate_run(base_manifest(items), obs)
        articles, orders = report["false_positive_clusters"]
        self.assertEqual(report["decision"], "INCONCLUSIVE")
        self.assertEqual(articles, {
            "method": "POST",
            "route": "articles",
            "policy_versions": {"baseline": VER_B, "canary": VER_C},
            "candidate_rule_ids": [920200, 932236],
            "sample_count": 2,
            "trace_ids": ["b1", "b2"],
            "protected_expected": 4,
            "protected_paired": 3,
            "protected_blocked_with_rule_match": 1,
            "protected_blocked_trace_ids_by_rule": {"920200": ["a1"], "932236": ["a1"]},
            "review_status": "field_attribution_required",
        })
        self.assertEqual(orders["trace_ids"], ["b3"])
        self.assertEqual(orders["protected_paired"], 1)
        self.assertIn("| 920200, 932236 | 2 | 3/4 | 1 |", render_markdown(report))

    def test_false_positive_clusters_keep_policy_versions_and_unresolved_scope_separate(self):
        rules = [{"id": 932236, "severity": 2}]
        items = [
            {"trace_id": tid, "label": "benign", "method": "POST", "route": route}
            for tid, route in (("legacy", "orders"), ("b1", "orders"), ("b2", "orders"), ("b3", "other"))
        ]
        items.append({"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"})
        obs = {
            "legacy": make_pair("legacy", "allow", "block", rule_ids=[932236]),
            "b1": make_pair("b1", "allow", "block", rule_meta=rules),
            "b2": make_pair("b2", "allow", "block", rule_meta=rules, c_ver=VER_ALT),
            "b3": make_pair("b3", "allow", "block", rule_meta=rules, route="other"),
            "a1": make_pair("a1", "block", "block", rule_meta=rules),
        }
        report = evaluate_run(base_manifest(items), obs)
        by_trace = {cluster["trace_ids"][0]: cluster for cluster in report["false_positive_clusters"]}
        self.assertEqual(set(by_trace), {"legacy", "b1", "b2", "b3"})
        self.assertEqual(by_trace["legacy"]["review_status"], "rule_evidence_missing")
        self.assertIsNone(by_trace["legacy"]["protected_blocked_with_rule_match"])
        self.assertEqual(by_trace["b1"]["protected_blocked_with_rule_match"], 1)
        self.assertEqual(by_trace["b2"]["protected_paired"], 0)
        self.assertEqual(by_trace["b3"]["review_status"], "scope_unresolved")

    def test_fp_and_latency_budgets_fail(self):
        items = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
        ]
        obs = {
            "b1": make_pair("b1", "allow", "block", b_us=100, c_us=500),
            "a1": make_pair("a1", "block", "block", b_us=100, c_us=120),
        }
        rep = evaluate_run(
            base_manifest(items),
            obs,
            GateBudget(max_new_fp=0, max_delta_fpr=0.0, max_p99_delta_us=100,
                       max_per_req_p99_delta_us=100, max_client_e2e_p99_us=200),
            client_e2e_us={"b1": 900, "a1": 100},
        )
        self.assertEqual(rep["decision"], "FAIL")
        self.assertEqual(rep["exit_code"], 1)
        for prefix in (
            "new_fp_budget_exceeded",
            "delta_fpr_budget_exceeded",
            "p99_delta_budget_exceeded",
            "per_req_p99_delta_budget_exceeded",
            "client_e2e_p99_budget_exceeded",
        ):
            self.assertTrue(any(r.startswith(prefix) for r in rep["reasons"]), rep["reasons"])

    def test_missing_both_single_side_and_timeout(self):
        items = [
            {"trace_id": "m0", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "mb", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "mc", "label": "attack", "method": "POST", "route": "orders"},
        ]
        obs = {
            "m0": None,
            "mb": {"state": "pending", "events": {"canary": make_event("mb", "canary", "allow")}, "conflicts": {}},
            "mc": {"state": "pending", "events": {"baseline": make_event("mc", "baseline", "block")}, "conflicts": {}},
        }
        rep = evaluate_run(base_manifest(items), obs, timed_out_traces={"m0", "mb", "mc"})
        self.assertEqual(rep["decision"], "INCONCLUSIVE")
        self.assertEqual(rep["exit_code"], 2)
        self.assertEqual(rep["counts"]["missing_both"], 1)
        self.assertEqual(rep["counts"]["missing_baseline"], 1)
        self.assertEqual(rep["counts"]["missing_canary"], 1)
        self.assertEqual(rep["counts"]["timed_out"], 3)
        # Denominators stay bound to manifest (never silently shrunk).
        self.assertEqual(rep["metrics"]["benign"]["denominator"], 2)
        self.assertEqual(rep["metrics"]["benign"]["paired_denominator"], 0)
        self.assertEqual(rep["metrics"]["attack"]["denominator"], 1)

    def test_conflict_prevents_pass_and_excludes_poisoned_pair(self):
        items = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
        ]
        obs = {
            "b1": {**make_pair("b1", "allow", "allow"), "conflicts": {"canary": 1}},
            "a1": make_pair("a1", "block", "block"),
        }
        rep = evaluate_run(base_manifest(items), obs)
        self.assertEqual(rep["decision"], "INCONCLUSIVE")
        self.assertEqual(rep["exit_code"], 2)
        self.assertEqual(rep["counts"]["conflicts"], 1)
        self.assertEqual(rep["counts"]["paired_valid"], 1)

    def test_cross_run_reuse_duplicate_and_version_mixing(self):
        items = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},  # duplicate in manifest
            {"trace_id": "b2", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
        ]
        obs = {
            "b1": make_pair("b1", "allow", "allow", b_run="old-run", c_run="old-run"),
            "b2": make_pair("b2", "allow", "allow", c_ver=VER_ALT),
            "a1": make_pair("a1", "block", "block"),
        }
        rep = evaluate_run(base_manifest(items), obs, preexisting_traces={"b2"})
        self.assertEqual(rep["decision"], "INCONCLUSIVE")
        self.assertEqual(rep["counts"]["duplicate_manifest_traces"], 1)
        self.assertEqual(rep["counts"]["cross_run_reuse"], 2)
        self.assertGreaterEqual(rep["counts"]["mixed_policy_version"], 2)

    def test_engine_error_invalid_pair_and_telemetry_drop(self):
        items = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "b2", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
        ]
        obs = {
            "b1": make_pair("b1", "allow", "error"),
            "b2": make_pair("b2", "allow", "allow", b_route="orders", c_route="articles"),
            "a1": make_pair("a1", "block", "block"),
        }
        rep = evaluate_run(
            base_manifest(items),
            obs,
            node_stats_delta={"canary": {"queue_full": 2, "send_failed": 1, "send_rejected": 1, "send_conflict": 1}},
        )
        self.assertEqual(rep["decision"], "INCONCLUSIVE")
        self.assertEqual(rep["counts"]["engine_errors"], 1)
        self.assertEqual(rep["counts"]["invalid_pairs"], 1)
        self.assertEqual(rep["counts"]["telemetry_drops"], 4)

    def test_missing_denominator_and_insufficient_samples(self):
        only_benign = [{"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"}]
        rep1 = evaluate_run(base_manifest(only_benign), {"b1": make_pair("b1", "allow", "allow")})
        self.assertEqual(rep1["decision"], "INCONCLUSIVE")
        self.assertIn("missing_attack_denominator", rep1["reasons"])

        both = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
        ]
        rep2 = evaluate_run(
            base_manifest(both),
            {"b1": make_pair("b1", "allow", "allow"), "a1": make_pair("a1", "block", "block")},
            GateBudget(min_benign_samples=2, min_attack_samples=2),
        )
        self.assertEqual(rep2["decision"], "INCONCLUSIVE")
        self.assertIn("insufficient_benign_samples:1<2", rep2["reasons"])
        self.assertIn("insufficient_attack_samples:1<2", rep2["reasons"])

    def test_missing_run_id_when_required(self):
        items = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
        ]
        obs = {
            "b1": make_pair("b1", "allow", "allow", b_run=None, c_run=None),
            "a1": make_pair("a1", "block", "block"),
        }
        rep = evaluate_run(base_manifest(items), obs, GateBudget(require_run_id=True))
        self.assertEqual(rep["decision"], "INCONCLUSIVE")
        self.assertEqual(rep["counts"]["invalid_pairs"], 1)

    def test_quantile_diff_of_p99_vs_per_request_delta(self):
        # Baseline [100, 1000], Canary [1000, 100] -> marginal p99 diff is 0,
        # while per-request delta is [-900, +900] => p99 of per-request delta is +900!
        self.assertEqual(percentile_nearest_rank([100, 1000], 99), 1000)
        items = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
        ]
        obs = {
            "b1": make_pair("b1", "allow", "allow", b_us=100, c_us=1000),
            "a1": make_pair("a1", "block", "block", b_us=1000, c_us=100),
        }
        rep = evaluate_run(base_manifest(items), obs)
        self.assertEqual(rep["latency"]["diff_of_p99_us"], 0)
        self.assertEqual(rep["latency"]["per_request_delta_us"]["p99"], 900)

    def test_cli_evaluate_exit_codes(self):
        items = [
            {"trace_id": "b1", "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": "a1", "label": "attack", "method": "POST", "route": "orders"},
        ]
        with tempfile.TemporaryDirectory() as td:
            mpath = Path(td) / "manifest.json"
            opath = Path(td) / "obs.json"
            out_dir = Path(td) / "out"
            mpath.write_text(json.dumps(base_manifest(items)))

            opath.write_text(json.dumps({
                "b1": make_pair("b1", "allow", "allow"),
                "a1": make_pair("a1", "block", "block"),
            }))
            self.assertEqual(gate_cli.main(["evaluate", "--manifest", str(mpath), "--observations", str(opath), "--out", str(out_dir)]), 0)
            self.assertTrue((out_dir / "report.json").exists())
            self.assertTrue((out_dir / "report.md").exists())

            opath.write_text(json.dumps({
                "b1": make_pair("b1", "allow", "allow"),
                "a1": make_pair("a1", "block", "allow"),
            }))
            self.assertEqual(gate_cli.main(["evaluate", "--manifest", str(mpath), "--observations", str(opath)]), 1)

            opath.write_text(json.dumps({"b1": make_pair("b1", "allow", "allow"), "a1": None}))
            self.assertEqual(gate_cli.main(["evaluate", "--manifest", str(mpath), "--observations", str(opath)]), 2)

    def test_synthetic_corpora_are_valid(self):
        for name in ("boundary.json", "synthetic_v1.json"):
            data = json.loads((ROOT / "corpora" / name).read_text())
            self.assertIn("items", data)
            self.assertGreater(len(data["items"]), 0)
            for item in data["items"]:
                self.assertIn(item["label"], ("benign", "attack"))
                self.assertTrue(item["path"].startswith("/api/v1/"), item)
                self.assertIn(item["route"], ("articles", "orders", "search", "profile", "other"))

    def test_late_pair_and_decreasing_telemetry_counters_make_run_inconclusive(self):
        items = [
            {"trace_id": tid, "label": label, "method": "POST", "route": "orders"}
            for tid, label in (("b1", "benign"), ("a1", "attack"))
        ]
        observations = {"b1": make_pair("b1", "allow", "allow"), "a1": make_pair("a1", "allow", "block")}
        deltas = gate_cli._diff_stats({"canary": {"sent_ok": 5}}, {"canary": {"sent_ok": 3}})
        result = evaluate_run(base_manifest(items), observations, timed_out_traces={"b1"}, node_stats_delta=deltas)
        self.assertEqual(result["decision"], "INCONCLUSIVE")
        self.assertIn("timed_out:1", result["reasons"])
        self.assertIn("telemetry_counter_resets:1", result["reasons"])
        self.assertEqual(result["counts"]["paired_valid"], 1)

    def test_load_profile_client_failures_affect_gate(self):
        items = [
            {"trace_id": tid, "label": label, "method": "POST", "route": "orders"}
            for tid, label in (("b1", "benign"), ("a1", "attack"))
        ]
        observations = {"b1": make_pair("b1", "allow", "allow"), "a1": make_pair("a1", "allow", "block")}
        for transport, server, decision, reason in (
            (1, 0, "INCONCLUSIVE", "client_transport_errors:1"),
            (0, 1, "FAIL", "client_server_errors:1"),
        ):
            with self.subTest(decision=decision):
                result = evaluate_run(
                    base_manifest(items), observations,
                    load_profile={"transport_errors": transport, "server_errors": server},
                )
                self.assertEqual(result["decision"], decision)
                self.assertIn(reason, result["reasons"])

    def test_regular_cli_fails_on_503_even_with_complete_waf_pairs(self):
        corpus = {"items": [
            {"label": label, "method": "POST", "route": "orders", "path": "/api/v1/orders"}
            for label in ("benign", "attack")
        ]}
        sent = {}

        def send(item, *, edge, run_id, opener):
            trace_id = item["trace_id"]
            verdict, status = ("block", 200) if item["label"] == "attack" else ("allow", 503)
            sent[trace_id] = make_pair(trace_id, "allow", verdict, b_run=run_id, c_run=run_id)
            return 100, status

        def fetch(control_url, trace_id, *, opener):
            return sent.get(trace_id)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            corpus_path = root / "corpus.json"
            corpus_path.write_text(json.dumps(corpus))
            args = ["run", "--corpus", str(corpus_path), "--out", str(root), "--run-id", "serial-test"]
            with patch.object(gate_cli, "_send_request", side_effect=send), \
                 patch.object(gate_cli, "_fetch_trace", side_effect=fetch), redirect_stdout(StringIO()):
                self.assertEqual(gate_cli.main(args), 1)
            report = json.loads((root / "serial-test" / "report.json").read_text())
            self.assertEqual(report["counts"]["paired_valid"], 2)
            self.assertIsNone(report["load_profile"])
            self.assertEqual(report["client_outcomes"]["http_statuses"], {"200": 1, "503": 1})
            self.assertEqual(report["reasons"], ["client_server_errors:1"])
            observations = root / "observations.json"
            observations.write_text(json.dumps(sent))
            with redirect_stdout(StringIO()):
                code = gate_cli.main([
                    "evaluate", "--manifest", str(root / "serial-test/manifest.json"),
                    "--observations", str(observations), "--out", str(root / "review"),
                ])
            self.assertEqual(code, 1)
            reviewed = json.loads((root / "review/report.json").read_text())
            self.assertEqual(reviewed, report)

    def test_repeated_cli_dispatch_uses_unique_traces_and_collects_parallel_results(self):
        corpus = {"items": [
            {"label": label, "method": "POST", "route": "orders", "path": "/api/v1/orders"}
            for label in ("benign", "attack")
        ]}
        overlap = Barrier(2, timeout=3)
        sent = {}

        def send(item, *, edge, run_id, opener):
            overlap.wait()
            verdict = "block" if item["label"] == "attack" else "allow"
            sent[item["trace_id"]] = make_pair(item["trace_id"], "allow", verdict, b_run=run_id, c_run=run_id)
            return 100, 200

        def fetch(control_url, trace_id, *, opener):
            return sent.get(trace_id)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            corpus_path = root / "corpus.json"
            corpus_path.write_text(json.dumps(corpus))
            args = ["run", "--corpus", str(corpus_path), "--repeat", "2", "--concurrency", "2",
                    "--out", str(root), "--run-id", "profile-test"]
            with patch.object(gate_cli, "_send_request", side_effect=send), \
                 patch.object(gate_cli, "_fetch_trace", side_effect=fetch), redirect_stdout(StringIO()):
                self.assertEqual(gate_cli.main(args), 0)
            report = json.loads((root / "profile-test" / "report.json").read_text())
            self.assertEqual(report["workload"], {"repeat": 2, "concurrency": 2})
            self.assertEqual(len(sent), 4)
            self.assertEqual([f["label"] for f in report["fixture_results"]], ["benign", "attack"] * 2)
            self.assertEqual(report["counts"]["paired_valid"], 4)
            self.assertEqual(report["load_profile"]["http_statuses"], {"200": 4})
            self.assertEqual(report["latency"]["client_e2e_us"]["n"], 4)

    def test_load_rejects_non_loopback_before_network_access(self):
        with tempfile.TemporaryDirectory() as td:
            corpus_path = Path(td) / "corpus.json"
            corpus_path.write_text('{"items": []}')
            args = ["run", "--corpus", str(corpus_path), "--concurrency", "2", "--edge", "http://192.0.2.1"]
            with patch.object(gate_cli, "_fetch_trace") as fetch, redirect_stderr(StringIO()):
                self.assertEqual(gate_cli.main(args), 2)
                fetch.assert_not_called()


class ReviewScopeTests(unittest.TestCase):
    def setUp(self):
        items = [
            {"trace_id": tid, "label": label, "method": "POST", "route": "orders"}
            for tid, label in (("b1", "benign"), ("a1", "attack"), ("a2", "attack"))
        ]
        self.manifest = base_manifest(items)
        self.observations = {
            "b1": make_pair("b1", "allow", "block", rule_meta=[
                {"id": 920200, "severity": 2}, {"id": 932236, "severity": 2},
            ]),
            "a1": make_pair("a1", "block", "block", rule_ids=[932236]),
            "a2": make_pair("a2", "block", "block", rule_ids=[920200]),
        }
        self.scope = {
            "run_id": "run-1",
            "method": "POST",
            "path": "/api/v1/orders",
            "json_field": "memo",
            "rule_id": 932236,
            "policy_versions": {"baseline": VER_B, "canary": VER_C},
            "false_positive_trace_id": "b1",
            "protected_field_trace_ids": ["a1"],
        }

    def test_scope_uses_exact_rule_coverage_and_reviewed_trace(self):
        report = evaluate_run(self.manifest, self.observations)
        self.assertEqual(report["decision"], "FAIL")
        self.assertEqual(check_scope(self.scope, report)["status"], "REVIEWABLE")
        unreviewed = check_scope({**self.scope, "protected_field_trace_ids": []}, report)
        self.assertEqual(unreviewed["reasons"], ["no_field_reviewed_protected_trace"])
        other_rule = check_scope({**self.scope, "protected_field_trace_ids": ["a2"]}, report)
        self.assertEqual(other_rule["reasons"], ["protected_trace_outside_scoped_rule_evidence"])
        report["false_positive_clusters"][0]["protected_blocked_trace_ids_by_rule"]["932236"] = "a1"
        self.assertEqual(check_scope(self.scope, report)["reasons"], ["rule_level_coverage_unavailable"])
        report["false_positive_clusters"][0].pop("protected_blocked_trace_ids_by_rule")
        legacy = check_scope(self.scope, report)
        self.assertEqual(legacy["reasons"], ["rule_level_coverage_unavailable"])
        self.assertIsNone(legacy["protected_blocked_for_rule"])

    def test_scope_holds_without_target_rule_coverage_even_if_other_rule_is_covered(self):
        self.observations["a1"] = make_pair("a1", "block", "block", rule_ids=[920200])
        report = evaluate_run(self.manifest, self.observations)
        self.assertEqual(report["false_positive_clusters"][0]["protected_blocked_with_rule_match"], 2)
        result = check_scope({**self.scope, "protected_field_trace_ids": []}, report)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["reasons"], ["no_protected_block_for_scoped_rule"])
        self.assertEqual(result["protected_blocked_for_rule"], 0)

    def test_scope_requires_complete_source_run_and_matching_policy_digests(self):
        self.observations["a2"] = make_pair("a2", "block", "allow", c_ver=VER_ALT)
        report = evaluate_run(self.manifest, self.observations)
        result = check_scope({**self.scope, "run_id": "old-run"}, report)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["reasons"], [
            "source_run_mismatch", "source_policy_version_mismatch",
            "source_evidence_incomplete", "source_protection_regression_or_unverified",
        ])

    def test_scope_requires_single_literal_path_field_and_rule(self):
        report = evaluate_run(self.manifest, self.observations)
        for invalid in (
            {"method": "*"}, {"path": "/api/v1/*"}, {"path": "/api/v1/orders?any=1"},
            {"json_field": "memo.*"}, {"rule_id": [932236]}, {"predicate": "unexpected"},
            {"policy_versions": {"baseline": VER_B[:12], "canary": VER_C}},
            {"protected_field_trace_ids": ["a1", "a1"]},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check_scope({**self.scope, **invalid}, report)

    def test_review_cli_status_and_duplicate_key_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            scope_path = Path(td) / "scope.json"
            report_path = Path(td) / "report.json"
            report_path.write_text(json.dumps(evaluate_run(self.manifest, self.observations)))
            args = ["review", "--scope", str(scope_path), "--report", str(report_path)]
            cases = (
                (json.dumps(self.scope), 0, "REVIEWABLE"),
                (json.dumps({**self.scope, "protected_field_trace_ids": []}), 1, "HOLD"),
                ('{"path":"/api/v1/*","path":"/api/v1/orders"}', 2, "INVALID_INPUT"),
            )
            for source, exit_code, status in cases:
                scope_path.write_text(source)
                with self.subTest(status=status), redirect_stdout(StringIO()) as output:
                    self.assertEqual(gate_cli.main(args), exit_code)
                    self.assertEqual(json.loads(output.getvalue())["status"], status)


class RevalidationTests(unittest.TestCase):
    def replay_report(self, name, protected_verdict="block", canary_version=VER_C, corpus="d" * 64):
        benign_id = f"{name}-benign"
        protected_id = f"{name}-protected"
        manifest = base_manifest([
            {"trace_id": benign_id, "label": "benign", "method": "POST", "route": "orders"},
            {"trace_id": protected_id, "label": "attack", "method": "POST", "route": "orders"},
        ], run_id=name, corpus_sha256=corpus, expected_canary_version=canary_version)
        observations = {
            benign_id: make_pair(benign_id, "allow", "allow", c_ver=canary_version, b_run=name, c_run=name),
            protected_id: make_pair(protected_id, "allow", protected_verdict, c_ver=canary_version, b_run=name, c_run=name),
        }
        return evaluate_run(manifest, observations, GateBudget(require_run_id=True))

    def test_canary_loss_is_visible_even_when_both_gates_pass(self):
        reference = self.replay_report("reference")
        candidate = self.replay_report("candidate", protected_verdict="allow", canary_version=VER_ALT)
        self.assertEqual((reference["decision"], candidate["decision"]), ("PASS", "PASS"))
        result = compare_runs(reference, candidate)
        self.assertEqual(result["decision"], "FAIL")
        self.assertEqual(result["reasons"], ["canary_protection_regression"])
        self.assertEqual(result["protected_regressions"], [1])
        self.assertEqual(result["candidate_protected_allowed"], 1)
        self.assertEqual(result["canary_changes"][0]["candidate_trace_id"], "candidate-protected")

    def test_new_benign_block_is_not_offset_by_resolving_another_block(self):
        def replay(name, canary_verdicts, version):
            labels = ("benign", "benign", "attack")
            baseline_verdicts = ("block", "allow", "allow")
            trace_ids = [f"{name}-{i}" for i in range(len(labels))]
            manifest = base_manifest([
                {"trace_id": trace_id, "label": label, "method": "POST", "route": "orders"}
                for trace_id, label in zip(trace_ids, labels, strict=True)
            ], run_id=name, corpus_sha256="d" * 64, expected_canary_version=version)
            observations = {
                tid: make_pair(tid, bv, cv, c_ver=version, b_run=name, c_run=name)
                for tid, bv, cv in zip(trace_ids, baseline_verdicts, canary_verdicts, strict=True)
            }
            return evaluate_run(manifest, observations, GateBudget(require_run_id=True))

        reference = replay("reference", ("block", "allow", "block"), VER_C)
        candidate = replay("candidate", ("allow", "block", "block"), VER_ALT)
        self.assertEqual((reference["decision"], candidate["decision"]), ("PASS", "PASS"))
        self.assertEqual(candidate["metrics"]["benign"]["delta_fpr"], 0.0)
        result = compare_runs(reference, candidate)
        self.assertEqual(result["decision"], "FAIL")
        self.assertEqual(result["reasons"], ["canary_benign_block_budget_exceeded"])
        self.assertEqual(result["resolved_benign_blocks"], [0])
        self.assertEqual(result["new_benign_blocks"], [1])
        self.assertEqual(compare_runs(reference, candidate, max_new_benign_blocks=1)["decision"], "PASS")

    def test_rollback_requires_restored_version_and_fixture_verdicts(self):
        reference = self.replay_report("reference")
        candidate = self.replay_report("candidate", canary_version=VER_ALT)
        restored = self.replay_report("restored")
        self.assertEqual(compare_runs(reference, candidate, restored)["decision"], "PASS")
        unrestored = self.replay_report("unrestored", protected_verdict="allow", canary_version=VER_ALT)
        result = compare_runs(reference, candidate, unrestored)
        self.assertEqual(result["decision"], "FAIL")
        self.assertEqual(result["reasons"], ["rollback_policy_version_mismatch", "rollback_verdict_mismatch"])
        self.assertEqual(result["rollback_verdict_mismatches"], [1])

    def test_reference_and_restored_upstream_errors_are_visible_in_comparison(self):
        reference = self.replay_report("reference")
        candidate = self.replay_report("candidate", canary_version=VER_ALT)
        restored = self.replay_report("restored")
        fault = {"decision": "FAIL", "client_outcomes": {"server_errors": 1}}
        result = compare_runs(reference, candidate, {**restored, **fault})
        self.assertEqual(result["decision"], "FAIL")
        self.assertEqual(result["reasons"], ["rollback_client_server_errors"])
        self.assertEqual(result["rollback_verdict_mismatches"], [])
        result = compare_runs({**reference, **fault}, candidate)
        self.assertEqual(result["decision"], "INCONCLUSIVE")
        self.assertEqual(result["reasons"], ["reference_client_server_errors"])

    def test_revalidation_requires_independent_complete_runs_with_same_inputs(self):
        reference = self.replay_report("reference")
        other_corpus = self.replay_report("other-corpus", corpus="e" * 64)
        self.assertEqual(compare_runs(reference, other_corpus)["reasons"], ["candidate:corpus_mismatch"])
        self.assertEqual(compare_runs(reference, reference)["reasons"], ["run_id_reused", "trace_id_reused"])
        profiled = self.replay_report("profiled")
        profiled["workload"] = {"repeat": 1, "concurrency": 2}
        self.assertEqual(compare_runs(reference, profiled)["reasons"], ["candidate:workload_changed"])
        candidate = self.replay_report("candidate")
        candidate["counts"]["telemetry_drops"] = 1
        self.assertEqual(compare_runs(reference, candidate)["decision"], "INCONCLUSIVE")
        self.assertEqual(compare_runs(reference, candidate)["reasons"], ["candidate:incomplete_gate_evidence"])


if __name__ == "__main__":
    unittest.main()
