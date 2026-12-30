"""The published comparison must account for every planned measurement."""

import copy
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from benchmark import ROOT, GateBudget, replay_fields, summarize, verify_reports


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.out = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.rows = []
        for block, order in enumerate(("CB", "BC")):
            for limited in (False, True):
                for version in order:
                    for n in range(6):
                        for workers in ((8, 1) if n % 2 else (1, 8)):
                            self.rows.append(dict(
                                run=f"run-{len(self.rows)}", variant=version, block=block, round=n,
                                limited=limited, workers=workers, warmup=n == 0, mode="formal",
                                exit=0, paired=200, drops=0, corpus="a", policy="b", verdicts="c",
                                client_p99=1000, wall_ms=500, pairs_s=400, queries=4,
                            ))

    def check(self, rows, starts):
        for name, records in (("rows", rows), ("attempts", starts)):
            (self.out / f"{name}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
        summarize(self.out)

    @staticmethod
    def report(row):
        return dict(
            schema=2, run_id=row["run"], decision="PASS", diagnostic=False,
            artifact_digest="a" * 64, evidence_sha256="d" * 64,
            corpus_sha256=hashlib.sha256((ROOT / "corpora/boundary.json").read_bytes()).hexdigest(),
            budget=asdict(GateBudget(require_run_id=True)),
            workload=dict(concurrency=row["workers"], repeat=25),
            client_outcomes=dict(http_statuses={"200": 200}),
            collection=dict(calls=dict(precheck=2, first_read=2), drain_us=200, precheck_us=300),
            load_profile=dict(
                dispatch_elapsed_us=100000, trace_collection_elapsed_us=900,
                attempts_per_second=2000, node_stats_delta={"baseline": {"attempts": 8}},
            ),
            latency={k: {"p99": 1000} for k in ("client_e2e_us", "baseline_waf_eval_us", "canary_waf_eval_us")},
            counts=dict(paired_valid=200, telemetry_drops=0),
            policy_versions=dict(observed={}), fixture_results=[],
        )

    def test_full_plan(self):
        reports = [self.report(row) for row in self.rows]
        for row, report in zip(self.rows, reports, strict=True):
            row.update(replay_fields(report))
        with patch("benchmark.verified_file", side_effect=reports) as read:
            self.check(self.rows, self.rows)
        self.assertEqual(read.call_count, len(self.rows))
        self.assertTrue((self.out / "comparison.md").is_file())

    def test_missing_replay(self):
        with self.assertRaises((OSError, ValueError)):
            self.check(self.rows, self.rows)
        self.assertFalse((self.out / "comparison.md").exists())

    def test_replay_drift(self):
        row = self.rows[0]
        report = self.report(row)
        row.update(replay_fields(report))
        with patch("benchmark.verified_file", return_value=report):
            for key in ("client_p99", "baseline_p99", "after_us", "http_posts", "dispatch_us",
                        "calls", "delivery", "evidence", "workers", "run"):
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    verify_reports(self.out, [dict(row, **{key: "different"})])
            for key, value in (("diagnostic", True), ("decision", "FAIL"), ("schema", 1),
                               ("budget", {}), ("corpus_sha256", "0" * 64)):
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    with patch.dict(report, {key: value}):
                        verify_reports(self.out, [row])

    def test_binary_drift(self):
        for row in self.rows[:2]:
            row.update(replay_fields(self.report(row)))
        first, second = [self.report(r) for r in self.rows[:2]]
        second["artifact_digest"] = "b" * 64
        with patch("benchmark.verified_file", side_effect=[first, second]), self.assertRaises(RuntimeError):
            verify_reports(self.out, self.rows[:2])

    def test_missing_or_reset_counter(self):
        for value in (-1, None, False):
            rows = [dict(row, baseline_active_opens=8, canary_active_opens=9) for row in self.rows]
            rows[-1]["baseline_active_opens"] = value
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "TCP counter"):
                self.check(rows, rows)

    def test_incomplete_or_mixed_plan(self):
        for fault in ("truncated", "repeated", "wrong_attempt", "warmup", "nonfinite", "inflated"):
            with self.subTest(fault=fault), self.assertRaises((RuntimeError, ValueError)):
                rows = copy.deepcopy(self.rows)
                starts = copy.deepcopy(self.rows)
                if fault == "truncated":
                    rows.pop()
                    starts.pop()
                elif fault == "repeated":
                    rows[-1] = rows[-3]
                    starts[-1] = starts[-3]
                elif fault == "wrong_attempt":
                    starts[0]["run"] = "different"
                elif fault == "warmup":
                    rows[-1]["warmup"] = starts[-1]["warmup"] = True
                elif fault == "nonfinite":
                    rows[2]["wall_ms"] = float("nan")
                elif fault == "inflated":
                    rows[2]["pairs_s"] *= 2
                self.check(rows, starts)
