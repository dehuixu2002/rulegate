"""Compare canary behavior across complete runs of the same local corpus."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from gate import VALID_LABELS, has_complete_pairs

DIGEST = re.compile(r"[a-f0-9]{64}")
VERDICTS = ("allow", "block")


@dataclass(frozen=True)
class Replay:
    run_id: str
    corpus_sha256: str
    baseline_version: str
    canary_version: str
    decision: str
    budget: dict[str, Any]
    workload: dict[str, int]
    client_server_errors: int | None
    fixtures: list[dict[str, Any]]


def _parse_report(report: Any) -> Replay:
    if not isinstance(report, dict):
        raise ValueError("invalid_report")
    corpus = report.get("corpus_sha256")
    if not isinstance(corpus, str) or not DIGEST.fullmatch(corpus):
        raise ValueError("corpus_identity_unavailable")
    if report.get("decision") not in ("PASS", "FAIL") or not has_complete_pairs(report.get("counts")):
        raise ValueError("incomplete_gate_evidence")
    budget = report.get("budget")
    run_id = report.get("run_id")
    if not isinstance(run_id, str) or not run_id or not isinstance(budget, dict) or budget.get("require_run_id") is not True:
        raise ValueError("run_identity_unverified")

    policy = report.get("policy_versions")
    observed = policy.get("observed") if isinstance(policy, dict) else None
    versions = {}
    for node in ("baseline", "canary"):
        digests = observed.get(node) if isinstance(observed, dict) else None
        if (
            not isinstance(digests, list) or len(digests) != 1
            or not isinstance(digests[0], str) or not DIGEST.fullmatch(digests[0])
        ):
            raise ValueError("policy_version_unverified")
        versions[node] = digests[0]

    fixtures = report.get("fixture_results")
    if not isinstance(fixtures, list) or len(fixtures) != report["counts"]["expected_total"]:
        raise ValueError("fixture_evidence_missing")
    trace_ids = set()
    for index, fixture in enumerate(fixtures):
        if (
            not isinstance(fixture, dict) or fixture.get("index") != index
            or fixture.get("label") not in VALID_LABELS
            or fixture.get("baseline") not in VERDICTS or fixture.get("canary") not in VERDICTS
            or not isinstance(fixture.get("trace_id"), str) or not fixture["trace_id"]
            or fixture["trace_id"] in trace_ids
        ):
            raise ValueError("invalid_fixture_evidence")
        trace_ids.add(fixture["trace_id"])
    workload = report.get("workload") or {"repeat": 1, "concurrency": 1}
    client = report.get("client_outcomes")
    if client is None:
        client = report.get("load_profile")
    server_errors = None
    if client is not None:
        server_errors = client.get("server_errors") if isinstance(client, dict) else None
        if type(server_errors) is not int or server_errors < 0:
            raise ValueError("invalid_client_outcomes")
    return Replay(run_id, corpus, versions["baseline"], versions["canary"], report["decision"], budget, workload,
                  server_errors, fixtures)


def compare_runs(
    reference: dict, candidate: dict, rollback: dict | None = None, *, max_new_benign_blocks: int = 0,
) -> dict[str, Any]:
    """Check canary regressions and optionally confirm rollback against the reference."""
    if type(max_new_benign_blocks) is not int or max_new_benign_blocks < 0:
        raise ValueError("max_new_benign_blocks must be a nonnegative integer")
    reports = {"reference": reference, "candidate": candidate}
    if rollback is not None:
        reports["rollback"] = rollback
    runs = {}
    reasons = []
    for name, report in reports.items():
        try:
            runs[name] = _parse_report(report)
        except ValueError as exc:
            reasons.append(f"{name}:{exc}")

    result = {
        "decision": "INCONCLUSIVE",
        "reasons": reasons,
        "runs": {
            name: {"id": run.run_id, "baseline": run.baseline_version, "canary": run.canary_version,
                   "gate_decision": run.decision, "client_server_errors": run.client_server_errors}
            for name, run in runs.items()
        },
    }
    if reasons:
        return result

    original, proposed = runs["reference"], runs["candidate"]
    restored = runs.get("rollback")
    if len({run.run_id for run in runs.values()}) != len(runs):
        reasons.append("run_id_reused")
    trace_ids = [f["trace_id"] for run in runs.values() for f in run.fixtures]
    if len(set(trace_ids)) != len(trace_ids):
        reasons.append("trace_id_reused")

    reference_labels = [f["label"] for f in original.fixtures]
    reference_baseline = [f["baseline"] for f in original.fixtures]
    for name, run in runs.items():
        if name == "reference":
            continue
        if run.corpus_sha256 != original.corpus_sha256 or [f["label"] for f in run.fixtures] != reference_labels:
            reasons.append(f"{name}:corpus_mismatch")
        if run.baseline_version != original.baseline_version or [f["baseline"] for f in run.fixtures] != reference_baseline:
            reasons.append(f"{name}:baseline_changed")
        if run.budget != original.budget:
            reasons.append(f"{name}:gate_budget_changed")
        if run.workload != original.workload:
            reasons.append(f"{name}:workload_changed")
    if restored and proposed.canary_version == original.canary_version:
        reasons.append("rollback:intermediate_policy_unchanged")
    if not any(f["label"] == "attack" and f["canary"] == "block" for f in original.fixtures):
        reasons.append("no_reference_protected_blocks")
    if original.client_server_errors:
        reasons.append("reference_client_server_errors")
    if reasons:
        return result

    changes = [
        {"index": before["index"], "label": before["label"], "from": before["canary"], "to": after["canary"],
         "reference_trace_id": before["trace_id"], "candidate_trace_id": after["trace_id"]}
        for before, after in zip(original.fixtures, proposed.fixtures, strict=True)
        if before["canary"] != after["canary"]
    ]
    regressions = [change["index"] for change in changes if change["label"] == "attack" and change["to"] == "allow"]
    new_benign_blocks = [change["index"] for change in changes if change["label"] == "benign" and change["to"] == "block"]
    resolved_benign_blocks = [change["index"] for change in changes if change["label"] == "benign" and change["to"] == "allow"]
    if regressions:
        reasons.append("canary_protection_regression")
    if len(new_benign_blocks) > max_new_benign_blocks:
        reasons.append("canary_benign_block_budget_exceeded")
    if proposed.decision == "FAIL":
        reasons.append("candidate_gate_failed")
    if restored:
        if restored.client_server_errors:
            reasons.append("rollback_client_server_errors")
        if restored.canary_version != original.canary_version:
            reasons.append("rollback_policy_version_mismatch")
        rollback_mismatches = [
            before["index"] for before, after in zip(original.fixtures, restored.fixtures, strict=True)
            if before["canary"] != after["canary"]
        ]
        if rollback_mismatches:
            reasons.append("rollback_verdict_mismatch")
        result["rollback_verdict_mismatches"] = rollback_mismatches

    result.update({
        "decision": "FAIL" if reasons else "PASS",
        "corpus_sha256": original.corpus_sha256,
        "fixtures_compared": len(original.fixtures),
        "canary_changes": changes,
        "protected_regressions": regressions,
        "new_benign_blocks": new_benign_blocks,
        "resolved_benign_blocks": resolved_benign_blocks,
        "max_new_benign_blocks": max_new_benign_blocks,
        "candidate_protected_allowed": sum(f["label"] == "attack" and f["canary"] == "allow" for f in proposed.fixtures),
        "candidate_benign_blocks": sum(f["label"] == "benign" and f["canary"] == "block" for f in proposed.fixtures),
    })
    return result
