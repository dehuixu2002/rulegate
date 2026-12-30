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
    if report.get("diagnostic"):
        raise ValueError("diagnostic_only")
    corpus = report.get("corpus_sha256")
    if not isinstance(corpus, str) or not DIGEST.fullmatch(corpus):
        raise ValueError("corpus_identity_unavailable")
    if report.get("decision") not in ("PASS", "FAIL") or not has_complete_pairs(report.get("counts")):
        raise ValueError("incomplete_gate_evidence")
    budget = report.get("budget")
    run_id = report.get("run_id")
    if (
        not isinstance(run_id, str)
        or not run_id
        or not isinstance(budget, dict)
        or budget.get("require_run_id") is not True
    ):
        raise ValueError("run_identity_unverified")

    policy = report.get("policy_versions")
    observed = policy.get("observed") if isinstance(policy, dict) else None
    versions = {}
    for node in ("baseline", "canary"):
        digests = observed.get(node) if isinstance(observed, dict) else None
        if (
            not isinstance(digests, list)
            or len(digests) != 1
            or not isinstance(digests[0], str)
            or not DIGEST.fullmatch(digests[0])
        ):
            raise ValueError("policy_version_unverified")
        versions[node] = digests[0]

    expected = policy.get("expected", {})
    if any(expected.get(node) and expected[node] != version for node, version in versions.items()):
        raise ValueError("unexpected_policy_version")
    fixtures = report.get("fixture_results")
    if not isinstance(fixtures, list) or len(fixtures) != report["counts"]["expected_total"]:
        raise ValueError("fixture_evidence_missing")
    trace_ids = set()
    for index, fixture in enumerate(fixtures):
        if (
            not isinstance(fixture, dict)
            or fixture.get("index") != index
            or fixture.get("label") not in VALID_LABELS
            or fixture.get("baseline") not in VERDICTS
            or fixture.get("canary") not in VERDICTS
            or not isinstance(fixture.get("trace_id"), str)
            or not fixture["trace_id"]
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
        if server_errors and report["decision"] == "PASS":
            raise ValueError("contradictory_client_evidence")
    return Replay(
        run_id,
        corpus,
        versions["baseline"],
        versions["canary"],
        report["decision"],
        budget,
        workload,
        server_errors,
        fixtures,
    )


def partial_losses(reference, candidate):
    if (
        not reference.get("corpus_sha256")
        or reference.get("run_id") == candidate.get("run_id")
        or any(
            reference.get(k) != candidate.get(k)
            for k in (
                "corpus_sha256",
                "budget",
                "workload",
                "routes_sha256",
                "build_sha256",
                "artifact_digest",
                "evaluator",
            )
        )
        or not reference.get("budget", {}).get("require_run_id")
    ):
        return []
    for report in (reference, candidate):
        counts = report.get("counts", {})
        if report.get("diagnostic") or any(
            counts.get(k) for k in ("mixed_policy_version", "duplicate_manifest_traces", "cross_run_reuse")
        ):
            return []
        policy = report.get("policy_versions", {})
        for node in ("baseline", "canary"):
            observed = policy.get("observed", {}).get(node, [])
            expected = policy.get("expected", {}).get(node)
            if len(observed) != 1 or not DIGEST.fullmatch(observed[0]) or expected and observed != [expected]:
                return []
    if (
        reference["policy_versions"]["observed"]["baseline"]
        != candidate["policy_versions"]["observed"]["baseline"]
    ):
        return []

    def key(row):
        return (
            row.get("fixture_id", row["index"]),
            row.get("repeat", 0),
            row.get("method"),
            row.get("route"),
            row.get("media"),
            row.get("role"),
        )

    before = reference.get("fixture_results", [])
    after = candidate.get("fixture_results", [])
    lookup = {key(row): row for row in before}
    if len(lookup) != len(before) or len({key(row) for row in after}) != len(after):
        return []
    if len({row["trace_id"] for row in before + after}) != len(before) + len(after):
        return []
    losses = []
    for row in after:
        old = lookup.get(key(row))
        if (
            old
            and old["baseline"] == row["baseline"]
            and old["label"] == row["label"] == "attack"
            and old["canary"] == "block"
            and row["canary"] == "allow"
        ):
            losses.append(row["index"])
    return losses


def compare_runs(
    reference: dict,
    candidate: dict,
    rollback: dict | None = None,
    *,
    max_new_benign_blocks: int = 0,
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
            name: {
                "id": run.run_id,
                "baseline": run.baseline_version,
                "canary": run.canary_version,
                "gate_decision": run.decision,
                "client_server_errors": run.client_server_errors,
            }
            for name, run in runs.items()
        },
    }
    if reasons:
        # Partial runs can still prove a loss on an independently comparable pair.
        if isinstance(reference, dict) and isinstance(candidate, dict):
            losses = partial_losses(reference, candidate)
            if losses:
                result.update(decision="FAIL", protected_regressions=losses)
                reasons.append("canary_protection_regression")
        if isinstance(rollback, dict) and isinstance(reference, dict):
            losses = partial_losses(reference, rollback)
            if losses:
                reasons.append("rollback_protection_regression")
                result.update(decision="FAIL", rollback_protected_regressions=losses)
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
        if (
            run.corpus_sha256 != original.corpus_sha256
            or [f["label"] for f in run.fixtures] != reference_labels
        ):
            reasons.append(f"{name}:corpus_mismatch")
        if (
            run.baseline_version != original.baseline_version
            or [f["baseline"] for f in run.fixtures] != reference_baseline
        ):
            reasons.append(f"{name}:baseline_changed")
        for identity in ("routes_sha256", "build_sha256", "artifact_digest", "evaluator"):
            if reference.get(identity) != reports[name].get(identity):
                reasons.append(f"{name}:{identity}_mismatch")
        for field in ("fixture_id", "repeat", "method", "route", "role", "media", "required_rules"):
            if [f.get(field) for f in run.fixtures] != [f.get(field) for f in original.fixtures]:
                reasons.append(f"{name}:fixture_mismatch")
                break
        if run.budget != original.budget:
            reasons.append(f"{name}:gate_budget_changed")
        if run.workload != original.workload:
            reasons.append(f"{name}:workload_changed")
    if restored and proposed.canary_version == original.canary_version:
        reasons.append("rollback:intermediate_policy_unchanged")
    if not any(f["label"] == "attack" and f["canary"] == "block" for f in original.fixtures):
        reasons.append("no_reference_protected_blocks")
    if reference.get("schema") == 2 and reference["decision"] == "FAIL":
        blocked = [
            r["fixture_id"] for r in original.fixtures if r["label"] == "benign" and r["canary"] == "block"
        ]
        if not (
            blocked == ["target"]
            and reference["corpus_name"] in ("lab_demo", "holdout")
            or reference["corpus_name"] == "synthetic_v1"
            and blocked == ["item-32"]
        ) or any(reason.split(":")[0] != "delta_fpr_budget_exceeded" for reason in reference["reasons"]):
            reasons.append("reference_unregistered_failure")
    if original.client_server_errors:
        reasons.append("reference_client_server_errors")
    if reasons:
        return result

    changes = [
        {
            "index": before["index"],
            "label": before["label"],
            "from": before["canary"],
            "to": after["canary"],
            "reference_trace_id": before["trace_id"],
            "candidate_trace_id": after["trace_id"],
        }
        for before, after in zip(original.fixtures, proposed.fixtures, strict=True)
        if before["canary"] != after["canary"]
    ]
    regressions = [
        change["index"] for change in changes if change["label"] == "attack" and change["to"] == "allow"
    ]
    new_benign_blocks = [
        change["index"] for change in changes if change["label"] == "benign" and change["to"] == "block"
    ]
    resolved_benign_blocks = [
        change["index"] for change in changes if change["label"] == "benign" and change["to"] == "allow"
    ]
    for name, run in runs.items():
        lost = [
            f["fixture_id"]
            for f in run.fixtures
            if set(f.get("required_rules", [])) - set(f.get("canary_rules", []))
        ]
        if lost:
            reasons.append(name + ":required_rule_missing")
            result[name + "_rule_losses"] = lost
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
            before["index"]
            for before, after in zip(original.fixtures, restored.fixtures, strict=True)
            if before["canary"] != after["canary"]
        ]
        if rollback_mismatches:
            reasons.append("rollback_verdict_mismatch")
        result["rollback_verdict_mismatches"] = rollback_mismatches
        result["verdict_restored"] = not rollback_mismatches
        result["policy_restored"] = restored.canary_version == original.canary_version
        restored_reasons = rollback.get("reasons", [])
        known_fp = (
            reference["decision"] == "FAIL"
            and restored_reasons == reference.get("reasons")
            and restored_reasons
            and not rollback_mismatches
            and all(
                r.split(":")[0] in {"delta_fpr_budget_exceeded", "new_fp_budget_exceeded"}
                for r in restored_reasons
            )
        )
        unhealthy = restored.decision == "FAIL" and not known_fp
        result["rollback_health"] = "FAIL" if unhealthy else "PASS"
        if unhealthy and not restored.client_server_errors:
            reasons.append("rollback_health_failed")

    result.update(
        {
            "decision": "FAIL" if reasons else "PASS",
            "corpus_sha256": original.corpus_sha256,
            "fixtures_compared": len(original.fixtures),
            "canary_changes": changes,
            "protected_regressions": regressions,
            "new_benign_blocks": new_benign_blocks,
            "resolved_benign_blocks": resolved_benign_blocks,
            "max_new_benign_blocks": max_new_benign_blocks,
            "candidate_protected_allowed": sum(
                f["label"] == "attack" and f["canary"] == "allow" for f in proposed.fixtures
            ),
            "candidate_benign_blocks": sum(
                f["label"] == "benign" and f["canary"] == "block" for f in proposed.fixtures
            ),
        }
    )
    return result
