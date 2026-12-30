"""Check the scope and recorded evidence for a manual policy review."""

from __future__ import annotations

import re
from typing import Any

from gate import has_complete_pairs

from contracts import ROUTES, ROUTE_HASH

JSON_POST_PATHS = {
    r["path"]: r for r in ROUTES.values() if r["method"] == "POST" and "application/json" in r["media"]
}
SCOPE_FIELDS = {
    "run_id",
    "method",
    "path",
    "json_field",
    "rule_id",
    "policy_versions",
    "false_positive_trace_id",
    "protected_field_trace_ids",
}
ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,80}")
FIELD_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
DIGEST_PATTERN = re.compile(r"[a-f0-9]{64}")


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _is_trace_list(value: Any) -> bool:
    return isinstance(value, list) and all(_matches(ID_PATTERN, trace) for trace in value)


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _validate_scope(scope: Any) -> None:
    if not isinstance(scope, dict) or scope.keys() != SCOPE_FIELDS:
        raise ValueError("scope must contain exactly the documented fields")
    if scope["method"] != "POST" or scope["path"] not in JSON_POST_PATHS:
        raise ValueError("scope must name one supported POST path")
    if not _matches(FIELD_PATTERN, scope["json_field"]):
        raise ValueError("json_field must name one literal top-level JSON key")
    rule_id = scope["rule_id"]
    if type(rule_id) is not int or not 0 < rule_id <= 10**9:
        raise ValueError("rule_id must be a single positive integer")
    versions = scope["policy_versions"]
    if (
        not isinstance(versions, dict)
        or versions.keys() != {"baseline", "canary"}
        or any(not _matches(DIGEST_PATTERN, digest) for digest in versions.values())
    ):
        raise ValueError("policy_versions must contain both full policy digests")
    if not all(_matches(ID_PATTERN, scope[key]) for key in ("run_id", "false_positive_trace_id")):
        raise ValueError("scope must identify a source run and false positive trace")
    trace_ids = scope["protected_field_trace_ids"]
    if not _is_trace_list(trace_ids):
        raise ValueError("protected_field_trace_ids must be a list of trace IDs")
    if len(trace_ids) != len(set(trace_ids)):
        raise ValueError("protected_field_trace_ids must be unique")


def check_scope(scope: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """Check a literal scope against a report from a local gate run."""
    _validate_scope(scope)
    if not isinstance(report, dict):
        raise ValueError("report must be a gate report object")

    reasons = []
    if scope["run_id"] != report.get("run_id"):
        reasons.append("source_run_mismatch")
    versions = scope["policy_versions"]
    expected_observed = {node: [digest] for node, digest in versions.items()}
    if _object(report.get("policy_versions")).get("observed") != expected_observed:
        reasons.append("source_policy_version_mismatch")

    if report.get("decision") not in ("PASS", "FAIL") or not has_complete_pairs(report.get("counts")):
        reasons.append("source_evidence_incomplete")
    if _object(_object(report.get("metrics")).get("attack")).get("new_leak") != 0:
        reasons.append("source_protection_regression_or_unverified")

    rule_id = scope["rule_id"]
    config = JSON_POST_PATHS[scope["path"]]
    route = config["id"]
    if scope["json_field"] not in config["fields"]:
        reasons.append("unregistered_field")
    if report.get("diagnostic") or report.get("routes_sha256") not in (None, ROUTE_HASH):
        reasons.append("unverified_source")
    client = report.get("client_outcomes") or report.get("load_profile") or {}
    if (
        client.get("transport_errors")
        or client.get("server_errors")
        or report.get("http_mismatches")
        or any(k.startswith("5") and v for k, v in client.get("http_statuses", {}).items())
    ):
        reasons.append("primary_unhealthy")
    if report.get("schema") == 2:
        if not client or not report.get("collection"):
            reasons.append("missing_delivery_evidence")
        if report.get("required_misses") or report["metrics"]["attack"]["canary_fn"]:
            reasons.append("absolute_protection_failed")
        if report.get("decision") == "FAIL" and any(
            r.split(":")[0] not in ("delta_fpr_budget_exceeded", "new_fp_budget_exceeded")
            for r in report["reasons"]
        ):
            reasons.append("unrelated_failure")
        evidence = {f["trace_id"]: f for f in report["fixture_results"]}
        for trace in [scope["false_positive_trace_id"], *scope["protected_field_trace_ids"]]:
            row = evidence.get(trace, {})
            if (
                row.get("media") != "application/json"
                or row.get("route") != route
                or row.get("method") != "POST"
                or rule_id not in row.get("canary_rules", [])
                or row.get("canary") != "block"
            ):
                reasons.append("field_context_unverified")
                break
    clusters = report.get("false_positive_clusters")
    clusters = [
        cluster
        for cluster in (clusters if isinstance(clusters, list) else [])
        if isinstance(cluster, dict)
        and cluster.get("method") == scope["method"]
        and cluster.get("route") == route
        and cluster.get("policy_versions") == versions
        and _is_trace_list(cluster.get("trace_ids"))
        and scope["false_positive_trace_id"] in cluster["trace_ids"]
        and isinstance(cluster.get("candidate_rule_ids"), list)
        and rule_id in cluster["candidate_rule_ids"]
    ]
    rule_traces = None
    if len(clusters) != 1:
        reasons.append("scoped_false_positive_evidence_missing")
    else:
        rule_traces = _object(clusters[0].get("protected_blocked_trace_ids_by_rule")).get(str(rule_id))
        if not _is_trace_list(rule_traces) or len(rule_traces) != len(set(rule_traces)):
            reasons.append("rule_level_coverage_unavailable")
            rule_traces = None
        elif not rule_traces:
            reasons.append("no_protected_block_for_scoped_rule")
        elif not scope["protected_field_trace_ids"]:
            reasons.append("no_field_reviewed_protected_trace")
        if rule_traces is not None and not set(scope["protected_field_trace_ids"]).issubset(rule_traces):
            reasons.append("protected_trace_outside_scoped_rule_evidence")

    return {
        "status": "HOLD" if reasons else "REVIEWABLE",
        "reasons": reasons,
        "scope": scope,
        "automatic_exception": "HOLD",
        "eligibility_reasons": ["independent_field_protection_unverified", "human_review_required"],
        "protected_blocked_for_rule": None if rule_traces is None else len(rule_traces),
    }
