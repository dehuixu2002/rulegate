"""Auditable three-dimensional release gate for RuleGate shadow evaluations."""

from __future__ import annotations

import math
from contracts import rule_mapping, validate_replay
import re
from contracts import ROUTE_HASH, ROUTES, IDENTIFIER, DIGEST, integer, matches, require, valid_event
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from typing import Any

TRANSITIONS = ("allow->allow", "allow->block", "block->allow", "block->block")
VALID_LABELS = ("benign", "attack")
VALID_ROUTES = (*ROUTES, "other")
VALID_VERDICTS = ("allow", "block", "error")
DROP_COUNTERS = ("queue_full", "send_failed", "send_rejected", "send_conflict")
PAIR_INTEGRITY_COUNTS = (
    "duplicate_manifest_traces",
    "missing_both",
    "missing_baseline",
    "missing_canary",
    "timed_out",
    "conflicts",
    "cross_run_reuse",
    "engine_errors",
    "invalid_pairs",
)
QUANTILE_METHOD = "nearest-rank"
LATENCY_NOTE = (
    "diff_of_p99_us is p99(canary) - p99(baseline), which measures the shift between the two "
    "marginal tail distributions. per_request_delta_us computes p50/p95/p99 over "
    "(canary_waf_eval_us - baseline_waf_eval_us) for each matched trace; the two quantities "
    "are not equal in general because the p99 traces on baseline and canary need not coincide."
)


@dataclass(frozen=True)
class GateBudget:
    max_new_fp: int | None = None
    max_delta_fpr: float = 0.0
    max_p99_delta_us: int | None = None
    max_per_req_p99_delta_us: int | None = None
    max_client_e2e_p99_us: int | None = None
    min_benign_samples: int = 1
    min_attack_samples: int = 1
    require_run_id: bool = False
    allow_telemetry_drops: bool = False

    def __post_init__(self):
        require(type(self.max_delta_fpr) in (int, float) and 0 <= self.max_delta_fpr <= 1, "invalid_ratio")
        for value in (self.min_benign_samples, self.min_attack_samples):
            require(integer(value, 1, 100000))
        for value in (self.max_new_fp, self.max_client_e2e_p99_us):
            require(value is None or integer(value))
        for value in (self.max_p99_delta_us, self.max_per_req_p99_delta_us):
            require(value is None or integer(value, -(10**12)))
        require(type(self.allow_telemetry_drops) is bool and type(self.require_run_id) is bool)


def has_complete_pairs(counts: Any) -> bool:
    if not isinstance(counts, dict):
        return False
    total = counts.get("expected_total")
    integrity_keys = (*PAIR_INTEGRITY_COUNTS, "mixed_policy_version", "telemetry_drops")
    return (
        type(total) is int
        and total > 0
        and total == counts.get("paired_valid")
        and all(counts.get(key) == 0 for key in integrity_keys)
        and counts.get("telemetry_counter_resets", 0) == 0
    )


def percentile_nearest_rank(values: list[int], pct: float) -> int | None:
    """Nearest-rank quantile: sorted[ceil(pct / 100 * n) - 1] (0-indexed)."""
    if not values:
        return None
    if pct <= 0 or pct > 100:
        raise ValueError(f"percentile out of range: {pct}")
    ordered = sorted(values)
    rank = max(1, math.ceil((pct / 100.0) * len(ordered)))
    return ordered[rank - 1]


def summarize_latency(values: list[int]) -> dict[str, int | None]:
    return {
        "n": len(values),
        "p50": percentile_nearest_rank(values, 50),
        "p95": percentile_nearest_rank(values, 95),
        "p99": percentile_nearest_rank(values, 99),
    }


def _empty_transitions() -> dict[str, int]:
    return {key: 0 for key in TRANSITIONS}


def _corpus_disclaimer(corpus_kind: str) -> str:
    if corpus_kind == "synthetic_pipeline_check":
        return (
            "Synthetic pipeline check (harmless markers only). Validates routing, correlation, "
            "and gate mechanics; does NOT estimate real-world false positive or attack detection rates."
        )
    if corpus_kind == "synthetic_crs_corpus":
        return (
            "Synthetic CRS fixture corpus (harmless protocol/PL2 triggers and synthetic benign "
            "requests). Does NOT estimate real-world production false positive or exploit detection rates."
        )
    return (
        "Custom evaluation corpus. Interpret metrics strictly relative to the manifest denominator "
        "and verified sample completeness."
    )


def _validate_manifest(manifest: dict[str, Any]) -> tuple[list[dict[str, Any]], int, list[dict[str, Any]]]:
    run_id = manifest.get("run_id")
    if not matches(IDENTIFIER, run_id):
        raise ValueError("manifest.run_id must be a non-empty string")
    raw_items = manifest.get("items")
    if not isinstance(raw_items, list) or len(raw_items) > 100000:
        raise ValueError("manifest.items must be a list")

    seen: set[str] = set()
    duplicates = 0
    anomalies: list[dict[str, Any]] = []
    valid_items: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise ValueError(f"manifest.items[{idx}] must be an object")
        trace_id = item.get("trace_id")
        label = item.get("label")
        method = item.get("method")
        route = item.get("route")
        if not matches(IDENTIFIER, trace_id):
            raise ValueError(f"manifest.items[{idx}].trace_id must be a non-empty string")
        if label not in VALID_LABELS:
            raise ValueError(f"manifest.items[{idx}].label must be one of {VALID_LABELS}")
        if not isinstance(method, str) or not re.fullmatch("[A-Z]{1,20}", method):
            raise ValueError(f"manifest.items[{idx}].method must be uppercase")
        if route not in VALID_ROUTES:
            raise ValueError(f"manifest.items[{idx}].route must be one of {VALID_ROUTES}")
        if trace_id in seen:
            duplicates += 1
            anomalies.append({"trace_id": trace_id, "issue": "duplicate_manifest_trace"})
            continue
        seen.add(trace_id)
        valid_items.append(item)
    return valid_items, duplicates, anomalies


def evaluate_run(
    manifest: dict[str, Any],
    observations: dict[str, dict[str, Any] | None],
    budget: GateBudget | None = None,
    *,
    node_stats_delta: dict[str, dict[str, int]] | None = None,
    preexisting_traces: set[str] | None = None,
    timed_out_traces: set[str] | None = None,
    client_e2e_us: dict[str, int] | None = None,
    client_outcomes: dict[str, Any] | None = None,
    load_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare collector observations against an authoritative manifest and produce a gate report."""
    cfg = budget or GateBudget()
    preexisting = preexisting_traces or set()
    timed_out = timed_out_traces or set()
    e2e_map = client_e2e_us or {}
    client = client_outcomes if client_outcomes is not None else load_profile

    run_id = manifest.get("run_id", "")
    corpus_name = manifest.get("corpus_name", "unnamed")
    corpus_kind = manifest.get("corpus_kind", "custom")
    expected_versions = {
        "baseline": manifest.get("expected_baseline_version"),
        "canary": manifest.get("expected_canary_version"),
    }

    items, duplicate_manifest_traces, anomalies = _validate_manifest(manifest)

    expected_ids = {item["trace_id"] for item in items}
    strict = manifest.get("schema") == 2
    evidence_errors = []
    if strict:
        validate_replay(manifest)
        require(manifest["routes_sha256"] == ROUTE_HASH and matches(DIGEST, manifest["corpus_sha256"]))
        identities = set()
        for item in items:
            pair = (item["fixture_id"], item["repeat"])
            require(matches(IDENTIFIER, pair[0]) and integer(pair[1]) and pair not in identities)
            identities.add(pair)
            rule = ROUTES[item["route"]]
            require(
                item["method"] == rule["method"] and (not item["media"] or item["media"] in rule["media"])
            )
            require(
                integer(item["expected_status"], 100, 599)
                and item["must_block"] is (item["label"] == "attack")
            )
            require(
                item["role"]
                in (("benign",) if item["label"] == "benign" else ("attack", "preservation", "independent"))
            )
        if not manifest.get("diagnostic"):
            require(
                matches(DIGEST, manifest["build_sha256"])
                and all(matches(DIGEST, v) for v in expected_versions.values())
            )
            require(manifest.get("collection") and node_stats_delta and client_e2e_us is not None and client)
    if set(observations) - expected_ids:
        evidence_errors.append("unexpected_trace")
    if client_e2e_us is not None and (
        set(e2e_map) != expected_ids or not all(integer(t) for t in e2e_map.values())
    ):
        evidence_errors.append("incomplete_client_timings")
    if client and "http_statuses" in client:
        statuses = client["http_statuses"]
        if (
            not all(re.fullmatch("[1-5][0-9]{2}", k) and integer(v) for k, v in statuses.items())
            or sum(statuses.values()) + client.get("transport_errors", 0) != len(items)
            or client.get("attempts") != len(items)
            or sum(v for k, v in statuses.items() if k.startswith("5")) != client.get("server_errors")
        ):
            evidence_errors.append("inconsistent_http_summary")
    if node_stats_delta and (strict or any("enqueued" in v for v in node_stats_delta.values())):
        for node in ("baseline", "canary"):
            stats = node_stats_delta.get(node, {})
            if (
                not all(integer(stats.get(k)) for k in (*DROP_COUNTERS, "enqueued", "sent_ok"))
                or stats.get("enqueued") != len(items)
                or stats.get("sent_ok") != len(items)
            ):
                evidence_errors.append("delivery_unverified:" + node)
    counts = {
        "expected_total": len(items),
        "expected_by_label": {"benign": 0, "attack": 0},
        "paired_valid": 0,
        "paired_by_label": {"benign": 0, "attack": 0},
        "missing_both": 0,
        "missing_baseline": 0,
        "missing_canary": 0,
        "timed_out": 0,
        "conflicts": 0,
        "cross_run_reuse": 0,
        "mixed_policy_version": 0,
        "engine_errors": 0,
        "invalid_pairs": 0,
        "duplicate_manifest_traces": duplicate_manifest_traces,
        "telemetry_drops": 0,
        "telemetry_counter_resets": 0,
    }

    transitions = {
        "overall": _empty_transitions(),
        "benign": _empty_transitions(),
        "attack": _empty_transitions(),
    }

    observed_versions: dict[str, set[str]] = {"baseline": set(), "canary": set()}
    baseline_latencies: list[int] = []
    canary_latencies: list[int] = []
    per_req_deltas: list[int] = []
    aa_baseline_latencies: list[int] = []
    aa_canary_latencies: list[int] = []
    e2e_latencies: list[int] = []

    canary_block_rules: Counter[int] = Counter()
    canary_rule_meta: dict[int, dict[str, Any]] = {}

    protected_expected = Counter(
        (item["method"], item["route"]) for item in items if item["label"] == "attack"
    )
    protected_paired = Counter()
    protected_rule_traces = defaultdict(set)
    false_positive_traces = defaultdict(list)
    fixture_results = []

    http_mismatches = []
    required_misses = []
    for index, item in enumerate(items):
        trace_id = item["trace_id"]
        label = item["label"]
        counts["expected_by_label"][label] += 1
        item_issues: list[str] = []

        if trace_id in preexisting:
            counts["cross_run_reuse"] += 1
            item_issues.append("cross_run_reuse")

        if trace_id in timed_out:
            counts["timed_out"] += 1
            item_issues.append("timeout")

        obs = observations.get(trace_id)
        if obs is None:
            counts["missing_both"] += 1
            item_issues.append("missing_both")
            for issue in item_issues:
                anomalies.append({"trace_id": trace_id, "label": label, "issue": issue})
            continue

        conflict_map = obs.get("conflicts", {})
        slots = obs.get("events") or {}
        state = obs.get("state")
        if (
            set(obs) - {"state", "events", "conflicts", "delta_us", "transition"}
            or ("delta_us" in obs and not integer(obs["delta_us"], -(10**12)))
            or not isinstance(slots, dict)
            or set(slots) - {"baseline", "canary"}
            or not isinstance(conflict_map, dict)
            or set(conflict_map) - set(slots)
            or not all(integer(v) for v in conflict_map.values())
            or state not in (("paired", "invalid") if len(slots) == 2 else ("pending",))
            or not all(valid_event(ev, trace_id, node) for node, ev in slots.items())
        ):
            counts["invalid_pairs"] += 1
            anomalies.append({"trace_id": trace_id, "issue": "invalid_observation"})
            continue
        if any(v > 0 for v in conflict_map.values()):
            counts["conflicts"] += 1
            item_issues.append("conflict")

        events = obs.get("events") or {}
        b_ev = events.get("baseline")
        c_ev = events.get("canary")

        for node, ev in (("baseline", b_ev), ("canary", c_ev)):
            if ev is None:
                continue
            ver = ev.get("policy_version")
            if isinstance(ver, str) and ver:
                observed_versions[node].add(ver)
            if (
                strict
                and manifest.get("build_sha256")
                and (
                    ev.get("build_sha256") != manifest["build_sha256"]
                    or not rule_mapping(ev["rule_ids"], ev.get("rule_meta", []), complete=True)
                    or ev.get("artifact_digest") != manifest.get("artifact_digest")
                    or ev.get("instance") != manifest.get("collection", {}).get("instances", {}).get(node)
                    or ev.get("policy_version") != expected_versions[node]
                    or ev.get("routes_sha256") != manifest["routes_sha256"]
                )
            ):
                if "identity_mismatch" not in item_issues:
                    item_issues.append("identity_mismatch")
                    counts["invalid_pairs"] += 1
            ev_run = ev.get("run_id")
            if ev_run is not None and ev_run != run_id:
                item_issues.append(f"cross_run_reuse:{node}")
            elif cfg.require_run_id and ev_run is None:
                item_issues.append(f"missing_run_id:{node}")

        if any(i.startswith("cross_run_reuse:") for i in item_issues):
            if "cross_run_reuse" not in item_issues:
                counts["cross_run_reuse"] += 1
        elif any(i.startswith("missing_run_id:") for i in item_issues):
            counts["invalid_pairs"] += 1

        if b_ev is None and c_ev is None:
            counts["missing_both"] += 1
            item_issues.append("missing_both")
            for issue in item_issues:
                anomalies.append({"trace_id": trace_id, "label": label, "issue": issue})
            continue

        if b_ev is None or c_ev is None:
            if b_ev is None:
                counts["missing_baseline"] += 1
                item_issues.append("missing_baseline")
            else:
                counts["missing_canary"] += 1
                item_issues.append("missing_canary")
            for issue in item_issues:
                anomalies.append({"trace_id": trace_id, "label": label, "issue": issue})
            continue

        # Both observations present.
        b_verdict = b_ev.get("verdict")
        c_verdict = c_ev.get("verdict")
        pair_error = False
        if b_verdict not in VALID_VERDICTS or c_verdict not in VALID_VERDICTS:
            counts["invalid_pairs"] += 1
            item_issues.append("invalid_verdict")
            pair_error = True
        elif "error" in (b_verdict, c_verdict):
            counts["engine_errors"] += 1
            item_issues.append("engine_error")
            pair_error = True

        pair_meta = (b_ev.get("method"), b_ev.get("route"))
        canary_meta = (c_ev.get("method"), c_ev.get("route"))
        expected_meta = (item["method"], item["route"])
        if (
            pair_meta != canary_meta
            or obs.get("state") == "invalid"
            and not ("error" in (b_verdict, c_verdict))
        ):
            counts["invalid_pairs"] += 1
            item_issues.append("invalid_pair")
            pair_error = True
        elif pair_meta != expected_meta:
            counts["cross_run_reuse"] += 1
            item_issues.append("manifest_mismatch")
            pair_error = True

        if item_issues or pair_error:
            for issue in item_issues:
                anomalies.append({"trace_id": trace_id, "label": label, "issue": issue})
            # Do not let conflicted, mismatched, or errored pairs count as valid paired observations.
            continue

        trans = f"{b_verdict}->{c_verdict}"
        if (
            obs.get("transition", trans) != trans
            or obs.get("delta_us", c_ev["waf_eval_us"] - b_ev["waf_eval_us"])
            != c_ev["waf_eval_us"] - b_ev["waf_eval_us"]
        ):
            counts["invalid_pairs"] += 1
            continue
        if integer(e2e_map.get(trace_id)):
            e2e_latencies.append(e2e_map[trace_id])
        status = manifest.get("replay_evidence", {}).get("statuses", {}).get(trace_id)
        if status is not None and item.get("expected_status", status) != status and status < 500:
            http_mismatches.append(trace_id)
        if item.get("must_block") and c_verdict != "block":
            required_misses.append(trace_id)
        counts["paired_valid"] += 1
        counts["paired_by_label"][label] += 1
        transitions["overall"][trans] += 1
        transitions[label][trans] += 1

        if manifest.get("corpus_sha256"):
            fixture_results.append(
                {
                    "index": index,
                    "label": label,
                    "trace_id": trace_id,
                    "baseline": b_verdict,
                    "canary": c_verdict,
                    "method": item["method"],
                    "route": item["route"],
                    "fixture_id": item.get("fixture_id", str(index)),
                    "repeat": item.get("repeat", 0),
                    "role": item.get("role", label),
                    "required_rules": [100032]
                    if manifest.get("corpus_name") in {"lab_demo", "holdout"}
                    and item.get("fixture_id") == "independent"
                    else [],
                    "status": status,
                    "canary_rules": sorted(
                        {
                            m["id"]
                            for m in c_ev.get("rule_meta", [])
                            if m["severity"] > 0 or 100000 <= m["id"] < 200000
                        }
                    ),
                    "score": c_ev.get("inbound_anomaly_score"),
                    "media": item.get("media"),
                    "threshold_rule": 949110 in c_ev.get("rule_ids", []),
                }
            )

        b_us = int(b_ev["waf_eval_us"])
        c_us = int(c_ev["waf_eval_us"])
        baseline_latencies.append(b_us)
        canary_latencies.append(c_us)
        per_req_deltas.append(c_us - b_us)
        if trans == "allow->allow":
            aa_baseline_latencies.append(b_us)
            aa_canary_latencies.append(c_us)

        scope = (*expected_meta, b_ev.get("policy_version") or "", c_ev.get("policy_version") or "")
        if label == "attack":
            protected_paired[scope] += 1
            if c_verdict == "block":
                matched_ids = set(c_ev.get("rule_ids") or [])
                matched_ids.update(meta["id"] for meta in (c_ev.get("rule_meta") or []))
                for rule_id in matched_ids:
                    protected_rule_traces[scope, rule_id].add(trace_id)
        elif trans == "allow->block":
            # Retain only detection evidence with a reported severity. The CRS blocking
            # evaluation runs after detection and is not evidence of a specific match.
            candidate_ids = tuple(
                sorted(
                    {
                        meta["id"]
                        for meta in (c_ev.get("rule_meta") or [])
                        if meta.get("severity", 0) > 0 and meta["id"] != 949110
                    }
                )
            )
            false_positive_traces[scope, candidate_ids].append(trace_id)

        if c_verdict == "block" and b_verdict == "allow":
            meta_entries = c_ev.get("rule_meta") or []
            if meta_entries:
                actionable = [
                    m
                    for m in meta_entries
                    if isinstance(m.get("id"), int)
                    and (
                        int(m.get("severity", 0)) > 0
                        or m["id"] == 949110
                        or (100000 <= m["id"] < 200000 and m["id"] != 100001)
                    )
                ]
                seen_ids: set[int] = set()
                for meta in actionable or meta_entries:
                    rid = meta["id"]
                    if rid in seen_ids:
                        continue
                    seen_ids.add(rid)
                    canary_block_rules[rid] += 1
                    canary_rule_meta.setdefault(
                        rid,
                        {
                            "id": rid,
                            "phase": meta.get("phase"),
                            "severity": meta.get("severity"),
                            "tags": list(meta.get("tags") or []),
                        },
                    )
            else:
                for rid in set(r for r in (c_ev.get("rule_ids") or []) if isinstance(r, int)):
                    canary_block_rules[rid] += 1

    # Policy version consistency across all observed events (including incomplete/invalid ones).
    version_issues: list[str] = []
    for node in ("baseline", "canary"):
        seen_vers = sorted(observed_versions[node])
        if len(seen_vers) > 1:
            counts["mixed_policy_version"] += 1
            version_issues.append(f"mixed_{node}_policy_version")
        exp = expected_versions[node]
        if exp and any(v != exp for v in seen_vers):
            counts["mixed_policy_version"] += 1
            version_issues.append(f"unexpected_{node}_policy_version")

    # Optional node telemetry queue/send drop deltas.
    drop_details: dict[str, dict[str, int]] = {}
    reset_details: dict[str, list[str]] = {}
    if node_stats_delta:
        for node, deltas in node_stats_delta.items():
            node_drops = {k: int(deltas.get(k, 0)) for k in DROP_COUNTERS if int(deltas.get(k, 0)) > 0}
            if node_drops:
                drop_details[node] = node_drops
                # The sender counts HTTP 409 in both rejected and conflict.
                counts["telemetry_drops"] += (
                    node_drops.get("queue_full", 0)
                    + node_drops.get("send_failed", 0)
                    + max(node_drops.get("send_rejected", 0), node_drops.get("send_conflict", 0))
                )
            decreased = sorted(key for key, delta in deltas.items() if int(delta) < 0)
            if decreased:
                reset_details[node] = decreased
                counts["telemetry_counter_resets"] += len(decreased)

    # Label-stratified metrics using manifest denominators (never paired subset alone).
    b_trans = transitions["benign"]
    a_trans = transitions["attack"]
    benign_denom = counts["expected_by_label"]["benign"]
    attack_denom = counts["expected_by_label"]["attack"]

    baseline_fp = b_trans["block->allow"] + b_trans["block->block"]
    canary_fp = b_trans["allow->block"] + b_trans["block->block"]
    new_fp = b_trans["allow->block"]
    resolved_fp = b_trans["block->allow"]
    baseline_fpr = (baseline_fp / benign_denom) if benign_denom else None
    canary_fpr = (canary_fp / benign_denom) if benign_denom else None
    delta_fpr = ((canary_fp - baseline_fp) / benign_denom) if benign_denom else None

    baseline_tp = a_trans["block->allow"] + a_trans["block->block"]
    canary_tp = a_trans["allow->block"] + a_trans["block->block"]
    new_leak = a_trans["block->allow"]
    newly_detected = a_trans["allow->block"]
    baseline_det = (baseline_tp / attack_denom) if attack_denom else None
    canary_det = (canary_tp / attack_denom) if attack_denom else None
    delta_det = ((canary_tp - baseline_tp) / attack_denom) if attack_denom else None

    metrics = {
        "benign": {
            "denominator": benign_denom,
            "paired_denominator": counts["paired_by_label"]["benign"],
            "baseline_fp": baseline_fp,
            "canary_fp": canary_fp,
            "new_fp": new_fp,
            "resolved_fp": resolved_fp,
            "baseline_fpr": baseline_fpr,
            "canary_fpr": canary_fpr,
            "delta_fpr": delta_fpr,
        },
        "attack": {
            "denominator": attack_denom,
            "paired_denominator": counts["paired_by_label"]["attack"],
            "baseline_tp": baseline_tp,
            "canary_tp": canary_tp,
            "baseline_fn": (counts["paired_by_label"]["attack"] - baseline_tp) if attack_denom else None,
            "canary_fn": (counts["paired_by_label"]["attack"] - canary_tp) if attack_denom else None,
            "new_leak": new_leak,
            "newly_detected": newly_detected,
            "baseline_detection_rate": baseline_det,
            "canary_detection_rate": canary_det,
            "delta_detection_rate": delta_det,
        },
    }

    counts["unknown"] = len(items) - counts["paired_valid"]
    for label, key in (("attack", "tp"), ("benign", "fp")):
        metric = metrics[label]
        n = metric["denominator"]
        metric["unknown"] = n - metric["paired_denominator"]
        for node in ("baseline", "canary"):
            observed = metric[node + "_" + key]
            metric[node + "_bounds"] = [observed / n, (observed + metric["unknown"]) / n] if n else None

    # Latency summaries.
    b_lat = summarize_latency(baseline_latencies)
    c_lat = summarize_latency(canary_latencies)
    pr_lat = summarize_latency(per_req_deltas)
    aa_b_lat = summarize_latency(aa_baseline_latencies)
    aa_c_lat = summarize_latency(aa_canary_latencies)
    e2e_lat = summarize_latency(e2e_latencies)
    diff_of_p99 = (
        (c_lat["p99"] - b_lat["p99"]) if c_lat["p99"] is not None and b_lat["p99"] is not None else None
    )
    aa_diff_of_p99 = (
        (aa_c_lat["p99"] - aa_b_lat["p99"])
        if aa_c_lat["p99"] is not None and aa_b_lat["p99"] is not None
        else None
    )

    latency = {
        "quantile_method": QUANTILE_METHOD,
        "note": LATENCY_NOTE,
        "baseline_waf_eval_us": b_lat,
        "canary_waf_eval_us": c_lat,
        "diff_of_p99_us": diff_of_p99,
        "per_request_delta_us": pr_lat,
        "allow_allow_baseline_waf_eval_us": aa_b_lat,
        "allow_allow_canary_waf_eval_us": aa_c_lat,
        "allow_allow_diff_of_p99_us": aa_diff_of_p99,
        "client_e2e_us": e2e_lat,
    }

    # Determine decision with strict precedence:
    # 1. Hard regression (confirmed block->allow on protected/attack sample) -> FAIL
    # 2. Incomplete / invalid / conflicted / version-mixed / under-sampled data -> INCONCLUSIVE
    # 3. FP or latency budget breach -> FAIL
    # 4. Otherwise -> PASS
    hard_fail_reasons: list[str] = []
    if new_leak > 0 and (strict or not version_issues):
        hard_fail_reasons.append(f"new_leak_detected:{new_leak}")

    inconclusive_reasons: list[str] = evidence_errors
    for key in PAIR_INTEGRITY_COUNTS:
        if counts[key] > 0:
            inconclusive_reasons.append(f"{key}:{counts[key]}")
    inconclusive_reasons.extend(version_issues)
    if counts["telemetry_drops"] > 0 and not cfg.allow_telemetry_drops:
        inconclusive_reasons.append(f"telemetry_drops:{counts['telemetry_drops']}")
    if counts["telemetry_counter_resets"] > 0:
        inconclusive_reasons.append(f"telemetry_counter_resets:{counts['telemetry_counter_resets']}")
    if client and client["transport_errors"]:
        inconclusive_reasons.append(f"client_transport_errors:{client['transport_errors']}")
    if benign_denom == 0:
        inconclusive_reasons.append("missing_benign_denominator")
    elif counts["paired_by_label"]["benign"] < cfg.min_benign_samples:
        inconclusive_reasons.append(
            f"insufficient_benign_samples:{counts['paired_by_label']['benign']}<{cfg.min_benign_samples}"
        )
    if attack_denom == 0:
        inconclusive_reasons.append("missing_attack_denominator")
    elif counts["paired_by_label"]["attack"] < cfg.min_attack_samples:
        inconclusive_reasons.append(
            f"insufficient_attack_samples:{counts['paired_by_label']['attack']}<{cfg.min_attack_samples}"
        )

    budget_fail_reasons: list[str] = []
    if http_mismatches:
        budget_fail_reasons.append("unexpected_http_status")
    if required_misses:
        budget_fail_reasons.append("required_block_missing")
    if client and client["server_errors"]:
        budget_fail_reasons.append(f"client_server_errors:{client['server_errors']}")
    if cfg.max_new_fp is not None and new_fp > cfg.max_new_fp:
        budget_fail_reasons.append(f"new_fp_budget_exceeded:{new_fp}>{cfg.max_new_fp}")
    if delta_fpr is not None and delta_fpr > cfg.max_delta_fpr + 1e-12:
        budget_fail_reasons.append(f"delta_fpr_budget_exceeded:{delta_fpr:.6f}>{cfg.max_delta_fpr:.6f}")
    if cfg.max_p99_delta_us is not None:
        if diff_of_p99 is None:
            inconclusive_reasons.append("missing_p99_latency")
        elif diff_of_p99 > cfg.max_p99_delta_us:
            budget_fail_reasons.append(f"p99_delta_budget_exceeded:{diff_of_p99}>{cfg.max_p99_delta_us}")
    if cfg.max_per_req_p99_delta_us is not None:
        if pr_lat["p99"] is None:
            inconclusive_reasons.append("missing_per_request_p99_latency")
        elif pr_lat["p99"] > cfg.max_per_req_p99_delta_us:
            budget_fail_reasons.append(
                f"per_req_p99_delta_budget_exceeded:{pr_lat['p99']}>{cfg.max_per_req_p99_delta_us}"
            )
    if cfg.max_client_e2e_p99_us is not None:
        if e2e_lat["p99"] is None:
            inconclusive_reasons.append("missing_client_e2e_p99_latency")
        elif e2e_lat["p99"] > cfg.max_client_e2e_p99_us:
            budget_fail_reasons.append(
                f"client_e2e_p99_budget_exceeded:{e2e_lat['p99']}>{cfg.max_client_e2e_p99_us}"
            )

    if hard_fail_reasons:
        decision = "FAIL"
        exit_code = 1
        reasons = hard_fail_reasons + inconclusive_reasons + budget_fail_reasons
    elif inconclusive_reasons:
        decision = "INCONCLUSIVE"
        exit_code = 2
        reasons = inconclusive_reasons + budget_fail_reasons
    elif budget_fail_reasons:
        decision = "FAIL"
        exit_code = 1
        reasons = budget_fail_reasons
    else:
        decision = "PASS"
        exit_code = 0
        reasons = ["all_checks_passed"]

    top_rules = [
        {"id": rid, "count": cnt, "meta": canary_rule_meta.get(rid)}
        for rid, cnt in canary_block_rules.most_common(20)
    ]

    false_positive_clusters = []
    for (scope, rule_ids), trace_ids in sorted(
        false_positive_traces.items(),
        key=lambda cluster: (-len(cluster[1]), cluster[0]),
    ):
        method, route, baseline_version, canary_version = scope
        protected_traces_by_rule = {
            str(rid): sorted(protected_rule_traces.get((scope, rid), ())) for rid in rule_ids
        }
        overlapping_traces = set().union(*protected_traces_by_rule.values())
        if route == "other" or not baseline_version or not canary_version:
            review_status = "scope_unresolved"
        elif not rule_ids:
            review_status = "rule_evidence_missing"
        else:
            review_status = "field_attribution_required"
        false_positive_clusters.append(
            {
                "method": method,
                "route": route,
                "policy_versions": {"baseline": baseline_version or None, "canary": canary_version or None},
                "candidate_rule_ids": list(rule_ids),
                "sample_count": len(trace_ids),
                "trace_ids": sorted(trace_ids),
                "protected_expected": protected_expected[method, route],
                "protected_paired": protected_paired[scope],
                "protected_blocked_with_rule_match": len(overlapping_traces) if rule_ids else None,
                "protected_blocked_trace_ids_by_rule": protected_traces_by_rule,
                "review_status": review_status,
            }
        )

    return {
        "run_id": run_id,
        "schema": manifest.get("schema", 1),
        "artifact_digest": manifest.get("artifact_digest"),
        "evaluator": manifest.get("evaluator"),
        "routes_sha256": manifest.get("routes_sha256"),
        "build_sha256": manifest.get("build_sha256"),
        "required_misses": required_misses,
        "http_mismatches": http_mismatches,
        "diagnostic": cfg.allow_telemetry_drops or manifest.get("diagnostic", False),
        "corpus_name": corpus_name,
        "corpus_kind": corpus_kind,
        "corpus_sha256": manifest.get("corpus_sha256"),
        "workload": manifest.get("workload"),
        "fixture_results": fixture_results,
        "corpus_disclaimer": _corpus_disclaimer(corpus_kind),
        "decision": decision,
        "exit_code": exit_code,
        "reasons": reasons,
        "budget": asdict(cfg),
        "policy_versions": {
            "expected": expected_versions,
            "observed": {k: sorted(v) for k, v in observed_versions.items()},
        },
        "counts": counts,
        "telemetry_drop_details": drop_details,
        "telemetry_reset_details": reset_details,
        "transitions": transitions,
        "metrics": metrics,
        "latency": latency,
        "client_outcomes": client_outcomes,
        "load_profile": None
        if load_profile is None
        else {
            **load_profile,
            **(client_outcomes or {}),
            "node_stats_delta": node_stats_delta,
        },
        "newly_blocking_rules": top_rules,
        "false_positive_clusters": false_positive_clusters,
        "anomalies": anomalies[:200],
    }


def _fmt_rate(val: float | None) -> str:
    return "n/a" if val is None else f"{val * 100:.2f}%"


def _fmt_int(val: int | None) -> str:
    return "n/a" if val is None else str(val)


def render_markdown(report: dict[str, Any]) -> str:
    c = report["counts"]
    t = report["transitions"]
    bm = report["metrics"]["benign"]
    am = report["metrics"]["attack"]
    lat = report["latency"]

    lines = [
        f"# RuleGate Report — `{report['decision']}`",
        "",
        f"- **Run ID**: `{report['run_id']}`",
        f"- **Corpus**: `{report['corpus_name']}` (`{report['corpus_kind']}`)",
        f"- **Exit Code**: `{report['exit_code']}`",
        f"- **Reasons**: {', '.join(f'`{r}`' for r in report['reasons'])}",
        f"- **Baseline Policy**: {', '.join(f'`{v[:12]}`' for v in report['policy_versions']['observed']['baseline']) or 'none'}",
        f"- **Canary Policy**: {', '.join(f'`{v[:12]}`' for v in report['policy_versions']['observed']['canary']) or 'none'}",
        "",
        f"> **Scope note**: {report['corpus_disclaimer']}",
        "",
        "## Completeness & Integrity",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Expected total (manifest) | {c['expected_total']} |",
        f"| Paired valid | {c['paired_valid']} (benign={c['paired_by_label']['benign']}/{c['expected_by_label']['benign']}, attack={c['paired_by_label']['attack']}/{c['expected_by_label']['attack']}) |",
        f"| Missing both / baseline / canary | {c['missing_both']} / {c['missing_baseline']} / {c['missing_canary']} |",
        f"| Timed out | {c['timed_out']} |",
        f"| Conflicts (HTTP 409) | {c['conflicts']} |",
        f"| Cross-run reuse / manifest mismatch | {c['cross_run_reuse']} |",
        f"| Mixed / unexpected policy versions | {c['mixed_policy_version']} |",
        f"| Engine errors / invalid pairs | {c['engine_errors']} / {c['invalid_pairs']} |",
        f"| Duplicate manifest traces | {c['duplicate_manifest_traces']} |",
        f"| Node telemetry drops | {c['telemetry_drops']} |",
        f"| Node telemetry counter decreases | {c.get('telemetry_counter_resets', 0)} |",
        "",
        "## Decision Transitions (valid paired traces)",
        "",
        "| Slice | `allow->allow` | `allow->block` | `block->allow` | `block->block` |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for name in ("overall", "benign", "attack"):
        row = t[name]
        lines.append(
            f"| {name} | {row['allow->allow']} | {row['allow->block']} | {row['block->allow']} | {row['block->block']} |"
        )

    lines.extend(
        [
            "",
            "## Protection & False Positive Metrics (manifest denominators)",
            "",
            "| Metric | Value | Detail |",
            "| --- | ---: | --- |",
            f"| Benign FPR (baseline → canary) | {_fmt_rate(bm['baseline_fpr'])} → {_fmt_rate(bm['canary_fpr'])} | Δ={_fmt_rate(bm['delta_fpr'])}, new_fp={bm['new_fp']}, resolved_fp={bm['resolved_fp']}, denom={bm['denominator']} (paired={bm['paired_denominator']}) |",
            f"| Attack detection (baseline → canary) | {_fmt_rate(am['baseline_detection_rate'])} → {_fmt_rate(am['canary_detection_rate'])} | Δ={_fmt_rate(am['delta_detection_rate'])}, new_leak={am['new_leak']}, newly_detected={am['newly_detected']}, denom={am['denominator']} (paired={am['paired_denominator']}) |",
            "",
            f"## Latency (μs, quantile=`{lat['quantile_method']}`)",
            "",
            "| Series | n | p50 | p95 | p99 |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
    )
    for label, key in (
        ("Baseline WAF eval", "baseline_waf_eval_us"),
        ("Canary WAF eval", "canary_waf_eval_us"),
        ("Per-request delta (canary - baseline)", "per_request_delta_us"),
        ("Baseline WAF eval (`allow->allow`)", "allow_allow_baseline_waf_eval_us"),
        ("Canary WAF eval (`allow->allow`)", "allow_allow_canary_waf_eval_us"),
        ("Client E2E (primary path)", "client_e2e_us"),
    ):
        s = lat[key]
        lines.append(
            f"| {label} | {s['n']} | {_fmt_int(s['p50'])} | {_fmt_int(s['p95'])} | {_fmt_int(s['p99'])} |"
        )

    lines.extend(
        [
            "",
            f"- **Marginal tail shift** `p99(canary) - p99(baseline)`: `{_fmt_int(lat['diff_of_p99_us'])} μs` (`allow->allow`: `{_fmt_int(lat['allow_allow_diff_of_p99_us'])} μs`)",
            f"- **Quantile note**: {lat['note']}",
        ]
    )

    if load := report.get("load_profile"):
        workload = report["workload"]
        statuses = ", ".join(f"{code} × {count}" for code, count in load["http_statuses"].items()) or "none"
        rate = load["attempts_per_second"]
        lines.extend(
            [
                "",
                "## Local Load Profile",
                "",
                "| Metric | Value |",
                "| --- | --- |",
                f"| Corpus passes / maximum concurrency | {workload['repeat']} / {workload['concurrency']} |",
                f"| Client attempts / dispatch elapsed (μs) | {load['attempts']} / {load['dispatch_elapsed_us']} |",
                f"| Client attempts per second | {rate if rate is not None else 'n/a'} |",
                f"| HTTP responses | {statuses} |",
                f"| Transport errors | {load['transport_errors']} |",
                f"| Trace collection elapsed (μs) | {load['trace_collection_elapsed_us']} |",
            ]
        )
    elif client := report.get("client_outcomes"):
        statuses = ", ".join(f"{code} × {count}" for code, count in client["http_statuses"].items()) or "none"
        lines.extend(
            [
                "",
                "## Client HTTP Outcomes",
                "",
                "| Metric | Value |",
                "| --- | --- |",
                f"| Client attempts | {client['attempts']} |",
                f"| HTTP responses | {statuses} |",
                f"| Transport errors | {client['transport_errors']} |",
            ]
        )

    if report["newly_blocking_rules"]:
        lines.extend(
            [
                "",
                "## Rules Seen in Newly Blocking Canary Decisions (`allow->block`, redacted)",
                "",
                "| Rule ID | Count | Phase | Severity | Tags |",
                "| ---: | ---: | ---: | ---: | --- |",
            ]
        )
        for entry in report["newly_blocking_rules"]:
            meta = entry.get("meta") or {}
            tags = ", ".join(meta.get("tags") or []) or "-"
            lines.append(
                f"| {entry['id']} | {entry['count']} | {meta.get('phase', '-')} | {meta.get('severity', '-')} | {tags} |"
            )

    if clusters := report.get("false_positive_clusters"):
        lines.extend(
            [
                "",
                "## New False Positive Clusters",
                "",
                "Matched rules guide review. Confirm the exact request field and its protection requirements before proposing a policy change.",
                "",
                "| Method | Route | Baseline / Canary Policy | Candidate Rule IDs | Samples | Protected Pairs / Expected | Protected Blocks With Match | Review Status |",
                "| --- | --- | --- | --- | ---: | ---: | ---: | --- |",
            ]
        )
        for cluster in clusters:
            versions = cluster["policy_versions"]
            baseline = (versions["baseline"] or "-")[:12]
            canary = (versions["canary"] or "-")[:12]
            rules = ", ".join(map(str, cluster["candidate_rule_ids"])) or "-"
            overlap = _fmt_int(cluster["protected_blocked_with_rule_match"])
            lines.append(
                f"| {cluster['method']} | {cluster['route']} | `{baseline}` / `{canary}` | {rules} | "
                f"{cluster['sample_count']} | {cluster['protected_paired']}/{cluster['protected_expected']} | "
                f"{overlap} | `{cluster['review_status']}` |"
            )

    if report["anomalies"]:
        lines.extend(["", "## Sample Anomalies (capped at 200)", ""])
        for a in report["anomalies"][:20]:
            lines.append(f"- `{a['trace_id']}`: `{a['issue']}`")
        if len(report["anomalies"]) > 20:
            lines.append(f"- ... ({len(report['anomalies']) - 20} more in JSON report)")

    return "\n".join(lines) + "\n"
