"""Shared, dependency-free lab input contracts."""

import hashlib
import json
import math
import os
import re
from pathlib import Path

IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,80}")
DIGEST = re.compile(r"[a-f0-9]{64}")
TAG = re.compile(r"(?:paranoia-level/[1-4]|attack-[a-z0-9-]+|OWASP_CRS(?:/[A-Z0-9_-]+)?|capec/[0-9/]+)")


def require(condition, code="invalid_input"):
    if not condition:
        raise ValueError(code)


def integer(value, low=0, high=10**12):
    return type(value) is int and low <= value <= high


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def strict_json(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate_key")
        return result

    def finite(token):
        number = float(token)
        require(math.isfinite(number), "invalid_number")
        return number

    require(len(data) <= 128 * 1024**2, "size_limit")
    return json.loads(data, object_pairs_hook=unique, parse_float=finite, parse_constant=finite)


def digest(obj):
    return hashlib.sha256(
        json.dumps(obj, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def load_routes(raw):
    config = strict_json(raw)
    require(config["version"] == 1 and type(config["version"]) is int)
    require(set(config) == {"version", "routes"} and isinstance(config["routes"], list))
    routes = {}
    paths = set()
    for row in config["routes"]:
        require(set(row) == {"id", "method", "path", "fields", "media", "status"})
        key = row["id"]
        require(re.fullmatch("[a-z][a-z0-9_]{0,39}", key) and key not in routes and key != "other")
        require(re.fullmatch("/api/v1/[a-z0-9_-]+", row["path"]) and row["path"] not in paths)
        require(
            row["method"] in ("GET", "POST", "PUT", "PATCH", "DELETE") and integer(row["status"], 100, 599)
        )
        for name in ("media", "fields"):
            require(isinstance(row[name], list) and len(set(row[name])) == len(row[name]))
        require(all(re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,63}", field) for field in row["fields"]))
        require(set(row["media"]) <= {"application/json", "application/x-www-form-urlencoded"})
        paths.add(row["path"])
        routes[key] = row
    require(routes)
    return routes


RAW = Path(
    os.environ.get("RULEGATE_ROUTES", Path(__file__).resolve().parents[1] / "config/routes.json")
).read_bytes()
ROUTES = load_routes(RAW)
ROUTE_HASH = hashlib.sha256(RAW).hexdigest()


def valid_event(ev, tid, node):
    if not isinstance(ev, dict) or set(ev) - {
        "node",
        "trace_id",
        "method",
        "route",
        "policy_version",
        "rule_ids",
        "rule_meta",
        "run_id",
        "waf_eval_us",
        "verdict",
        "inbound_anomaly_score",
        "truncated",
        "routes_sha256",
        "build_sha256",
        "artifact_digest",
        "instance",
    }:
        return False
    if (
        ev.get("trace_id") != tid
        or ev.get("node") != node
        or not integer(ev.get("waf_eval_us"))
        or not matches(DIGEST, ev.get("policy_version"))
        or ev.get("truncated", False) is not False
    ):
        return False
    score = ev.get("inbound_anomaly_score")
    if score is not None and not integer(score, 0, 10**6):
        return False
    ids = ev.get("rule_ids")
    meta = ev.get("rule_meta", [])
    if not isinstance(ids, list) or len(ids) > 512 or not all(integer(i, 0, 10**9) for i in ids):
        return False
    if not isinstance(meta, list) or len(meta) > 512:
        return False
    for entry in meta:
        if not isinstance(entry, dict) or set(entry) - {"id", "tags", "severity", "phase"}:
            return False
        tags = entry.get("tags", [])
        if (
            not integer(entry.get("id"), 0, 10**9)
            or not integer(entry.get("severity"), 0, 7)
            or not integer(entry.get("phase", 0), 0, 5)
            or not isinstance(tags, list)
            or len(tags) > 16
            or not all(matches(TAG, tag) and len(tag) <= 128 for tag in tags)
        ):
            return False
    return True


def rule_mapping(ids, meta, *, complete=False):
    # One metadata entry per match, in engine order. Repeated matches are significant.
    return (not complete and not meta) or ids == [m["id"] for m in meta]


def validate_replay(manifest):
    evidence = manifest["replay_evidence"]
    items = manifest["items"]
    traces = {i["trace_id"] for i in items}
    for key in ("timed_out_traces", "preexisting_traces"):
        values = evidence[key]
        require(type(values) is list and len(values) == len(set(values)) and set(values) <= traces)
    require(
        set(evidence)
        == {
            "statuses",
            "node_stats_delta",
            "preexisting_traces",
            "timed_out_traces",
            "client_e2e_us",
            "client_outcomes",
            "load_profile",
        }
    )
    if manifest.get("diagnostic"):
        return
    require(
        not set(manifest)
        - set(
            "schema routes_sha256 run_id corpus_name corpus_kind expected_baseline_version expected_canary_version items build_sha256 artifact_digest evaluator modules corpus_sha256 workload collection wall_to_collection_us replay_budget replay_evidence".split()
        )
    )
    require(manifest["evaluator"] == "gate-v2" and matches(DIGEST, manifest["artifact_digest"]))
    require(hashlib.sha256(manifest["modules"].encode()).hexdigest() == manifest["build_sha256"])
    modules = strict_json(manifest["modules"])
    require(set(modules) == {"github.com/corazawaf/coraza/v3", "github.com/corazawaf/coraza-coreruleset/v4"})
    require(all(re.fullmatch(r"[\w./-]+@v[\w.+-]+ h1:[\w+/=]+", v) for v in modules.values()))
    n = len(items)
    work = manifest["workload"]
    require(
        set(work) == {"repeat", "concurrency"}
        and integer(work["repeat"], 1, 10000)
        and integer(work["concurrency"], 1, 64)
    )
    fixtures = {}
    for i in items:
        require(
            set(i)
            == set(
                "trace_id label method route fixture_id repeat role media expected_status must_block".split()
            )
        )
        require(integer(i["repeat"], 0, work["repeat"] - 1))
        contract = {k: v for k, v in i.items() if k not in ("trace_id", "repeat")}
        require(fixtures.setdefault(i["fixture_id"], contract) == contract)
    require(n == len(fixtures) * work["repeat"] == len(traces))
    c = manifest["collection"]
    require(set(c) == set("calls revision precheck_us drain_us instances queue_high".split()))
    require(integer(c["revision"]) and integer(c["precheck_us"]) and integer(c["drain_us"]))
    calls = c["calls"]
    require(not set(calls) - {"reserve", "precheck", "first_read", "retry_read", "confirm"})
    require(
        all(integer(v, 1) for v in calls.values())
        and calls["reserve"] == calls["confirm"] == 1
        and calls["precheck"] == (n + 99) // 100
        and calls["first_read"] >= 1
    )
    nodes = {"baseline", "canary"}
    require(set(c["instances"]) == set(c["queue_high"]) == set(evidence["node_stats_delta"]) == nodes)
    require(len(set(c["instances"].values())) == 2)
    for node in nodes:
        require(matches(IDENTIFIER, c["instances"][node]) and integer(c["queue_high"][node]))
        s = evidence["node_stats_delta"][node]
        require(
            set(s)
            == set(
                "enqueued queue_full sent_ok send_failed send_rejected send_conflict policy_reload_ok policy_reload_rejected batches attempts retried".split()
            )
        )
        require(all(integer(v) for v in s.values()))
        require(
            s["batches"] <= s["attempts"] <= 3 * s["batches"]
            and s["sent_ok"] <= 32 * s["batches"]
            and s["retried"] <= s["sent_ok"]
            and s["send_conflict"] <= s["send_rejected"]
        )
        require(s["sent_ok"] + s["send_rejected"] + s["send_failed"] == s["enqueued"])
