"""Local CLI for running and evaluating auditable RuleGate 3D gate reports."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from functools import partial
from http.client import HTTPException
from ipaddress import ip_address
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "control-plane"))

from gate import GateBudget, evaluate_run, render_markdown  # noqa: E402
from revalidation import compare_runs  # noqa: E402
from review import check_scope  # noqa: E402

NO_PROXY = build_opener(ProxyHandler({}))


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


LOCAL_HTTP = build_opener(ProxyHandler({}), _NoRedirect())


def _is_loopback_url(value: str) -> bool:
    try:
        url = urlsplit(value)
        return (
            url.scheme in ("http", "https") and url.username is None
            and ip_address(url.hostname).is_loopback
        )
    except ValueError:
        return False


def _fetch_trace(control_url: str, trace_id: str, *, opener=NO_PROXY) -> dict | None:
    try:
        with opener.open(f"{control_url.rstrip('/')}/v1/traces/{trace_id}", timeout=3) as resp:
            return json.load(resp)
    except HTTPError as exc:
        if exc.code == 404:
            exc.close()
            return None
        raise


def _fetch_docker_stats() -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for node in ("baseline", "canary"):
        res = subprocess.run(
            ["docker", "compose", "exec", "-T", node, "wget", "-qO-", "http://127.0.0.1:9090/stats"],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
        )
        out[node] = json.loads(res.stdout)
    return out


def _diff_stats(before: dict[str, dict[str, int]], after: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    keys = ("enqueued", "queue_full", "sent_ok", "send_failed", "send_rejected", "send_conflict",
            "policy_reload_ok", "policy_reload_rejected")
    deltas: dict[str, dict[str, int]] = {}
    for node in ("baseline", "canary"):
        b = before.get(node, {})
        a = after.get(node, {})
        deltas[node] = {k: int(a.get(k, 0)) - int(b.get(k, 0)) for k in keys}
    return deltas


def _build_manifest(corpus: dict, run_id: str, expected_b: str | None, expected_c: str | None, *, repeat: int = 1) -> tuple[dict, list[dict]]:
    manifest_items = []
    replay_items = []
    for entry in corpus["items"] * repeat:
        trace_id = uuid.uuid4().hex
        manifest_item = {
            "trace_id": trace_id,
            "label": entry["label"],
            "method": entry["method"].upper(),
            "route": entry["route"],
            "note": entry.get("note", ""),
        }
        manifest_items.append(manifest_item)
        replay_items.append({**entry, "trace_id": trace_id, "method": entry["method"].upper()})
    manifest = {
        "run_id": run_id,
        "corpus_name": corpus.get("name", "unnamed"),
        "corpus_kind": corpus.get("kind", "custom"),
        "expected_baseline_version": expected_b,
        "expected_canary_version": expected_c,
        "items": manifest_items,
    }
    return manifest, replay_items


def _send_request(item: dict, *, edge: str, run_id: str, opener) -> tuple[int, int | None]:
    headers = {
        "Host": item.get("host", "lab.example"),
        "Accept": "application/json",
        "User-Agent": "RuleGate-Gate/1",
        "X-Trace-ID": item["trace_id"],
        "X-RuleGate-Run": run_id,
        # Sent only to test edge stripping; truth stays in the local manifest.
        "X-Corpus-Label": item["label"],
    }
    headers.update(item.get("headers") or {})
    raw_body = item.get("body")
    body = raw_body.encode("utf-8") if isinstance(raw_body, str) else None
    if body is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"
    req = Request(f"{edge.rstrip('/')}{item['path']}", data=body, headers=headers, method=item["method"])
    started = time.monotonic_ns()
    status = None
    try:
        try:
            response = opener.open(req, timeout=5)
        except HTTPError as exc:
            response = exc
        with response:
            response.read()
            status = response.code
    except (OSError, HTTPException):
        pass
    return (time.monotonic_ns() - started) // 1000, status


def _budget_from_args(args: argparse.Namespace, *, require_run_id: bool) -> GateBudget:
    return GateBudget(
        max_new_fp=args.max_new_fp,
        max_delta_fpr=args.max_delta_fpr,
        max_p99_delta_us=args.max_p99_delta_us,
        max_per_req_p99_delta_us=args.max_per_req_p99_delta_us,
        max_client_e2e_p99_us=args.max_client_e2e_p99_us,
        min_benign_samples=args.min_benign_samples,
        min_attack_samples=args.min_attack_samples,
        require_run_id=require_run_id,
        allow_telemetry_drops=args.allow_telemetry_drops,
    )


def _write_outputs(out_dir: Path, manifest: dict | None, report: dict) -> str:
    out_dir.mkdir(parents=True, exist_ok=True)
    if manifest is not None:
        (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    md = render_markdown(report)
    (out_dir / "report.md").write_text(md)
    return md


def cmd_run(args: argparse.Namespace) -> int:
    corpus_bytes = Path(args.corpus).read_bytes()
    corpus = json.loads(corpus_bytes)
    profiled = args.repeat > 1 or args.concurrency > 1
    if profiled and not all(_is_loopback_url(url) for url in (args.edge, args.control)):
        print("Repeated or concurrent replay requires loopback IP endpoints.", file=sys.stderr)
        return 2
    opener = LOCAL_HTTP if profiled else NO_PROXY
    run_id = args.run_id or f"run-{uuid.uuid4().hex[:12]}"
    before_stats = _fetch_docker_stats() if args.docker_stats else None
    exp_b = args.expected_baseline_version or (before_stats["baseline"]["policy_version"] if before_stats else None)
    exp_c = args.expected_canary_version or (before_stats["canary"]["policy_version"] if before_stats else None)
    manifest, replay_items = _build_manifest(corpus, run_id, exp_b, exp_c, repeat=args.repeat)
    manifest["corpus_sha256"] = hashlib.sha256(corpus_bytes).hexdigest()
    manifest["workload"] = {"repeat": args.repeat, "concurrency": args.concurrency}

    # Check if any manifest trace ID already exists in collector before replaying.
    fetch = partial(_fetch_trace, args.control, opener=opener)
    preexisting = {item["trace_id"] for item in replay_items if fetch(item["trace_id"]) is not None}

    send = partial(_send_request, edge=args.edge, run_id=run_id, opener=opener)
    dispatch_started = time.monotonic_ns()
    if args.concurrency == 1:
        completed = list(map(send, replay_items))
    else:
        with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
            completed = list(executor.map(send, replay_items))
    collection_started = time.monotonic_ns()
    dispatch_ns = collection_started - dispatch_started
    client_e2e_us = {
        item["trace_id"]: duration for item, (duration, status) in zip(replay_items, completed, strict=True)
        if status is not None
    }
    statuses = Counter(status for _, status in completed if status is not None)
    client_outcomes = {
        "attempts": len(completed),
        "http_statuses": {str(status): count for status, count in sorted(statuses.items())},
        "server_errors": sum(count for status, count in statuses.items() if 500 <= status < 600),
        "transport_errors": len(completed) - statuses.total(),
    }

    deadline = collection_started + int(args.timeout * 10**9)
    observations: dict[str, dict | None] = {}
    pending = {item["trace_id"] for item in replay_items}
    while pending and time.monotonic_ns() < deadline:
        done = set()
        for tid in pending:
            if time.monotonic_ns() >= deadline:
                break
            obs = fetch(tid)
            if obs is not None:
                observations[tid] = obs
                if obs.get("state") != "pending" and time.monotonic_ns() < deadline:
                    done.add(tid)
        pending -= done
        remaining = (deadline - time.monotonic_ns()) / 10**9
        if pending and remaining > 0:
            time.sleep(min(0.1, remaining))

    collection_us = (time.monotonic_ns() - collection_started) // 1000

    stats_delta = _diff_stats(before_stats, _fetch_docker_stats()) if before_stats else None
    load = None
    if profiled:
        load = {
            "dispatch_elapsed_us": dispatch_ns // 1000,
            "trace_collection_elapsed_us": collection_us,
            "attempts_per_second": round(len(completed) * 10**9 / dispatch_ns, 2) if dispatch_ns else None,
        }
    budget = _budget_from_args(args, require_run_id=True)
    manifest["replay_budget"] = asdict(budget)
    manifest["replay_evidence"] = {
        "node_stats_delta": stats_delta,
        "preexisting_traces": sorted(preexisting),
        "timed_out_traces": sorted(pending),
        "client_e2e_us": client_e2e_us,
        "client_outcomes": client_outcomes,
        "load_profile": load,
    }
    report = _evaluate_replay(manifest, observations, budget)
    out_dir = Path(args.out) / run_id
    md = _write_outputs(out_dir, manifest, report)
    print(md)
    print(f"Artifacts saved to: {out_dir}")
    return report["exit_code"]


def _evaluate_replay(manifest, observations, budget, stats_delta=None) -> dict:
    evidence = manifest.get("replay_evidence", {})
    return evaluate_run(
        manifest, observations, budget,
        node_stats_delta=stats_delta if stats_delta is not None else evidence.get("node_stats_delta"),
        preexisting_traces=set(evidence.get("preexisting_traces", [])),
        timed_out_traces=set(evidence.get("timed_out_traces", [])),
        client_e2e_us=evidence.get("client_e2e_us"),
        client_outcomes=evidence.get("client_outcomes"),
        load_profile=evidence.get("load_profile"),
    )


def cmd_evaluate(args: argparse.Namespace) -> int:
    manifest = json.loads(Path(args.manifest).read_text())
    if args.observations:
        observations = json.loads(Path(args.observations).read_text())
    else:
        observations = {
            item["trace_id"]: _fetch_trace(args.control, item["trace_id"])
            for item in manifest["items"]
        }
    stats_delta = json.loads(Path(args.stats_delta).read_text()) if args.stats_delta else None
    settings = dict(manifest.get("replay_budget", {}))
    for key in asdict(GateBudget()):
        if getattr(args, key) is not None:
            settings[key] = getattr(args, key)
    budget = GateBudget(**settings)
    report = _evaluate_replay(manifest, observations, budget, stats_delta)
    if args.out:
        md = _write_outputs(Path(args.out), None, report)
    else:
        md = render_markdown(report)
    print(md)
    return report["exit_code"]


def _unique_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON object keys")
    return result


def _read_json_file(path: str) -> object:
    return json.loads(Path(path).read_text(), object_pairs_hook=_unique_json_keys)


def cmd_review(args: argparse.Namespace) -> int:
    try:
        scope = _read_json_file(args.scope)
        report = _read_json_file(args.report)
        result = check_scope(scope, report)
    except (OSError, ValueError) as exc:
        print(json.dumps({"status": "INVALID_INPUT", "reasons": [str(exc)]}, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "REVIEWABLE" else 1


def cmd_revalidate(args: argparse.Namespace) -> int:
    try:
        reference = _read_json_file(args.reference)
        candidate = _read_json_file(args.candidate)
        rollback = _read_json_file(args.rollback) if args.rollback else None
        if args.rollback and rollback is None:
            raise ValueError("rollback report must be an object")
        result = compare_runs(reference, candidate, rollback, max_new_benign_blocks=args.max_new_benign_blocks)
    except (OSError, ValueError) as exc:
        result = {"decision": "INCONCLUSIVE", "reasons": [str(exc)]}
    print(json.dumps(result, indent=2))
    return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[result["decision"]]


def _add_budget_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--max-new-fp", type=int, default=None)
    p.add_argument("--max-delta-fpr", type=float, default=0.0)
    p.add_argument("--max-p99-delta-us", type=int, default=None)
    p.add_argument("--max-per-req-p99-delta-us", type=int, default=None)
    p.add_argument("--max-client-e2e-p99-us", type=int, default=None)
    p.add_argument("--min-benign-samples", type=int, default=1)
    p.add_argument("--min-attack-samples", type=int, default=1)
    p.add_argument("--allow-telemetry-drops", action="store_true")


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RuleGate auditable 3D gate CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run_p = sub.add_parser("run", help="Replay a synthetic corpus and evaluate dual-path results")
    run_p.add_argument("--corpus", required=True)
    run_p.add_argument("--edge", default="http://127.0.0.1:10000")
    run_p.add_argument("--control", default="http://127.0.0.1:18080")
    run_p.add_argument("--run-id", default=None)
    run_p.add_argument("--out", default="reports")
    run_p.add_argument("--timeout", type=float, default=10.0)
    run_p.add_argument("--repeat", type=_positive_int, default=1, help="Number of passes over the corpus")
    run_p.add_argument("--concurrency", type=_positive_int, default=1, help="Maximum in-flight replay requests")
    run_p.add_argument("--expected-baseline-version", default=None)
    run_p.add_argument("--expected-canary-version", default=None)
    run_p.add_argument("--docker-stats", action="store_true")
    _add_budget_args(run_p)
    run_p.set_defaults(func=cmd_run)

    ev_p = sub.add_parser("evaluate", help="Evaluate an existing manifest against collector or JSON fixture")
    ev_p.add_argument("--manifest", required=True)
    ev_p.add_argument("--control", default="http://127.0.0.1:18080")
    ev_p.add_argument("--observations", default=None)
    ev_p.add_argument("--stats-delta", default=None)
    ev_p.add_argument("--out", default=None)
    ev_p.add_argument("--require-run-id", action="store_true")
    _add_budget_args(ev_p)
    # Only explicitly supplied options override a saved run budget.
    ev_p.set_defaults(func=cmd_evaluate, **dict.fromkeys(asdict(GateBudget())))

    review_p = sub.add_parser("review", help="Check the scope and recorded evidence for manual policy review")
    review_p.add_argument("--scope", required=True, help="Path to the proposed review scope JSON")
    review_p.add_argument("--report", required=True, help="Path to the source gate report JSON")
    review_p.set_defaults(func=cmd_review)

    revalidation_p = sub.add_parser("revalidate", help="Compare canary verdicts across runs of the same corpus")
    revalidation_p.add_argument("--reference", required=True, help="Gate report for the current canary policy")
    revalidation_p.add_argument("--candidate", required=True, help="Gate report for the proposed canary policy")
    revalidation_p.add_argument("--rollback", help="Gate report after restoring the reference policy")
    revalidation_p.add_argument("--max-new-benign-blocks", type=int, default=0,
                                help="Allowed previously unblocked benign fixtures newly blocked by the candidate")
    revalidation_p.set_defaults(func=cmd_revalidate)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
