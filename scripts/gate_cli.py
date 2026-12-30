"""Local CLI for running and evaluating auditable RuleGate 3D gate reports."""

from __future__ import annotations

import argparse
import threading
import signal
import socket
import weakref
from http.client import HTTPConnection, HTTPSConnection
import hashlib
import os
import re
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
from urllib.request import HTTPHandler, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "control-plane"))

from gate import GateBudget, evaluate_run, render_markdown  # noqa: E402
from revalidation import compare_runs  # noqa: E402
from review import check_scope  # noqa: E402

from contracts import ROUTES, ROUTE_HASH, IDENTIFIER, DIGEST, strict_json, digest, require, matches, integer
from collector import Collector


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


LOCAL_HTTP = build_opener(ProxyHandler({}), _NoRedirect())


def _is_loopback_url(value: str) -> bool:
    try:
        url = urlsplit(value)
        return (
            url.scheme in ("http", "https")
            and url.username is None
            and url.path in ("", "/")
            and not url.query
            and not url.fragment
            and (url.port is None or url.port > 0)
            and ip_address(url.hostname).is_loopback
        )
    except ValueError:
        return False


def _fetch_trace(control_url: str, trace_id: str, *, opener=LOCAL_HTTP) -> dict | None:
    try:
        with opener.open(f"{control_url.rstrip('/')}/v1/traces/{trace_id}", timeout=3) as resp:
            return strict_json(resp.read(2**20))
    except HTTPError as exc:
        if exc.code == 404:
            exc.close()
            return None
        raise


def _fetch_docker_stats(deadline=None) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}

    def read(node):
        res = subprocess.run(
            ["docker", "compose", "exec", "-T", node, "wget", "-qO-", "http://127.0.0.1:9090/stats"],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
            timeout=5 if deadline is None else min(5, time_left(deadline)),
        )
        out[node] = strict_json(res.stdout)
        validate_snapshot(node, out[node])

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(read, ("baseline", "canary")))
    return out


def validate_snapshot(node, stats):
    require(stats["node"] == node and matches(IDENTIFIER, stats["instance"]))
    require(matches(DIGEST, stats["policy_version"]) and matches(DIGEST, stats["build_sha256"]))
    require(hashlib.sha256(stats["modules"].encode()).hexdigest() == stats["build_sha256"])
    require(stats["routes_sha256"] == ROUTE_HASH)
    counters = (
        "enqueued",
        "sent_ok",
        "queue_full",
        "send_failed",
        "send_rejected",
        "send_conflict",
        "policy_reload_ok",
        "policy_reload_rejected",
        "batches",
        "attempts",
        "retried",
        "inflight",
        "queue_high",
    )
    require(all(integer(stats.get(k)) for k in counters), "incomplete_counters")


def _diff_stats(
    before: dict[str, dict[str, int]], after: dict[str, dict[str, int]]
) -> dict[str, dict[str, int]]:
    keys = (
        "enqueued",
        "queue_full",
        "sent_ok",
        "send_failed",
        "send_rejected",
        "send_conflict",
        "policy_reload_ok",
        "policy_reload_rejected",
    )
    deltas: dict[str, dict[str, int]] = {}
    for node in ("baseline", "canary"):
        b = before.get(node, {})
        a = after.get(node, {})
        deltas[node] = {k: a[k] - b[k] for k in keys if k in a and k in b}
    return deltas


def _build_manifest(
    corpus: dict, run_id: str, expected_b: str | None, expected_c: str | None, *, repeat: int = 1
) -> tuple[dict, list[dict]]:
    manifest_items = []
    replay_items = []
    identities = set()
    for index, entry in enumerate(corpus["items"] * repeat):
        number, pos = divmod(index, len(corpus["items"]))
        fixture = entry.get("fixture_id", f"item-{pos}")
        require(matches(IDENTIFIER, fixture) and (fixture, number) not in identities)
        identities.add((fixture, number))
        route = ROUTES.get(entry["route"])
        path = entry["path"]
        require(
            route and entry["method"].upper() == route["method"] and path.partition("?")[0] == route["path"]
        )
        require(
            len(path) <= 4096
            and path.isascii()
            and all(32 < ord(ch) < 127 for ch in path)
            and "#" not in path
        )
        require(entry["label"] in ("benign", "attack"))
        require("host" not in entry or entry["host"] == "lab.example")
        require(
            "body" not in entry or isinstance(entry["body"], str) and len(entry["body"].encode()) <= 2**20
        )
        headers = entry.get("headers", {})
        require(isinstance(headers, dict) and len(headers) <= 16)
        normalized = {k.lower(): v for k, v in headers.items()}
        require(
            len(normalized) == len(headers)
            and normalized.keys() <= {"content-type", "range", "x-rulegate-demo", "x-lab-marker"}
        )
        require(all(isinstance(v, str) and re.fullmatch("[ -~]{1,1024}", v) for v in normalized.values()))
        mime = normalized.get("content-type", "application/json" if "body" in entry else "")
        require(not mime or mime in route["media"])
        role = entry.get("role", entry["label"])
        if corpus.get("name") == "article_field_review" and entry["label"] == "attack":
            role = "preservation"
        require(role in ("benign", "attack", "preservation", "independent"))
        require((role == "benign") == (entry["label"] == "benign"))
        status = entry.get("expected_status", route["status"])
        require(integer(status, 100, 599))
        trace_id = uuid.uuid4().hex
        manifest_item = {
            "trace_id": trace_id,
            "label": entry["label"],
            "method": entry["method"].upper(),
            "route": entry["route"],
            "fixture_id": fixture,
            "repeat": number,
            "role": role,
            "media": mime,
            "expected_status": status,
            "must_block": entry["label"] == "attack",
        }
        manifest_items.append(manifest_item)
        replay_items.append({**entry, "trace_id": trace_id, "method": entry["method"].upper()})
    require(
        matches(IDENTIFIER, corpus.get("name", "unnamed"))
        and matches(IDENTIFIER, corpus.get("kind", "custom"))
    )
    manifest = {
        "schema": 2,
        "routes_sha256": ROUTE_HASH,
        "run_id": run_id,
        "corpus_name": corpus.get("name", "unnamed"),
        "corpus_kind": corpus.get("kind", "custom"),
        "expected_baseline_version": expected_b,
        "expected_canary_version": expected_c,
        "items": manifest_items,
    }
    return manifest, replay_items


def time_left(deadline):
    timeout = deadline - time.monotonic()
    require(timeout > 0, "deadline")
    return timeout


class ReplayHTTP:
    """Share one deadline across urllib, the keep-alive driver and queued work."""

    def __init__(self, deadline):
        self.deadline = deadline
        self.cancelled = False
        self.lock = threading.RLock()
        self.sockets = weakref.WeakSet()
        owner = self

        class Tracked:
            def connect(self):
                self.timeout = min(self.timeout, owner.remaining())
                super().connect()
                with owner.lock:
                    if owner.cancelled:
                        self.close()
                        raise TimeoutError("replay cancelled")
                    owner.sockets.add(self.sock)

        class Plain(Tracked, HTTPConnection):
            pass

        class Secure(Tracked, HTTPSConnection):
            pass

        class Handler(HTTPHandler, HTTPSHandler):
            def http_open(self, req):
                return self.do_open(Plain, req)

            def https_open(self, req):
                return self.do_open(Secure, req)

        self.connection = {"http": Plain, "https": Secure}
        self.opener = build_opener(ProxyHandler({}), _NoRedirect(), Handler())

    def remaining(self):
        require(not self.cancelled, "cancelled")
        return time_left(self.deadline)

    def open(self, request, *, timeout):
        return self.opener.open(request, timeout=min(timeout, self.remaining()))

    def abort(self):
        # Closing an HTTPConnection alone may leave its buffered reader alive.
        with self.lock:
            self.cancelled = True
            for sock in list(self.sockets):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


class Driver:
    """One sequential connection per worker. Never replay an uncertain request."""

    def __init__(self, edge, transport):
        endpoint = urlsplit(edge)
        self.host, self.port = endpoint.hostname, endpoint.port
        self.local = threading.local()
        self.connections = []
        self.timings = {}
        self.transport = transport
        self.connect = transport.connection[endpoint.scheme]

    def send(self, item, body, headers):
        now = time.monotonic_ns
        start = now()
        conn = getattr(self.local, "conn", None)
        if conn is None:
            conn = self.local.conn = self.connect(self.host, self.port)
            self.connections.append(conn)
        try:
            conn.timeout = min(5, self.transport.remaining())
            if conn.sock is None:
                conn.connect()
            else:
                conn.sock.settimeout(conn.timeout)
            connected = now()
            conn.request(item["method"], item["path"], body, headers)
            with conn.getresponse() as response:
                first = now()
                response.read()
                status = response.status
            end = now()
            self.timings[item["trace_id"]] = [
                (start - item["queued"]) // 1000,
                (connected - start) // 1000,
                (first - connected) // 1000,
                (end - first) // 1000,
            ]
            return (end - start) // 1000, status
        except (OSError, HTTPException):
            conn.close()
            return (now() - start) // 1000, None

    def close(self):
        for conn in self.connections:
            conn.close()


def _send_request(item: dict, *, edge: str, run_id: str, opener) -> tuple[int, int | None]:
    headers = {
        "Host": item.get("host", "lab.example"),
        "Accept": "application/json",
        "User-Agent": "RuleGate-Gate/1",
        "X-Trace-ID": item["trace_id"],
        "X-RuleGate-Run": run_id,
        # Sent only to test edge stripping; truth stays in the local manifest.
        "X-Corpus-Label": "strip-check",
    }
    headers.update(item.get("headers") or {})
    raw_body = item.get("body")
    body = raw_body.encode("utf-8") if isinstance(raw_body, str) else None
    if body is not None and not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = "application/json"
    if isinstance(opener, Driver):
        return opener.send(item, body, headers)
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


def safe_path(p):
    # macOS system temp aliases are owned by the OS.
    return ".." not in p.parts and not any(
        q.is_symlink() and not (sys.platform == "darwin" and str(q) in ("/var", "/tmp"))
        for q in (p.absolute(), *p.absolute().parents)
    )


def atomic_write(path, data):
    temp = path.with_name("." + uuid.uuid4().hex)
    with temp.open("xb") as stream:
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    os.replace(temp, path)


def _write_outputs(out_dir, manifest, report, observations=None, *, timings=None, started=None):
    md = render_markdown(report)
    files = {"report.json": report}
    if manifest is not None:
        files.update({"manifest.json": manifest, "observations.json": observations})
    for name, obj in files.items():
        atomic_write(out_dir / name, (json.dumps(obj, indent=2, allow_nan=False) + "\n").encode())
    atomic_write(out_dir / "report.md", md.encode())
    seal = {name: digest(obj) for name, obj in files.items()}
    seal["report.md"] = hashlib.sha256(md.encode()).hexdigest()
    if timings is not None:
        timings["evaluation_and_output_us"] = int((time.monotonic() - started) * 1e6)
        atomic_write(out_dir / "timings.json", json.dumps(timings).encode())
    atomic_write(out_dir / "complete.json", json.dumps(seal).encode())
    return md


def cmd_run(args):
    start = time.monotonic()
    budget = _budget_from_args(args, require_run_id=True)
    require(0 < args.timeout <= 300 and args.concurrency <= 64 and args.repeat <= 10000)
    require(all(_is_loopback_url(url) for url in (args.edge, args.control)))
    corpus_bytes = Path(args.corpus).read_bytes()
    corpus = strict_json(corpus_bytes)
    require(isinstance(corpus["items"], list) and 0 < len(corpus["items"]) * args.repeat <= 10000)
    profiled = args.repeat > 1 or args.concurrency > 1
    run_id = args.run_id if args.run_id is not None else f"run-{uuid.uuid4().hex[:12]}"
    require(matches(IDENTIFIER, run_id))
    for version in (args.expected_baseline_version, args.expected_canary_version):
        require(version is None or matches(DIGEST, version))
    manifest, replay_items = _build_manifest(
        corpus, run_id, args.expected_baseline_version, args.expected_canary_version, repeat=args.repeat
    )
    root = Path(args.out)
    require(safe_path(root) and ".." not in root.parts)
    out_dir = root.resolve() / run_id
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    inode = out_dir.stat().st_ino
    args.progress = {"stage": "initial_stats", "path": out_dir, "inode": inode}
    until = start + args.timeout
    opener = ReplayHTTP(until)
    before_stats = _fetch_docker_stats(until) if args.docker_stats else None
    if before_stats:
        for node, stats in before_stats.items():
            require(stats["routes_sha256"] == ROUTE_HASH and matches(DIGEST, stats["build_sha256"]))
            key = "expected_" + node + "_version"
            manifest[key] = manifest[key] or stats["policy_version"]
        require(before_stats["baseline"]["build_sha256"] == before_stats["canary"]["build_sha256"])
        manifest["build_sha256"] = before_stats["baseline"]["build_sha256"]
        manifest["modules"] = before_stats["baseline"]["modules"]
        manifest["evaluator"] = "gate-v2"
        manifest["artifact_digest"] = before_stats["baseline"]["artifact_digest"]
        require(manifest["artifact_digest"] == before_stats["canary"]["artifact_digest"])
    if not before_stats:
        manifest["diagnostic"] = True
    manifest["corpus_sha256"] = hashlib.sha256(corpus_bytes).hexdigest()
    manifest["workload"] = {"repeat": args.repeat, "concurrency": args.concurrency}
    traces = [item["trace_id"] for item in replay_items]
    fetch = partial(_fetch_trace, args.control, opener=opener)
    collector = Collector(opener, args.control, run_id, args.timeout) if args.docker_stats else None
    if collector:
        collector.deadline = until
    args.progress["stage"] = "reserve"
    precheck_start = time.monotonic()
    preexisting = set()
    if collector:
        collector.reserve(traces)
    else:
        preexisting = {tid for tid in traces if fetch(tid) is not None}
        require(not preexisting)
    precheck_us = int((time.monotonic() - precheck_start) * 1e6)

    driver = Driver(args.edge, opener) if collector and not args.fresh_connections else None
    send = partial(_send_request, edge=args.edge, run_id=run_id, opener=driver or opener)
    args.progress["stage"] = "dispatch"
    dispatch_started = time.monotonic_ns()

    def queued():
        for item in replay_items:
            time_left(until)
            item["queued"] = time.monotonic_ns()
            yield item

    try:
        if args.concurrency == 1:
            completed = list(map(send, queued()))
        else:
            executor = ThreadPoolExecutor(max_workers=args.concurrency)
            try:
                completed = list(executor.map(send, queued(), timeout=time_left(until)))
            except BaseException:
                opener.abort()
                raise
            finally:
                executor.shutdown(wait=True, cancel_futures=True)
    finally:
        if driver:
            driver.close()
    collection_started = time.monotonic_ns()
    dispatch_ns = collection_started - dispatch_started
    client_e2e_us = {
        item["trace_id"]: duration
        for item, (duration, status) in zip(replay_items, completed, strict=True)
        if status is not None
    }
    statuses = Counter(status for _, status in completed if status is not None)
    client_outcomes = {
        "attempts": len(completed),
        "http_statuses": {str(status): count for status, count in sorted(statuses.items())},
        "server_errors": sum(count for status, count in statuses.items() if 500 <= status < 600),
        "transport_errors": len(completed) - statuses.total(),
    }

    stats_delta = None
    drain_us = 0
    if collector:
        args.progress.update(stage="drain", client=client_outcomes)
        deadline = until
        while True:
            after = _fetch_docker_stats(until)
            stats_delta = _diff_stats(before_stats, after)
            args.progress["delivery"] = stats_delta
            if (
                all(
                    (d["sent_ok"] >= len(traces) and not after[node]["inflight"])
                    or any(d[k] for k in ("send_failed", "queue_full", "send_rejected"))
                    for node, d in stats_delta.items()
                )
                or time.monotonic() >= deadline
            ):
                break
            time.sleep(0.04)
        for node, stats in after.items():
            for key in ("instance", "policy_version", "routes_sha256", "build_sha256"):
                require(before_stats[node][key] == stats[key], "node_changed")
            require(not stats["inflight"] and not before_stats[node]["inflight"], "unfinished_delivery")
            require(
                not stats_delta[node]["policy_reload_ok"] and not stats_delta[node]["policy_reload_rejected"],
                "reload_during_run",
            )
            for key in ("batches", "attempts", "retried"):
                stats_delta[node][key] = stats[key] - before_stats[node][key]
        drain_us = (time.monotonic_ns() - collection_started) // 1000
        args.progress["stage"] = "read"
        observations, pending = collector.collect(set(traces))
        manifest["collection"] = {
            "calls": dict(collector.calls),
            "revision": collector.revision,
            "precheck_us": precheck_us,
            "drain_us": drain_us,
            "instances": {k: v["instance"] for k, v in after.items()},
            "queue_high": {k: v["queue_high"] for k, v in after.items()},
        }
    else:
        deadline = int(until * 10**9)
        args.progress.update(stage="read", client=client_outcomes)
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

    collection_us = (time.monotonic_ns() - collection_started) // 1000 - drain_us
    manifest["wall_to_collection_us"] = int((time.monotonic() - start) * 1e6)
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
        "statuses": {tid: status for tid, (_, status) in zip(traces, completed, strict=True)},
        "node_stats_delta": stats_delta,
        "preexisting_traces": sorted(preexisting),
        "timed_out_traces": sorted(pending),
        "client_e2e_us": client_e2e_us,
        "client_outcomes": client_outcomes,
        "load_profile": load,
    }
    read_done = time.monotonic()
    if collector:
        args.progress.update(stage="seal", pending=len(pending), revision=collector.revision)
        collector.seal(traces, stats_delta)
        manifest["collection"]["calls"] = dict(collector.calls)
    args.progress["stage"] = "evaluate"
    confirmed = time.monotonic()
    report = _evaluate_replay(manifest, observations, budget)
    time_left(until)
    require(not out_dir.is_symlink() and out_dir.stat().st_ino == inode)
    args.progress["stage"] = "publish"
    timings = None
    if collector:
        timings = dict(
            initial_us=int((precheck_start - start) * 1e6),
            confirm_us=int((confirmed - read_done) * 1e6),
            read_us=collection_us,
            drain_us=drain_us,
            client=driver.timings if driver else {},
        )
    md = _write_outputs(out_dir, manifest, report, observations, timings=timings, started=confirmed)
    print(md)
    print(f"Artifacts saved to: {out_dir}")
    return report["exit_code"]


def _evaluate_replay(manifest, observations, budget, stats_delta=None) -> dict:
    evidence = manifest.get("replay_evidence", {})
    if manifest.get("schema") == 2:
        statuses = evidence["statuses"]
        require(set(statuses) == {item["trace_id"] for item in manifest["items"]})
        require(all(v is None or integer(v, 100, 599) for v in statuses.values()))
        counts = Counter(str(v) for v in statuses.values() if v is not None)
        expected = {
            "http_statuses": dict(counts),
            "attempts": len(statuses),
            "transport_errors": len(statuses) - counts.total(),
            "server_errors": sum(v for k, v in counts.items() if k.startswith("5")),
        }
        require(digest(expected) == digest(evidence["client_outcomes"]))
    report = evaluate_run(
        manifest,
        observations,
        budget,
        node_stats_delta=stats_delta if stats_delta is not None else evidence.get("node_stats_delta"),
        preexisting_traces=set(evidence.get("preexisting_traces", [])),
        timed_out_traces=set(evidence.get("timed_out_traces", [])),
        client_e2e_us=evidence.get("client_e2e_us"),
        client_outcomes=evidence.get("client_outcomes"),
        load_profile=evidence.get("load_profile"),
    )

    if report["diagnostic"]:
        report["original_budget"] = manifest.get("replay_budget")
    report["collection"] = manifest.get("collection")
    report["evidence_sha256"] = digest([manifest, observations])
    return report


def verified_file(path):
    file = Path(path)
    require(safe_path(file))
    obj = _read_json_file(path)
    if obj.get("schema") == 2 or (file.parent / "complete.json").exists():
        require(file.name in ("report.json", "manifest.json"))
        require(obj.get("schema") == 2)
        for name in ("complete.json", "report.md", "report.json", "manifest.json", "observations.json"):
            member = file.parent / name
            require(member.is_file() and not member.is_symlink())
        seal = _read_json_file(file.parent / "complete.json")
        require(set(seal) == {"manifest.json", "report.json", "observations.json", "report.md"})
        require(seal["report.md"] == hashlib.sha256((file.parent / "report.md").read_bytes()).hexdigest())
        for name in ("report.json", "manifest.json", "observations.json"):
            require(seal[name] == digest(_read_json_file(file.parent / name)))
        require(seal[file.name] == digest(obj))
        if file.name == "report.json":
            manifest = _read_json_file(file.parent / "manifest.json")
            obs = _read_json_file(file.parent / "observations.json")
            require(digest(obs) == seal["observations.json"])
            rebuilt = _evaluate_replay(manifest, obs, GateBudget(**manifest["replay_budget"]))
            if obj.get("overrides"):
                overrides = obj["overrides"]
                analysis = _evaluate_replay(
                    dict(manifest, diagnostic=True),
                    obs,
                    GateBudget(**overrides["budget"]),
                    overrides["stats_delta"],
                )
                analysis.update(
                    overrides=overrides,
                    original_decision=rebuilt["decision"],
                    source_manifest_sha256=digest(manifest),
                )
                rebuilt = analysis
            require(digest(rebuilt) == digest(obj))
    return obj


def cmd_evaluate(args: argparse.Namespace) -> int:
    manifest = _read_json_file(args.manifest)
    legacy = manifest.get("schema") != 2 or (
        not manifest.get("diagnostic") and manifest.get("evaluator") != "gate-v2"
    )
    if not legacy:
        manifest = verified_file(args.manifest)
    require(manifest.get("schema") != 2 or Path(args.manifest).name == "manifest.json")
    require(matches(IDENTIFIER, manifest["run_id"]))
    require(all(matches(IDENTIFIER, i["trace_id"]) for i in manifest["items"]))
    if args.observations:
        require(safe_path(Path(args.observations)))
        observations = _read_json_file(args.observations)
        if manifest.get("schema") == 2:
            seal = _read_json_file(Path(args.manifest).parent / "complete.json")
            require(seal["observations.json"] == digest(observations))
    else:
        require(_is_loopback_url(args.control))
        observations = {
            item["trace_id"]: _fetch_trace(args.control, item["trace_id"]) for item in manifest["items"]
        }
        if manifest.get("collection"):
            check = Collector(LOCAL_HTTP, args.control, manifest["run_id"], 5)
            check.revision = manifest["collection"]["revision"]
            check.confirm()
    stats_delta = _read_json_file(args.stats_delta) if args.stats_delta else None
    settings = dict(manifest.get("replay_budget", {}))
    for key in asdict(GateBudget()):
        if getattr(args, key) is not None:
            settings[key] = getattr(args, key)
    budget = GateBudget(**settings)
    override = (
        legacy
        or args.stats_delta
        or settings != manifest.get("replay_budget", {})
        or manifest.get("schema") != 2
    )
    if override:
        original = manifest
        manifest = dict(manifest, diagnostic=True)
    report = _evaluate_replay(manifest, observations, budget, stats_delta)
    if report["diagnostic"]:
        report["original_budget"] = manifest.get("replay_budget")
    if override:
        report["source_manifest_sha256"] = digest(original)
        report["original_decision"] = (
            verified_file(Path(args.manifest).parent / "report.json")["decision"] if not legacy else None
        )
        report["overrides"] = {"stats_delta": stats_delta, "budget": settings}
    if args.out:
        require(safe_path(Path(args.out)))
        Path(args.out).mkdir(parents=True, exist_ok=False)
        md = _write_outputs(Path(args.out), original if override else manifest, report, observations)
    else:
        md = render_markdown(report)
    print(md)
    return report["exit_code"]


def _read_json_file(path):
    return strict_json(Path(path).read_bytes())


def cmd_propose(args):
    from patch import propose, SCOPE

    scope = _read_json_file(args.scope) if args.scope else SCOPE
    require(Path(args.report).name == "report.json")
    report = verified_file(args.report)
    if set(scope) != set(SCOPE):
        require(
            set(scope)
            == set(SCOPE)
            | {"run_id", "policy_versions", "false_positive_trace_id", "protected_field_trace_ids"}
            and check_scope(scope, report)["status"] == "REVIEWABLE",
            "scope_mismatch",
        )
    result = propose(report, {k: scope[k] for k in SCOPE})
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PREVIEW" else 1


def cmd_review(args: argparse.Namespace) -> int:
    try:
        scope = _read_json_file(args.scope)
        report = verified_file(args.report)
        require(report.get("schema") != 2 or Path(args.report).name == "report.json")
        result = check_scope(scope, report)
        if report.get("schema") != 2:
            result["diagnostic"] = True
    except (OSError, ValueError) as exc:
        print(json.dumps({"status": "INVALID_INPUT", "reasons": ["invalid_scope_or_source"]}, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "REVIEWABLE" else 1


def cmd_revalidate(args: argparse.Namespace) -> int:
    try:
        reference = verified_file(args.reference)
        candidate = verified_file(args.candidate)
        rollback = verified_file(args.rollback) if args.rollback else None
        require(
            all(
                r.get("schema") == 2 and r.get("evaluator") == "gate-v2"
                for r in [reference, candidate] + ([rollback] if args.rollback else [])
            ),
            "legacy_diagnostic_only",
        )
        if args.rollback and rollback is None:
            raise ValueError("rollback report must be an object")
        result = compare_runs(
            reference, candidate, rollback, max_new_benign_blocks=args.max_new_benign_blocks
        )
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


def timed_run(args):
    # POSIX CLI only. An inactivity timeout cannot stop a trickling response.
    def interrupt(signum, frame):
        if signum == signal.SIGALRM:
            raise ReplayExpired()
        raise KeyboardInterrupt()

    require(0 < args.timeout <= 300)
    previous = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGALRM, signal.SIGTERM)}
    try:
        signal.setitimer(signal.ITIMER_REAL, args.timeout)
        return cmd_run(args)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig, handler in previous.items():
            signal.signal(sig, handler)


class ReplayExpired(KeyboardInterrupt):
    """Bypass HTTP retry and socket error handlers during cancellation."""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RuleGate auditable 3D gate CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run_p = sub.add_parser("run", help="Replay a synthetic corpus and evaluate dual-path results")
    run_p.add_argument("--corpus", required=True)
    run_p.add_argument("--edge", default="http://127.0.0.1:10000")
    run_p.add_argument("--control", default="http://127.0.0.1:18080")
    run_p.add_argument("--run-id", default=None)
    run_p.add_argument("--out", default="reports")
    run_p.add_argument(
        "--fresh-connections", action="store_true", help="Use urllib per request for comparison"
    )
    run_p.add_argument("--timeout", type=float, default=10.0)
    run_p.add_argument("--repeat", type=_positive_int, default=1, help="Number of passes over the corpus")
    run_p.add_argument(
        "--concurrency", type=_positive_int, default=1, help="Maximum in-flight replay requests"
    )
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

    proposal = sub.add_parser("propose", help="Preview the lab-only candidate or explain a HOLD")
    proposal.add_argument("--report", required=True)
    proposal.add_argument("--scope", help="Review scope (defaults to the dedicated lab marker)")
    proposal.set_defaults(func=cmd_propose)
    verify = sub.add_parser(
        "verify-patch", help="Rebuild and verify the fixed lab plan in a new disposable project"
    )
    verify.set_defaults(
        func=lambda args: subprocess.call([sys.executable, str(ROOT / "scripts/acceptance.py")], cwd=ROOT)
    )
    review_p = sub.add_parser("review", help="Check the scope and recorded evidence for manual policy review")
    review_p.add_argument("--scope", required=True, help="Path to the proposed review scope JSON")
    review_p.add_argument("--report", required=True, help="Path to the source gate report JSON")
    review_p.set_defaults(func=cmd_review)

    revalidation_p = sub.add_parser(
        "revalidate", help="Compare canary verdicts across runs of the same corpus"
    )
    revalidation_p.add_argument(
        "--reference", required=True, help="Gate report for the current canary policy"
    )
    revalidation_p.add_argument(
        "--candidate", required=True, help="Gate report for the proposed canary policy"
    )
    revalidation_p.add_argument("--rollback", help="Gate report after restoring the reference policy")
    revalidation_p.add_argument(
        "--max-new-benign-blocks",
        type=int,
        default=0,
        help="Allowed previously unblocked benign fixtures newly blocked by the candidate",
    )
    revalidation_p.set_defaults(func=cmd_revalidate)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "run" and __name__ == "__main__" and hasattr(signal, "setitimer"):
            return timed_run(args)
        return args.func(args)
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        AttributeError,
        subprocess.SubprocessError,
        OverflowError,
        RecursionError,
        KeyboardInterrupt,
    ) as exc:
        if hasattr(args, "progress"):
            status = dict(args.progress)
            out = status.pop("path")
            try:
                if (
                    not out.is_symlink()
                    and out.stat().st_ino == status.pop("inode")
                    and not (out / "complete.json").exists()
                ):
                    status.update(decision="INCONCLUSIVE", exit_code=2, error=type(exc).__name__)
                    if isinstance(exc, HTTPError):
                        status["http_code"] = exc.code
                    atomic_write(out / "incomplete.json", json.dumps(status).encode())
            except OSError:
                pass
        print('{"decision":"INCONCLUSIVE","reasons":["invalid_input_or_incomplete_run"]}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
