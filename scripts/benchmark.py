"""Measure warm replay profiles in separate Compose projects."""

import argparse
from dataclasses import asdict
import math
import json
import os
import statistics
import subprocess
import sys
import hashlib
import platform
import random
import shutil
import time
import uuid
from pathlib import Path

from lab_images import pin
from gate_cli import GateBudget, verified_file
from contracts import digest, matches, IDENTIFIER, strict_json

ROOT = Path(__file__).resolve().parents[1]
MODES = ("probe", "formal", "soak", "fresh", "singleton", "idle", "quota")


def command(args, cwd, env, timeout=120):
    return subprocess.check_output(args, cwd=cwd, env=env, timeout=timeout, text=True).strip()


def measure(work, output, variant, limited, rounds, block, mode):
    project = "rgbench-" + uuid.uuid4().hex[:12]
    stage = output / project
    stage.mkdir()
    policy = stage / "policy.conf"
    policy.write_bytes((work / "policies/canary/policy.conf").read_bytes())
    override = stage / "profile.json"
    settings = {"cpus": 1.0, "mem_limit": "384m"} if limited else {}
    period = None
    if mode == "quota":
        period = {"B": 100000, "C": 20000}[variant]
        settings = {"cpu_period": period, "cpu_quota": period, "mem_limit": "384m"}
    services = {
        node: dict(settings, environment={"RULEGATE_SINGLE_BATCH": "1" if mode == "singleton" else "0"})
        for node in ("baseline", "canary")
    }
    # Instrument both collectors identically. Only aggregate integers leave SQLite.
    probe = stage / "sitecustomize.py"
    probe.write_text("""import os,sqlite3,threading,mmap,struct
if os.getpid()==1:
    with open('/tmp/query-counts','w+b') as file:
        file.truncate(16)
        counters=mmap.mmap(file.fileno(),16)
    lock=threading.Lock()
    def count(statement):
        with lock:
            calls,begins=struct.unpack('<QQ',counters[:])
            counters[:]=struct.pack('<QQ',calls+1,begins+int(statement.startswith('BEGIN')))
    connect=sqlite3.connect
    def instrument(*args,**kwargs):
        connection=connect(*args,**kwargs)
        connection.set_trace_callback(count)
        return connection
    sqlite3.connect=instrument
""")
    services["control"] = {
        "environment": {"PYTHONPATH": "/probe"},
        "volumes": [str(probe) + ":/probe/sitecustomize.py:ro"],
    }
    if mode != "probe":
        del services["control"]
    build = pin(work, services)
    override.write_text(json.dumps({"services": services}))
    env = dict(
        os.environ,
        COMPOSE_PROJECT_NAME=project,
        RULEGATE_EDGE_PORT="0",
        RULEGATE_CONTROL_PORT="0",
        RULEGATE_CANARY_POLICY_DIR=str(stage),
        COMPOSE_FILE=os.pathsep.join([str(work / "compose.yaml"), str(override)]),
    )

    def compose(*args):
        return command(["docker", "compose", *args], work, env)

    def snapshot():
        result = {}
        for service in ("baseline", "canary", "control"):
            script = "cat /sys/fs/cgroup/cpu.stat; echo memory $(cat /sys/fs/cgroup/memory.current)"
            if service != "control":
                # Count all TCP active opens in this WAF namespace, including
                # telemetry and health probes. Never read addresses or payloads.
                script += """; awk '
                    /^Tcp:/ && $2 == "RtoAlgorithm" {
                        for (i=2;i<=NF;i++) if ($i == "ActiveOpens") col=i
                        next
                    }
                    /^Tcp:/ && col {print "active_opens", $col; found=1}
                    END {if (!found) exit 1}
                ' /proc/net/snmp"""
            sample = command(
                [
                    "docker",
                    "exec",
                    ids[service],
                    "sh",
                    "-ec",
                    script,
                ],
                work,
                env,
            )
            for line in sample.splitlines():
                key, value = line.split()
                if key in ("usage_usec", "throttled_usec", "memory", "nr_throttled", "active_opens"):
                    result[service + "_" + key] = int(value)
        if mode == "probe":
            data = compose("exec", "-T", "control", "od", "-An", "-tu8", "/tmp/query-counts")
            result["statements"], result["transactions"] = map(int, data.split())
        result.update(
            json.loads(command(["docker", "exec", ids["control"], "python", "-c", MEMORY], work, env))
        )
        return result

    config = json.loads(compose("config", "--format", "json"))
    if config["volumes"]["events"]["name"] != project + "_events" or config["name"] != project:
        raise RuntimeError("unexpected project")
    try:
        birth = time.monotonic()
        compose("up", build, "--wait", "--wait-timeout", "70")
        images = {}
        cpu_max = {}
        for node in ("baseline", "canary"):
            info = json.loads(command(["docker", "inspect", compose("ps", "-q", node)], work, env))[0]
            images[node] = info["Image"]
            if node == "canary" and not any(
                m["Destination"] == "/policy"
                and not m["RW"]
                and Path(m["Source"]).resolve() == stage.resolve()
                for m in info["Mounts"]
            ):
                raise RuntimeError("stage mismatch")
            host = info["HostConfig"]
            limit = command(["docker", "exec", info["Id"], "cat", "/sys/fs/cgroup/cpu.max"], work, env)
            cpu_max[node] = limit
            quota, interval = limit.split()
            if int(interval) <= 0 or quota != (interval if limited else "max"):
                raise RuntimeError("effective CPU quota mismatch")
            if period:
                if int(interval) != period or host["Memory"] != 384 * 1024**2:
                    raise RuntimeError("effective CPU period, quota or memory mismatch")
            elif (host["NanoCpus"], host["Memory"]) != ((10**9, 384 * 1024**2) if limited else (0, 0)):
                raise RuntimeError("resource mismatch")
            if info["Config"]["Labels"]["com.docker.compose.project"] != project:
                raise RuntimeError("project mismatch")
        edge = compose("port", "edge", "10000")
        control = compose("port", "control", "8000")
        if not all(v.startswith("127.0.0.1:") for v in (edge, control)):
            raise RuntimeError("unsafe port")
        ids = {node: compose("ps", "-q", node) for node in ("baseline", "canary", "control")}
        initial = snapshot()
        metadata = dict(
            images=images,
            cpu_max=cpu_max,
            started=time.time(),
            initial=initial,
            cold_s=time.monotonic() - birth,
            cpu_period_us=period,
            sha256=source_id(work),
            block=block,
            variant=variant,
            limited=limited,
            mode=mode,
        )
        (stage / "environment.json").write_text(json.dumps(metadata, indent=2))
        if mode == "idle":
            from idle_check import exercise

            def read_stats():
                return {
                    node: json.loads(
                        command(
                            ["docker", "exec", ids[node], "wget", "-qO-", "http://127.0.0.1:9090/stats"],
                            work, env, timeout=5,
                        )
                    )
                    for node in ("baseline", "canary")
                }

            return exercise(edge, project, stage, rounds, read_stats)
        for i in range(rounds + 1):
            for workers in (
                (8,) if mode in ("quota", "soak", "singleton", "fresh") else ((1, 8) if i % 2 == 0 else (8, 1))
            ):
                name = f"{project}-{i}-{workers}"
                args = [
                    sys.executable,
                    "scripts/gate_cli.py",
                    "run",
                    "--docker-stats",
                    "--corpus",
                    "corpora/boundary.json",
                    "--out",
                    str(output),
                    "--edge",
                    "http://" + edge,
                    "--control",
                    "http://" + control,
                    "--run-id",
                    name,
                    "--repeat",
                    "25",
                    "--concurrency",
                    str(workers),
                ]
                if mode == "fresh":
                    args.append("--fresh-connections")
                before = snapshot()
                if shutil.disk_usage(output).free < 2**30:
                    raise RuntimeError("disk reserve")
                with (output / "attempts.jsonl").open("a") as stream:
                    print(
                        json.dumps(
                            dict(run=name, block=block, variant=variant, started=time.time(), warmup=i == 0)
                        ),
                        file=stream,
                    )
                started = time.monotonic()
                proc = subprocess.run(args, cwd=work, env=env, timeout=60, stdout=subprocess.DEVNULL)
                elapsed = time.monotonic() - started
                after = snapshot()
                resources = {
                    key: value - before[key]
                    if key.endswith(("usec", "nr_throttled", "active_opens")) or key in ("transactions", "statements")
                    else value
                    for key, value in after.items()
                }
                folder = output / name
                if not (folder / "report.json").is_file():
                    with (output / "failures.jsonl").open("a") as stream:
                        print(
                            json.dumps(
                                dict(
                                    run=name,
                                    exit=proc.returncode,
                                    wall_ms=elapsed * 1000,
                                    reason="incomplete_run",
                                    resources=resources,
                                )
                            ),
                            file=stream,
                        )
                    raise RuntimeError("incomplete run, see failures.jsonl")
                report = json.loads((folder / "report.json").read_text())
                row = dict(
                    **resources,
                    **replay_fields(report),
                    mode=mode,
                    cpu_period_us=period,
                    block=block,
                    warmup=i == 0,
                    variant=variant,
                    limited=limited,
                    workers=workers,
                    round=i,
                    run=name,
                    exit=proc.returncode,
                    wall_ms=elapsed * 1000,
                    pairs_s=report["counts"]["paired_valid"] / elapsed,
                )
                queries = row["queries"]
                with (output / "rows.jsonl").open("a") as stream:
                    stream.write(json.dumps(row) + "\n")
                print(variant, limited, i, workers, proc.returncode, row["paired"], queries, flush=True)
                if (
                    proc.returncode
                    or row["paired"] != 200
                    or row["drops"]
                    or (variant != "old" and queries > 4)
                ):
                    raise RuntimeError("invalid measurement")
        if mode == "soak":
            for seconds in (3, 27):
                time.sleep(seconds)
                (stage / f"idle-{seconds}.json").write_text(json.dumps(snapshot()))
    finally:
        compose("down", "--volumes", "--rmi", "local", "--timeout", "16")
        policy.unlink(missing_ok=True)
        probe.unlink(missing_ok=True)


MEMORY = """
import json,os,sqlite3
from pathlib import Path
cg=Path('/sys/fs/cgroup')
result={k:int((cg/k).read_text()) for k in ('memory.current','memory.peak')}
for line in (cg/'memory.stat').read_text().splitlines():
    key,value=line.split()
    if key in ('anon','file','kernel','shmem','active_file','inactive_file'):
        result[key]=int(value)
for line in Path('/proc/1/status').read_text().splitlines():
    key,_,val=line.partition(':')
    if key in ('VmRSS','RssAnon','RssFile','VmHWM'):
        result[key]=int(val.split()[0])*1024
p=os.environ['DB_PATH']
for suffix in ('','-wal','-shm'):
    path=Path(p+suffix)
    result['db'+suffix]=path.stat().st_size if path.exists() else 0
with sqlite3.connect('file:'+p+'?mode=ro',uri=True) as db:
    result['rows']=db.execute('SELECT count(*) FROM events').fetchone()[0]
    result['pages']=db.execute('PRAGMA page_count').fetchone()[0]
print(json.dumps(result))
"""


def source_id(work):
    names = (work / "config/package-v1.txt").read_text().splitlines()
    return hashlib.sha256(
        b"".join(hashlib.sha256((work / name).read_bytes()).digest() for name in names)
    ).hexdigest()


def replay_fields(report):
    """Derive the same profile from a live report or an offline replay."""
    collection = report["collection"]
    calls = collection["calls"]
    load = report["load_profile"]
    lat = report["latency"]
    return dict(
        evidence=report["evidence_sha256"],
        corpus=report["corpus_sha256"],
        policy=report["policy_versions"]["observed"],
        verdicts=hashlib.sha256(
            json.dumps(
                [(f["fixture_id"], f["baseline"], f["canary"]) for f in report["fixture_results"]]
            ).encode()
        ).hexdigest(),
        after_us=collection["drain_us"] + load["trace_collection_elapsed_us"],
        attempts_s=load["attempts_per_second"],
        http_posts=sum(x["attempts"] for x in load["node_stats_delta"].values()),
        queue_high=collection.get("queue_high"),
        delivery=load["node_stats_delta"],
        calls=calls,
        queries=calls["precheck"] + calls["first_read"],
        precheck_us=collection["precheck_us"],
        drain_us=collection["drain_us"],
        dispatch_us=load["dispatch_elapsed_us"],
        collection_us=load["trace_collection_elapsed_us"],
        client_p99=lat["client_e2e_us"]["p99"],
        baseline_p99=lat["baseline_waf_eval_us"]["p99"],
        canary_p99=lat["canary_waf_eval_us"]["p99"],
        paired=report["counts"]["paired_valid"],
        drops=report["counts"]["telemetry_drops"],
    )


def verify_reports(output, rows):
    # Include warm-ups. A plausible row is insufficient without its sealed
    # replay. Wall time and OS counters come from the external observer.
    builds = {}
    corpus = hashlib.sha256((ROOT / "corpora/boundary.json").read_bytes()).hexdigest()
    budget = asdict(GateBudget(require_run_id=True))
    for row in rows:
        run = row["run"]
        if not matches(IDENTIFIER, run):
            raise RuntimeError("invalid run name")
        report = verified_file(output / run / "report.json")
        if (
            report.get("schema") != 2
            or report["run_id"] != run
            or report["decision"] != "PASS"
            or report["diagnostic"]
            or report["corpus_sha256"] != corpus
            or digest(report["budget"]) != digest(budget)
            or report["workload"] != {"repeat": 25, "concurrency": row["workers"]}
            or report["client_outcomes"]["http_statuses"] != {"200": 200}
        ):
            raise RuntimeError("unexpected benchmark replay")
        expected = replay_fields(report)
        if digest(expected) != digest({k: row[k] for k in expected}):
            raise RuntimeError("row disagrees with replay")
        variant = "same" if row["mode"] == "quota" else row["variant"]
        if builds.setdefault(variant, report["artifact_digest"]) != report["artifact_digest"]:
            raise RuntimeError("binary changed during comparison")


def validate_measurements(output, rows):
    attempts = [strict_json(line) for line in (output / "attempts.jsonl").read_text().splitlines()]
    if not rows or len(rows) != len(attempts) or len({row["run"] for row in rows}) != len(rows):
        raise RuntimeError("incomplete or repeated measurements")
    host = output / "host.json"
    plan = strict_json(host.read_bytes()) if host.exists() else {}
    mode = rows[0]["mode"]
    if mode not in MODES or mode == "idle" or mode != plan.get("mode", mode):
        raise RuntimeError("unexpected benchmark mode")
    for row, attempt in zip(rows, attempts, strict=True):
        if any(row[key] != attempt[key] for key in ("run", "block", "variant", "warmup")):
            raise RuntimeError("attempt mismatch")
        if row["exit"] or row["drops"] or row["paired"] != 200 or row["queries"] != 4:
            raise RuntimeError("invalid measurement")
        for node in ("baseline", "canary"):
            key = node + "_active_opens"
            if key in rows[0] or key in row:
                if type(row.get(key)) is not int or row[key] < 0:
                    raise RuntimeError("invalid TCP counter")
        wall = row["wall_ms"]
        if not (math.isfinite(wall) and wall > 0 and math.isclose(row["pairs_s"], 200000 / wall)):
            raise RuntimeError("inconsistent throughput")
        if any(isinstance(v, float) and not math.isfinite(v) for v in row.values()):
            raise RuntimeError("nonfinite measurement")
        if row["mode"] != rows[0]["mode"] or row["warmup"] is not (row["round"] == 0):
            raise RuntimeError("inconsistent schedule")
    if mode == "formal":
        count = plan.get("rounds", 5)
        if type(count) is not int or count < 1 or len(rows) != 16 * (count + 1):
            raise RuntimeError("incomplete formal comparison")
        order = ["B", "C"]
        random.Random(plan.get("seed", 20261229)).shuffle(order)
        expected = [
            (block, limited, variant, i, workers)
            for block in (0, 1)
            for limited in (False, True)
            for variant in (order if not block else order[::-1])
            for i in range(count + 1)
            for workers in ((8, 1) if i % 2 else (1, 8))
        ]
        keys = ("block", "limited", "variant", "round", "workers")
        if expected != [tuple(r[k] for k in keys) for r in rows]:
            raise RuntimeError("formal comparison order mismatch")


def summarize(output):
    rows = [strict_json(x) for x in (output / "rows.jsonl").read_text().splitlines()]
    validate_measurements(output, rows)
    if len({(r["corpus"], r["verdicts"], str(r["policy"])) for r in rows}) != 1:
        raise RuntimeError("incompatible inputs or results")
    quota = any(r["mode"] == "quota" for r in rows)
    if quota:
        expected = {
            (block, variant, i, period)
            for block in (0, 1)
            for variant, period in (("B", 100000), ("C", 20000))
            for i in range(6)
        }
        actual = {
            (r["block"], r["variant"], r["round"], r["cpu_period_us"])
            for r in rows
            if r["mode"] == "quota" and r["limited"] and r["workers"] == 8
            and r["warmup"] == (r["round"] == 0)
        }
        if len(rows) != len(expected) or actual != expected:
            raise RuntimeError("incomplete quota comparison")
    verify_reports(output, rows)
    summary = []
    lines = [
        "# Same build, one CPU per WAF (B = 100 ms, C = 20 ms)" if quota else "# Closed-loop replay",
        "",
        "Medians per 200 requests. Percentages are signed changes from B. "
        f"Independent startup blocks per configuration: {len({r['block'] for r in rows})}. "
        "Results are descriptive.",
        "",
        "| Limit | Workers | Metric | B | C | Change | Block deltas |",
        "|---|---|---|---|---|---|---|",
    ]
    for limited, w in sorted({(r["limited"], r["workers"]) for r in rows}):
        group = [r for r in rows if not r["warmup"] and (r["limited"], r["workers"]) == (limited, w)]
        for k in (
            "wall_ms",
            "pairs_s",
            "after_us",
            "dispatch_us",
            "client_p99",
            "baseline_p99",
            "canary_p99",
            "memory.current",
            "memory.peak",
            "anon",
            "file",
            "RssAnon",
            "baseline_active_opens",
            "canary_active_opens",
            "baseline_usage_usec",
            "canary_usage_usec",
            "control_usage_usec",
            "statements",
            "transactions",
            "http_posts",
        ):
            if k not in group[0]:
                continue
            entry = dict(limited=limited, workers=w, metric=k)
            for variant in ("B", "C"):
                runs = [r for r in group if r["variant"] == variant]
                values = [r[k] for r in runs]
                if not values:
                    continue
                q = statistics.quantiles(values, n=4, method="inclusive") if len(values) > 1 else values * 3
                entry[variant] = dict(
                    n=len(values),
                    median=statistics.median(values),
                    iqr=q[2] - q[0],
                    low=min(values),
                    high=max(values),
                    blocks=[
                        statistics.median([r[k] for r in runs if r["block"] == i])
                        for i in sorted({r["block"] for r in runs})
                    ],
                )
            if "B" in entry and "C" in entry:
                b, c = entry["B"], entry["C"]
                delta = [round(y - x, 2) for x, y in zip(b["blocks"], c["blocks"], strict=True)]
                ratio = f"{c['median'] / b['median'] - 1:+.2%}" if b["median"] else "n/a"
                lines.append(
                    f"| {limited} | {w} | {k} | {b['median']:.2f} | {c['median']:.2f} | {ratio} | {delta} |"
                )
            summary.append(entry)
    (output / "comparison.md").write_text("\n".join(lines) + "\n")
    chart = [
        "<svg xmlns='http://www.w3.org/2000/svg' width='900' height='520'>",
        "<rect width='100%' height='100%' fill='white'/>",
    ]
    for j, (limited, w) in enumerate(sorted({(r["limited"], r["workers"]) for r in rows})):
        group = [r for r in rows if r["limited"] == limited and r["workers"] == w and not r["warmup"]]
        x = 24 + 440 * (j % 2)
        y = 32 + 244 * (j // 2)
        top = max(r["client_p99"] for r in group)
        chart.append(f"<text x='{x}' y='{y}'>p99 µs · {w} workers · limited {limited} · max {top}</text>")
        for v, color in (("B", "steelblue"), ("C", "darkorange")):
            values = [r["client_p99"] for r in group if r["variant"] == v]
            if not values:
                continue
            points = " ".join(
                f"{x + i * 370 / max(1, len(values) - 1)},{y + 180 - 160 * n / top}"
                for i, n in enumerate(values)
            )
            chart.append(f"<polyline stroke='{color}' stroke-width='2' fill='none' points='{points}'/>")
    (output / "p99.svg").write_text(
        "".join(chart)
        + "<text x='24' y='506'>B blue · C orange · chronological measured rounds, zero origin</text></svg>"
    )
    (output / "summary.json").write_text(json.dumps(summary, indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline-dir", type=Path)
    parser.add_argument(
        "--mode", choices=MODES, default="formal"
    )
    parser.add_argument("--rounds", type=int)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--summarize", type=Path)
    args = parser.parse_args()
    if args.summarize:
        return summarize(args.summarize)
    if args.rounds is not None and args.rounds < 1:
        parser.error("round count must be positive")
    if args.mode == "quota":
        if args.rounds is not None:
            parser.error("quota uses five measured rounds per block")
        output = (args.output or ROOT / "reports" / ("quota-" + uuid.uuid4().hex[:10])).resolve()
        output.mkdir(parents=True)
        print(output, flush=True)
        for block, order in enumerate(("BC", "CB")):
            for variant in order:
                measure(ROOT, output, variant, True, 5, block, "quota")
        return summarize(output)
    if args.mode == "idle":
        if args.rounds is not None and not 2 <= args.rounds <= 100:
            parser.error("idle mode requires 2 to 100 bursts")
        output = (args.output or ROOT / "reports" / ("idle-" + uuid.uuid4().hex[:10])).resolve()
        output.mkdir(parents=True)
        print(output, flush=True)
        return measure(ROOT, output, "C", True, args.rounds or 11, 0, "idle")
    if not args.baseline_dir:
        parser.error("--baseline-dir must identify a trusted local V1 checkout")
    base = args.baseline_dir.resolve()
    for name in [
        "corpora/boundary.json",
        "policies/canary/policy.conf",
        "policies/baseline/policy.conf",
        "config/routes.json",
    ]:
        if (base / name).read_bytes() != (ROOT / name).read_bytes():
            raise ValueError("input mismatch")
    output = (args.output or ROOT / "reports" / ("benchmark-" + uuid.uuid4().hex[:10])).resolve()
    output.mkdir(parents=True)
    seed = 20261229
    print(output, flush=True)
    (output / "host.json").write_text(
        json.dumps(
            dict(
                seed=seed,
                mode=args.mode,
                rounds=args.rounds or (50 if args.mode == "soak" else 5),
                system=platform.platform(),
                python=sys.version,
                docker=command(
                    [
                        "docker",
                        "info",
                        "--format",
                        "{{.ServerVersion}} {{.NCPU}} {{.MemTotal}} {{.CgroupVersion}}",
                    ],
                    ROOT,
                    os.environ,
                ),
            )
        )
    )
    order = ["B", "C"]
    random.Random(seed).shuffle(order)
    for block in range(2 if args.mode == "formal" else 1):
        for limited in [False, True] if args.mode in ("formal", "probe") else [False]:
            for v in ["C"] if args.mode in ("fresh", "singleton") else order:
                measure(
                    ROOT if v == "C" else base,
                    output,
                    v,
                    limited,
                    args.rounds or (50 if args.mode == "soak" else 5),
                    block,
                    args.mode,
                )
        order.reverse()
    summarize(output)


if __name__ == "__main__":
    main()
