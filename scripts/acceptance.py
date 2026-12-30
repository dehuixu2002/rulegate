"""Run a disposable local acceptance lab and retain redacted gate reports."""

import json
import hashlib
import re
import fcntl
import argparse
import multiprocessing
import signal
import difflib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

from lab_images import pin
from gate_cli import ROOT, verified_file, _fetch_docker_stats, LOCAL_HTTP, Collector
from pr_policy_check import _lab_url, _load_policy, _mounted_policy_dir, _stage_policy
from review import check_scope
from patch import SCOPE, REFERENCE, CANDIDATE, propose
from revalidation import compare_runs


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def save(path, data):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2) + "\n")
    temp.replace(path)


def replay(output, name, corpus, *options):
    run_id = f"{output.name}-{name}"
    cmd = [
        sys.executable,
        "scripts/gate_cli.py",
        "run",
        "--run-id",
        run_id,
        "--corpus",
        f"corpora/{corpus}.json",
        "--out",
        str(output),
        "--edge",
        _lab_url("edge", "10000"),
        "--control",
        _lab_url("control", "8000"),
        "--docker-stats",
        *options,
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, timeout=90)
    folder = output / run_id
    if not (folder / "complete.json").exists():
        raise RuntimeError(f"{name} incomplete")
    report = verified_file(folder / "report.json")
    if name == "release":
        require(
            proc.returncode
            == report["exit_code"]
            == {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[report["decision"]],
            "release status mismatch",
        )
        print("release:", report["decision"], report["reasons"], flush=True)
        return report
    counts = report["counts"]
    total = counts["expected_total"]
    print(f"{name}: {report['decision']} ({counts['paired_valid']}/{total}) {report['reasons']}", flush=True)
    require(
        proc.returncode == report["exit_code"] and report["decision"] in ("PASS", "FAIL"),
        f"{name} evidence incomplete",
    )
    require(report["client_outcomes"]["http_statuses"] == {"200": total}, f"{name} primary HTTP failure")
    require(counts["paired_valid"] == total and counts["telemetry_drops"] == 0, f"{name} delivery failure")
    require(report["metrics"]["attack"]["canary_fn"] == 0, f"{name} lost a protected fixture")
    return report


def review_article(output, report):
    manifest = json.loads((output / report["run_id"] / "manifest.json").read_text())
    corpus = json.loads((ROOT / "corpora/article_review.json").read_text())
    traces = {
        item["note"]: row["trace_id"] for item, row in zip(corpus["items"], manifest["items"], strict=True)
    }
    cases = {entry["note"]: entry for entry in corpus["items"]}
    control = cases["field-control"]
    protected = cases["preserve-932236"]
    require(
        all(entry["path"] == "/api/v1/articles" and entry["method"] == "POST" for entry in cases.values()),
        "article fixture scope changed",
    )
    require(
        {k: v for k, v in control.items() if k not in ("body", "label", "note")}
        == {k: v for k, v in protected.items() if k not in ("body", "label", "note")},
        "article request metadata differs",
    )
    clean = json.loads(control["body"])
    marker = json.loads(protected["body"])
    require(clean.pop("body") != marker.pop("body") and clean == marker, "expected a body-only contrast")
    results = {row["trace_id"]: row["canary"] for row in report["fixture_results"]}
    require(results[traces["field-control"]] == "allow", "article negative control blocked")
    scope = {
        "run_id": report["run_id"],
        "method": "POST",
        "path": "/api/v1/articles",
        "json_field": "body",
        "rule_id": 932236,
        "policy_versions": {key: values[0] for key, values in report["policy_versions"]["observed"].items()},
        "false_positive_trace_id": traces["benign-33"],
        "protected_field_trace_ids": [traces["preserve-932236"]],
    }
    review = check_scope(scope, report)
    save(output / "scope.json", scope)
    save(output / "review.json", review)
    require(review["status"] == "REVIEWABLE", "article rule evidence unavailable")
    return review


def verify_demo(output, policy, original):
    holdouts = []

    def trial(name, raw):
        version = _load_policy(policy, raw)
        save(output / "state.json", {"stage": name, "active": version, "owner": output.name})
        if name == "demo-candidate" and os.environ.get("RULEGATE_DRILL_PID") == str(os.getppid()):
            signal.pause()
        report = replay(output, name, "lab_demo", "--expected-canary-version", version)
        holdouts.append(
            replay(output, name.replace("demo-", "holdout-"), "holdout", "--expected-canary-version", version)
        )
        return report

    try:
        reference = trial("demo-reference", original + REFERENCE)
        plan = propose(reference, SCOPE)
        save(output / "plan.json", plan)
        require(plan["status"] == "PREVIEW" and policy.read_bytes() == original + REFERENCE, "demo held")
        active = _fetch_docker_stats()["canary"]
        require(
            active["policy_version"] == plan["rollback"]["canary"][0]
            and active["artifact_digest"] == plan["artifact_digest"]
            and active["build_sha256"] == plan["build_sha256"]
            and active["instance"] == reference["collection"]["instances"]["canary"]
            and active["routes_sha256"] == plan["routes_sha256"],
            "stale plan",
        )
        collector = Collector(LOCAL_HTTP, _lab_url("control", "8000"), reference["run_id"], 5)
        collector.revision = reference["collection"]["revision"]
        collector.confirm()
        diff = difflib.unified_diff(
            REFERENCE.decode().splitlines(True),
            CANDIDATE.decode().splitlines(True),
            fromfile="demo.reference",
            tofile="demo.candidate",
        )
        (output / "candidate.diff").write_text("".join(diff))
        candidate = trial("demo-candidate", original + CANDIDATE)
        rollback = trial("demo-rollback", original + REFERENCE)
        independent = compare_runs(*holdouts)
        save(output / "holdout-comparison.json", independent)
        require(independent["decision"] == "PASS", "holdout regression")
        for report, blocked in zip(holdouts, [True, False, True], strict=True):
            observed = {
                row["fixture_id"]: set(row["canary_rules"]) & {100031, 100032}
                for row in report["fixture_results"]
            }
            require(
                observed
                == {
                    "target": {100031} if blocked else set(),
                    "clean": set(),
                    "independent": {100032},
                    "title": {100031},
                },
                "holdout rule mismatch",
            )
        result = compare_runs(reference, candidate, rollback)
        save(output / "demo-comparison.json", result)
        save(
            output / "rollback.json",
            {
                "run": rollback["run_id"],
                "health": result.get("rollback_health"),
                "policy_restored": result.get("policy_restored"),
                "mismatches": result.get("rollback_verdict_mismatches"),
            },
        )
        matrix = []
        for old, new, back in zip(
            *(r["fixture_results"] for r in (reference, candidate, rollback)), strict=True
        ):
            rule_ids = lambda row: sorted(set(row["canary_rules"]) & {100031, 100032})
            matrix.append(
                {
                    "fixture": old["fixture_id"],
                    "rules": [rule_ids(r) for r in (old, new, back)],
                    "verdicts": [r["canary"] for r in (old, new, back)],
                }
            )
        save(output / "matrix.json", matrix)
        for row in matrix:
            name = row["fixture"]
            expected = [] if name == "clean" else [100032 if name == "independent" else 100031]
            require(
                row["rules"] == [expected, [] if name == "target" else expected, expected],
                "demo scope changed",
            )
        require(
            result["decision"] == "PASS"
            and result["resolved_benign_blocks"]
            == [next(row["index"] for row in reference["fixture_results"] if row["fixture_id"] == "target")]
            and result["rollback_health"] == "PASS",
            "demo comparison failed",
        )
        return [reference, candidate, rollback, *holdouts]
    finally:
        version = _load_policy(policy, original)
        save(output / "state.json", {"stage": "original_loaded", "active": version, "owner": output.name})


def pause_drill(output, name, **data):
    save(output / name, dict(pid=os.getpid(), **data))
    signal.pause()
    raise RuntimeError("unexpected drill resume")


def exercise(output, stage, drill=None):
    with (output / "worker.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if drill:
            policy = _mounted_policy_dir(stage)
            before = _fetch_docker_stats()["canary"]
            raw = policy.read_bytes() + CANDIDATE
            if drill == "staged":
                _stage_policy(policy, raw)
            else:
                _load_policy(policy, raw)
            stats = _fetch_docker_stats()["canary"]
            require(before["instance"] == stats["instance"], "canary replaced")
            require((before["policy_version"] == stats["policy_version"]) == (drill == "staged"),
                    "unexpected active policy")
            state = dict(stage=drill, previous=before["policy_version"],
                         active=stats["policy_version"], instance=stats["instance"],
                         staged=hashlib.sha256(raw).hexdigest(), owner=output.name)
            save(output / "state.json", state)
            pause_drill(output, "barrier.json", parent=os.getppid(), worker=os.getpid(), **state)
        _exercise(output, stage)


def _exercise(output, stage):
    policy = _mounted_policy_dir(stage)
    original = policy.read_bytes()
    before = _fetch_docker_stats()["canary"]
    try:
        _load_policy(policy, b"InvalidLabDirective\n")
    except subprocess.CalledProcessError:
        after = _fetch_docker_stats()["canary"]
        require(
            before["policy_version"] == after["policy_version"]
            and before["instance"] == after["instance"]
            and after["policy_reload_rejected"] == before["policy_reload_rejected"] + 1,
            "invalid reload changed policy",
        )
    else:
        raise RuntimeError("invalid policy accepted")
    finally:
        require(_load_policy(policy, original) == before["policy_version"], "restore failed")
    unreachable = subprocess.run(
        ["docker", "compose", "exec", "-T", "canary", "wget", "-T", "2", "-qO-", "http://app:8000/healthz"],
        capture_output=True,
        timeout=8,
    )
    require(unreachable.returncode == 1 and not unreachable.stdout, "unexpected primary connectivity")
    save(
        output / "isolation.json", {"invalid_reload_preserved_version": True, "canary_app_unreachable": True}
    )
    reference = replay(output, "reference", "boundary")
    require(reference["decision"] == "PASS", "boundary gate failed")
    strict = b'\nSecRule REQUEST_URI "@streq /api/v1/profile" "id:100020,phase:1,deny,status:403,nolog"\n'
    try:
        version = _load_policy(policy, original + strict)
        candidate = replay(output, "negative", "boundary", "--expected-canary-version", version)
    finally:
        version = _load_policy(policy, original)
    rollback = replay(output, "rollback", "boundary", "--expected-canary-version", version)
    comparison = compare_runs(reference, candidate, rollback)
    save(output / "comparison.json", comparison)
    require(
        comparison["reasons"] == ["canary_benign_block_budget_exceeded", "candidate_gate_failed"]
        and comparison["new_benign_blocks"]
        == [
            next(
                i
                for i, row in enumerate(reference["fixture_results"])
                if row["route"] == "profile" and row["label"] == "benign"
            )
        ]
        and candidate["reasons"] == ["delta_fpr_budget_exceeded:0.250000>0.000000"]
        and rollback["decision"] == "PASS",
        "negative control or rollback failed",
    )

    full = replay(output, "synthetic", "synthetic_v1")
    article = replay(output, "article", "article_review")
    review = review_article(output, article)
    for report in (full, article):
        manifest = json.loads((output / report["run_id"] / "manifest.json").read_text())
        source = "synthetic_v1" if report is full else "article_review"
        entries = json.loads((ROOT / f"corpora/{source}.json").read_text())["items"]
        expected = [
            row["trace_id"]
            for item, row in zip(entries, manifest["items"], strict=True)
            if item["note"] == "benign-33"
        ]
        actual = [
            row["trace_id"]
            for row in report["fixture_results"]
            if row["label"] == "benign" and row["canary"] == "block"
        ]
        rate = 1 / sum(e["label"] == "benign" for e in entries)
        require(
            report["reasons"] == [f"delta_fpr_budget_exceeded:{rate:.6f}>0.000000"],
            "unexpected release failure",
        )
        require(
            len(expected) == 1 and actual == expected and report["decision"] == "FAIL",
            "known false positive fixture changed, review the new gate evidence",
        )
    runs = [reference, candidate, rollback, full, article]
    matrix = replay(output, "field-matrix", "article_matrix")
    evidence = {}
    for group in ("original", "clean", "preserve"):
        rows = [row for row in matrix["fixture_results"] if "-" + group + "-" in row["fixture_id"]]
        hits = sum(932236 in row["canary_rules"] for row in rows)
        blocks = sum(row["canary"] == "block" for row in rows)
        require(
            len(rows) == 6 and blocks == hits == (0 if group == "clean" else 6), "field contrast mismatch"
        )
        evidence[group] = {"samples": len(rows), "hits": hits, "blocks": blocks}
    save(output / "field-matrix.json", evidence)
    crs = propose(article, {k: review["scope"][k] for k in SCOPE})
    save(output / "crs-plan.json", crs)
    require(
        crs["status"] == "HOLD" and "no_independent_field_protection_evidence" in crs["reasons"],
        "unexpected CRS proposal",
    )
    runs.append(matrix)
    runs.extend(verify_demo(output, policy, original))
    for workers in (1, 8):
        profile = replay(
            output, f"workers-{workers}", "boundary", "--repeat", "25", "--concurrency", str(workers)
        )
        require(profile["decision"] == "PASS", "load gate failed")
        for counters in profile["load_profile"]["node_stats_delta"].values():
            require(
                counters["enqueued"] == counters["sent_ok"] == profile["counts"]["expected_total"],
                "node delivery counters disagree",
            )
        calls = profile["collection"]["calls"]
        require(calls["precheck"] + calls["first_read"] <= 4, "collector request budget")
        runs.append(profile)
    summary = {
        "demo": "PASS",
        "automatic_crs_exception": crs["status"],
        "acceptance": "PASS",
        "release_gate": full["decision"],
        "release_reasons": full["reasons"],
        "article_review": review["status"],
        "rollback_mismatches": comparison["rollback_verdict_mismatches"],
        "paired": sum(r["counts"]["paired_valid"] for r in runs),
        "drops": sum(r["counts"]["telemetry_drops"] for r in runs),
        "runs": {r["run_id"]: r["decision"] for r in runs},
    }
    raw_logs = subprocess.check_output(["docker", "compose", "logs", "--no-color"], timeout=20)
    for marker in (b"RG-DEMO-REVIEW", b"RG-DEMO-PROTECT", b"InvalidLabDirective", b"benign-33"):
        require(marker not in raw_logs, "sensitive marker in service logs")
        require(
            all(
                marker not in path.read_bytes()
                for path in output.glob("*/**/*.json")
                if path.parent.name.startswith(output.name + "-")
            ),
            "sensitive marker in evidence",
        )
    save(output / "summary.json", summary)
    print(json.dumps(summary, indent=2))


def lock_lab(output):
    lock = (output / "owner.lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return lock


def recover(project, *, pause=False):
    require(re.fullmatch("rulegate-accept-[0-9a-f]{12}", project), "invalid project")
    output = ROOT / "reports" / project
    require(output.resolve() == output and (output / "owner.json").is_file(), "missing ownership")
    with lock_lab(output), (output / "worker.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = json.loads((output / "owner.json").read_text())
        require(record["project"] == project, "owner mismatch")
        stage = output / record["stage"]
        require(
            stage.resolve() == stage and stage.parent == output and stage.name.startswith("tmp"),
            "stage mismatch",
        )
        receipt = output / "cleanup.json"
        if receipt.exists():
            completed = json.loads(receipt.read_text())
            require(completed.get("owner") == project and completed.get("removed") is True, "invalid cleanup")
            verify_empty(project)
            require(not stage.exists(), "stage still present")
            return 0
        if pause:
            require(record.get("drill") and (output / "barrier.json").is_file(), "not a recovery drill")
        os.environ.update(
            COMPOSE_PROJECT_NAME=project,
            COMPOSE_FILE=str(ROOT / "compose.yaml"),
            RULEGATE_CANARY_POLICY_DIR=str(stage),
            RULEGATE_EDGE_PORT="0",
            RULEGATE_CONTROL_PORT="0",
        )
        if (output / "images.json").exists():
            services = {}
            pin(ROOT, services)
            require(
                services and {"services": services} == json.loads((output / "images.json").read_text()),
                "image registry mismatch",
            )
            os.environ["COMPOSE_FILE"] += os.pathsep + str(output / "images.json")
        cleanup(output, None, pause=pause)
        return 0


def container_ids():
    return sorted(subprocess.check_output(["docker", "compose", "ps", "--all", "-q"], text=True).split())


def verify_resources(output, stage, record):
    project = output.name
    ids = container_ids()
    require(record["project"] == project, "owner mismatch")
    if record["containers"] is not None:
        require(set(ids) <= set(record["containers"]), "project membership changed")
    if ids:
        containers = json.loads(subprocess.check_output(["docker", "inspect", *ids]))
        seen = set()
        for info in containers:
            labels = info["Config"]["Labels"]
            service = labels.get("com.docker.compose.service")
            require(service in {"baseline", "canary", "app", "sink", "edge", "control"}
                    and service not in seen, "unexpected service")
            seen.add(service)
            require(
                labels["com.docker.compose.project"] == project
                and Path(labels["com.docker.compose.project.working_dir"]).resolve() == ROOT,
                "project mismatch",
            )
            if labels["com.docker.compose.service"] == "canary":
                require(
                    any(
                        m["Destination"] == "/policy" and not m["RW"] and Path(m["Source"]).resolve() == stage
                        for m in info["Mounts"]
                    ),
                    "mount mismatch",
                )
            if labels["com.docker.compose.service"] == "control":
                require(
                    any(
                        m.get("Name") == project + "_events" and m["Destination"] == "/data"
                        for m in info["Mounts"]
                    ),
                    "volume mismatch",
                )
    for kind, allowed in (("network", {"primary", "telemetry", "edge", "shadow"}), ("volume", {"events"})):
        names = subprocess.check_output(
            [
                "docker",
                kind,
                "ls",
                "--filter",
                "label=com.docker.compose.project=" + project,
                "--format",
                "{{.Name}}",
            ],
            text=True,
        ).split()
        require(set(names) <= {project + "_" + name for name in allowed}, "unexpected resource")


def verify_empty(project):
    for resource in ("container", "network", "volume"):
        remaining = subprocess.check_output(
            [
                "docker",
                resource,
                "ls",
                "-aq" if resource == "container" else "-q",
                "--filter",
                "label=com.docker.compose.project=" + project,
            ]
        )
        require(not remaining.strip(), "project cleanup incomplete")


def cleanup(output, worker, *, pause=False):
    project = output.name
    record = json.loads((output / "owner.json").read_text())
    stage = output / record["stage"]
    require(
        stage.resolve() == stage and stage.parent == output and stage.name.startswith("tmp"), "invalid stage"
    )
    verify_resources(output, stage, record)
    if stage.exists():
        require(all(child.name in {"policy.conf", ".trial.lock"} and not child.is_symlink()
                    and child.is_file() for child in stage.iterdir()), "unexpected stage contents")
    save(output / "lifecycle.json", {"phase": "removing", "owner": project})
    subprocess.run(
        ["docker", "compose", "down", "--volumes", "--rmi", "local", "--timeout", "16"], check=True
    )
    verify_empty(project)
    if pause:
        pause_drill(output, "after-down.json", owner=project)
    (stage / "policy.conf").unlink(missing_ok=True)
    (stage / ".trial.lock").unlink(missing_ok=True)
    if stage.exists():
        stage.rmdir()
    save(output / "lifecycle.json", {"phase": "removed", "owner": project})
    save(
        output / "cleanup.json",
        {"removed": True, "owner": project, "worker_exit": worker.exitcode if worker else None},
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--release", action="store_true", help="Run only the full release gate and return its exit code"
    )
    mode.add_argument("--pr-base", help="Run the policy-only comparison against a local base commit")
    mode.add_argument(
        "--crash-drill", action="store_true", help="Kill the lab worker after loading the demo candidate"
    )
    mode.add_argument(
        "--orphan-drill", nargs="?", const="loaded", choices=("loaded", "staged", "startup"),
        help="Internal synchronized phase for recovery_drill.py"
    )
    mode.add_argument("--recover", metavar="PROJECT", help="Remove a verified orphan acceptance project")
    parser.add_argument("--pause-after-down", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.recover:
        return recover(args.recover, pause=args.pause_after_down)
    project = "rulegate-accept-" + uuid.uuid4().hex[:12]
    output = ROOT / "reports" / project
    output.mkdir(parents=True)
    print(f"Reports: {output}", flush=True)
    worker = None
    with lock_lab(output):
        stage = Path(tempfile.mkdtemp(dir=output)).resolve()
        owner = dict(project=project, stage=stage.name, containers=None, drill=args.orphan_drill)
        save(output / "owner.json", owner)
        save(output / "lifecycle.json", {"phase": "starting", "owner": project})
        stage.chmod(0o755)
        (stage / "policy.conf").write_bytes((ROOT / "policies/canary/policy.conf").read_bytes())
        os.environ.update(
            COMPOSE_PROJECT_NAME=project,
            COMPOSE_FILE=str(ROOT / "compose.yaml"),
            RULEGATE_CANARY_POLICY_DIR=str(stage),
            RULEGATE_EDGE_PORT="0",
            RULEGATE_CONTROL_PORT="0",
        )
        services = {}
        build = pin(ROOT, services)
        if services:
            save(output / "images.json", dict(services=services))
            os.environ["COMPOSE_FILE"] += os.pathsep + str(output / "images.json")
        compose = ["docker", "compose"]
        config = json.loads(subprocess.check_output([*compose, "config", "--format", "json"]))
        require(
            config["name"] == project and config["volumes"]["events"]["name"] == project + "_events",
            "unexpected Compose project or volume",
        )
        try:
            subprocess.run([*compose, "up", build, "--wait", "--wait-timeout", "90"], check=True)
            if args.orphan_drill == "startup":
                verify_resources(output, stage, owner)
                pause_drill(output, "barrier.json", stage="startup", parent=os.getpid(), owner=project)
            owner["containers"] = container_ids()
            save(output / "owner.json", owner)
            verify_resources(output, stage, owner)
            save(output / "lifecycle.json", {"phase": "running", "owner": project})
            if args.release:
                _mounted_policy_dir(stage)
                return replay(output, "release", "synthetic_v1")["exit_code"]
            if args.pr_base:
                from pr_policy_check import check

                return check(args.pr_base, stage, output)
            worker = multiprocessing.get_context("spawn").Process(
                target=exercise, args=(output, stage, args.orphan_drill)
            )
            if args.crash_drill:
                os.environ["RULEGATE_DRILL_PID"] = str(os.getpid())
            worker.start()
            killed = False
            try:
                while worker.is_alive():
                    worker.join(0.05 if args.crash_drill else 1)
                    state = output / "state.json"
                    if (
                        args.crash_drill
                        and not killed
                        and state.exists()
                        and json.loads(state.read_text())["stage"] == "demo-candidate"
                    ):
                        worker.kill()
                        killed = True
                if args.crash_drill:
                    require(killed and worker.exitcode == -signal.SIGKILL, "missed crash drill")
                else:
                    require(worker.exitcode == 0, "acceptance worker failed")
            finally:
                if worker.is_alive():
                    worker.terminate()
                    worker.join(5)
        finally:
            previous = sys.exc_info()[0]
            try:
                cleanup(output, worker)
            except Exception as failure:
                save(
                    output / "cleanup-error.json",
                    {"primary": previous.__name__ if previous else None, "cleanup": type(failure).__name__},
                )
                raise


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError, TypeError) as exc:
        print("INCONCLUSIVE", type(exc).__name__, file=sys.stderr)
        raise SystemExit(2)
