"""Run a disposable local acceptance lab and retain redacted gate reports."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

from gate_cli import ROOT
from pr_policy_check import _lab_url, _load_policy, _mounted_policy_dir
from review import check_scope
from revalidation import compare_runs


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def replay(output, name, corpus, *options):
    run_id = f"{output.name}-{name}"
    cmd = [sys.executable, "scripts/gate_cli.py", "run", "--run-id", run_id,
           "--corpus", f"corpora/{corpus}.json", "--out", str(output),
           "--edge", _lab_url("edge", "10000"), "--control", _lab_url("control", "8000"),
           "--docker-stats", *options]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, timeout=90)
    folder = output / run_id
    report = json.loads((folder / "report.json").read_text())
    counts = report["counts"]
    total = counts["expected_total"]
    print(f"{name}: {report['decision']} ({counts['paired_valid']}/{total}) {report['reasons']}", flush=True)
    require(proc.returncode == report["exit_code"] and report["decision"] in ("PASS", "FAIL"),
            f"{name} evidence incomplete")
    require(report["client_outcomes"]["http_statuses"] == {"200": total}, f"{name} primary HTTP failure")
    require(counts["paired_valid"] == total and counts["telemetry_drops"] == 0, f"{name} delivery failure")
    require(report["metrics"]["attack"]["canary_fn"] == 0, f"{name} lost a protected fixture")
    return report


def review_article(output, report):
    manifest = json.loads((output / report["run_id"] / "manifest.json").read_text())
    traces = {item["note"]: item["trace_id"] for item in manifest["items"]}
    corpus = json.loads((ROOT / "corpora/article_review.json").read_text())
    cases = {entry["note"]: entry for entry in corpus["items"]}
    control = cases["field-control"]
    protected = cases["preserve-932236"]
    require(all(entry["path"] == "/api/v1/articles" and entry["method"] == "POST"
                for entry in cases.values()), "article fixture scope changed")
    require({k: v for k, v in control.items() if k not in ("body", "label", "note")} ==
            {k: v for k, v in protected.items() if k not in ("body", "label", "note")},
            "article request metadata differs")
    clean = json.loads(control["body"])
    marker = json.loads(protected["body"])
    require(clean.pop("body") != marker.pop("body") and clean == marker, "expected a body-only contrast")
    results = {row["trace_id"]: row["canary"] for row in report["fixture_results"]}
    require(results[traces["field-control"]] == "allow", "article negative control blocked")
    scope = {
        "run_id": report["run_id"], "method": "POST", "path": "/api/v1/articles",
        "json_field": "body", "rule_id": 932236,
        "policy_versions": {key: values[0] for key, values in report["policy_versions"]["observed"].items()},
        "false_positive_trace_id": traces["benign-33"],
        "protected_field_trace_ids": [traces["preserve-932236"]],
    }
    review = check_scope(scope, report)
    save(output / "scope.json", scope)
    save(output / "review.json", review)
    require(review["status"] == "REVIEWABLE", "article rule evidence unavailable")
    return review


def exercise(output, stage):
    policy = _mounted_policy_dir(stage)
    original = policy.read_bytes()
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
    require(comparison["reasons"] == ["canary_benign_block_budget_exceeded", "candidate_gate_failed"]
            and len(comparison["new_benign_blocks"]) == 1 and rollback["decision"] == "PASS",
            "negative control or rollback failed")

    full = replay(output, "synthetic", "synthetic_v1")
    article = replay(output, "article", "article_review")
    review = review_article(output, article)
    for report in (full, article):
        manifest = json.loads((output / report["run_id"] / "manifest.json").read_text())
        expected = [item["trace_id"] for item in manifest["items"] if item["note"] == "benign-33"]
        actual = [row["trace_id"] for row in report["fixture_results"]
                  if row["label"] == "benign" and row["canary"] == "block"]
        require(len(expected) == 1 and actual == expected and report["decision"] == "FAIL",
                "known false positive fixture changed, review the new gate evidence")
    runs = [reference, candidate, rollback, full, article]
    for workers in (1, 8):
        profile = replay(output, f"workers-{workers}", "boundary", "--repeat", "25", "--concurrency", str(workers))
        require(profile["decision"] == "PASS", "load gate failed")
        for counters in profile["load_profile"]["node_stats_delta"].values():
            require(counters["enqueued"] == counters["sent_ok"] == profile["counts"]["expected_total"],
                    "node delivery counters disagree")
        runs.append(profile)
    summary = {
        "acceptance": "PASS", "release_gate": full["decision"], "release_reasons": full["reasons"],
        "article_review": review["status"], "rollback_mismatches": comparison["rollback_verdict_mismatches"],
        "paired": sum(r["counts"]["paired_valid"] for r in runs),
        "drops": sum(r["counts"]["telemetry_drops"] for r in runs),
        "runs": {r["run_id"]: r["decision"] for r in runs},
    }
    save(output / "summary.json", summary)
    print(json.dumps(summary, indent=2))


def main():
    project = "rulegate-accept-" + uuid.uuid4().hex[:12]
    output = ROOT / "reports" / project
    output.mkdir(parents=True)
    print(f"Reports: {output}", flush=True)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        stage = Path(temp).resolve()
        stage.chmod(0o755)
        (stage / "policy.conf").write_bytes((ROOT / "policies/canary/policy.conf").read_bytes())
        os.environ.update(COMPOSE_PROJECT_NAME=project, COMPOSE_FILE=str(ROOT / "compose.yaml"),
                          RULEGATE_CANARY_POLICY_DIR=str(stage), RULEGATE_EDGE_PORT="0", RULEGATE_CONTROL_PORT="0")
        compose = ["docker", "compose"]
        config = json.loads(subprocess.check_output([*compose, "config", "--format", "json"]))
        require(config["name"] == project and config["volumes"]["events"]["name"] == project + "_events",
                "unexpected Compose project or volume")
        try:
            subprocess.run([*compose, "up", "--build", "--wait", "--wait-timeout", "90"], check=True)
            exercise(output, stage)
        finally:
            subprocess.run([*compose, "down", "--volumes", "--rmi", "local", "--timeout", "3"], check=True)


if __name__ == "__main__":
    main()
