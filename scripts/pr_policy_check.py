"""Revalidate a PR's staged canary policy in a disposable Compose lab."""

from __future__ import annotations

import argparse
import fcntl
import json
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from gate_cli import ROOT, _is_loopback_url, verified_file
from revalidation import compare_runs

BASELINE = "policies/baseline/policy.conf"
CANARY = "policies/canary/policy.conf"
BOUNDARY = "corpora/boundary.json"


def _capture(*args: str) -> bytes:
    return subprocess.check_output(args, cwd=ROOT, timeout=45)


def _git_file(commit: str, path: str) -> bytes:
    return _capture("git", "show", f"{commit}:{path}")


def _mounted_policy_dir(stage: Path) -> Path:
    protected = {(ROOT / name).parent.resolve() for name in (BASELINE, CANARY)}
    policy = stage / "policy.conf"
    if stage in protected or not policy.is_file() or policy.is_symlink():
        raise ValueError("provide a separate, staged canary policy directory")
    container = _capture("docker", "compose", "ps", "-q", "canary").decode().strip()
    if not container or "\n" in container:
        raise ValueError("provide a lab with one running canary")
    mounts = json.loads(_capture("docker", "inspect", "--format", "{{json .Mounts}}", container))
    sources = [
        Path(m["Source"]).resolve()
        for m in mounts
        if m["Destination"] == "/policy" and m["Type"] == "bind" and not m["RW"]
    ]
    if sources != [stage]:
        raise ValueError("the running canary must mount the staged directory read-only")
    return policy


def _lab_url(service: str, container_port: str) -> str:
    address = _capture("docker", "compose", "port", service, container_port).decode().strip()
    url = f"http://{address}"
    if "\n" in address or not _is_loopback_url(url):
        raise ValueError(f"{service} must publish one loopback port")
    return url


def _stage_policy(policy: Path, content: bytes) -> None:
    with tempfile.TemporaryDirectory(dir=policy.parent) as temp:
        replacement = Path(temp) / policy.name
        replacement.write_bytes(content)
        replacement.chmod(0o644)
        replacement.replace(policy)


def _load_policy(policy: Path, content: bytes) -> str:
    _stage_policy(policy, content)
    version = (
        _capture(
            "docker",
            "compose",
            "exec",
            "-T",
            "canary",
            "wget",
            "-qO-",
            "--post-data=",
            "http://127.0.0.1:9090/_/reload",
        )
        .decode()
        .strip()
    )
    if not re.fullmatch(r"[0-9a-f]{64}", version):
        raise ValueError("canary reload did not return a policy digest")
    return version


def _replay(output: Path, name: str, corpus: Path, edge: str, control: str, version: str) -> dict:
    run_id = f"{output.name}-{name}"
    command = [
        sys.executable,
        str(ROOT / "scripts/gate_cli.py"),
        "run",
        "--corpus",
        str(corpus),
        "--run-id",
        run_id,
        "--out",
        str(output),
        "--edge",
        edge,
        "--control",
        control,
        "--expected-canary-version",
        version,
        "--docker-stats",
    ]
    proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=45)
    path = output / run_id / "report.json"
    if proc.returncode not in (0, 1, 2) or not path.is_file():
        print(proc.stderr, file=sys.stderr)
        raise ValueError(f"{name} replay did not produce a gate report")
    report = verified_file(path)
    if proc.returncode != report["exit_code"]:
        raise ValueError("gate exit mismatch")
    counts = report["counts"]
    reasons = ", ".join(report["reasons"])
    print(
        f"{name}: {report['decision']}, paired {counts['paired_valid']}/{counts['expected_total']}, {reasons}"
    )
    return report


def check(base: str, stage: Path, output_root: Path) -> int:
    base_commit = (
        _capture("git", "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").decode().strip()
    )
    baseline = _git_file(base_commit, BASELINE)
    if (ROOT / BASELINE).read_bytes() != baseline:
        raise ValueError("baseline policy differs from the base commit and requires a separate review")
    policy = _mounted_policy_dir(stage.resolve())
    if _capture("docker", "compose", "exec", "-T", "baseline", "cat", "/policy/policy.conf") != baseline:
        raise ValueError("the lab is not reading the base commit's baseline policy")
    reference_bytes = _git_file(base_commit, CANARY)
    candidate_bytes = policy.read_bytes()
    edge, control = _lab_url("edge", "10000"), _lab_url("control", "8000")
    base_has_corpus = bool(_capture("git", "ls-tree", base_commit, "--", BOUNDARY).strip())
    corpus_bytes = _git_file(base_commit, BOUNDARY) if base_has_corpus else (ROOT / BOUNDARY).read_bytes()
    output = output_root.resolve() / f"pr-{uuid.uuid4().hex[:12]}"
    output.mkdir(parents=True, exist_ok=False)
    inputs = {
        "base_commit": base_commit,
        "corpus_source": "base" if base_has_corpus else "checkout_bootstrap",
        "changed_canary_policy": reference_bytes != candidate_bytes,
    }
    (output / "inputs.json").write_text(json.dumps(inputs, indent=2) + "\n")
    print(f"PR gate artifacts: {output}")
    print(f"Boundary corpus source: {inputs['corpus_source']}")

    print("Policy-only comparison on checkout runtime. Cross-version compatibility is unverified.")
    suites = {"boundary": corpus_bytes}
    full = "corpora/synthetic_v1.json"
    for name, path in (("boundary", BOUNDARY), ("full", full)):
        checkout = (ROOT / path).read_bytes()
        if name == "full":
            if _capture("git", "ls-tree", base_commit, "--", path).strip():
                suites[name] = _git_file(base_commit, path)
            else:
                print("Bootstrap only. Base lacks the full corpus.")
                suites[name] = checkout
        if suites[name] != checkout:
            suites[name + "-checkout"] = checkout

    with (policy.parent / ".trial.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        active = candidate_bytes

        def switch(raw):
            nonlocal active
            if policy.is_symlink() or policy.read_bytes() != active:
                raise ValueError("staged policy changed externally")
            active = raw
            return _load_policy(policy, raw)

        for name, data in suites.items():
            corpus = output / (name + ".json")
            corpus.write_bytes(data)
            try:
                reference_version = switch(reference_bytes)
                reference = _replay(output, name + "-reference", corpus, edge, control, reference_version)
                version = switch(candidate_bytes)
                candidate = _replay(output, name + "-candidate", corpus, edge, control, version)
                rollback = None
                if inputs["changed_canary_policy"]:
                    restored = switch(reference_bytes)
                    rollback = _replay(output, name + "-rollback", corpus, edge, control, restored)
                result = compare_runs(reference, candidate, rollback)
            finally:
                switch(candidate_bytes)
            (output / (name + "-comparison.json")).write_text(json.dumps(result, indent=2))
            if name.startswith("full"):
                known = [
                    i for i, item in enumerate(json.loads(data)["items"]) if item.get("note") == "benign-33"
                ]

                def expected_failure(report):
                    blocked = [
                        r["index"]
                        for r in report["fixture_results"]
                        if r["label"] == "benign" and r["canary"] == "block"
                    ]
                    rate = 1 / sum(r["label"] == "benign" for r in report["fixture_results"])
                    return (
                        len(known) == 1
                        and known == blocked
                        and report["decision"] == "FAIL"
                        and report["reasons"] == [f"delta_fpr_budget_exceeded:{rate:.6f}>0.000000"]
                    )

                if reference["decision"] != "PASS" and not expected_failure(reference):
                    return 2
                if (
                    result["decision"] == "FAIL"
                    and result["reasons"] == ["candidate_gate_failed"]
                    and expected_failure(reference)
                    and expected_failure(candidate)
                    and not result["canary_changes"]
                ):
                    print("Unchanged known fixture. Release gate remains FAIL.")
                    continue
            elif reference["decision"] != "PASS":
                return 2
            if result["decision"] != "PASS":
                return 1 if result["decision"] == "FAIL" else 2
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Locally available PR base commit")
    parser.add_argument(
        "--policy-dir", required=True, type=Path, help="Directory mounted into the lab canary"
    )
    parser.add_argument("--out", type=Path, default=ROOT / "reports" / "pr-policy")
    args = parser.parse_args()
    try:
        return check(args.base, args.policy_dir, args.out)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"PR policy check could not complete: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
