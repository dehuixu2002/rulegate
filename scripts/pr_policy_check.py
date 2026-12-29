"""Revalidate a PR's staged canary policy in a disposable Compose lab."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from gate_cli import ROOT, _is_loopback_url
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
    sources = [Path(m["Source"]).resolve() for m in mounts
               if m["Destination"] == "/policy" and m["Type"] == "bind" and not m["RW"]]
    if sources != [stage]:
        raise ValueError("the running canary must mount the staged directory read-only")
    return policy


def _lab_url(service: str, container_port: str) -> str:
    address = _capture("docker", "compose", "port", service, container_port).decode().strip()
    url = f"http://{address}"
    if "\n" in address or not _is_loopback_url(url):
        raise ValueError(f"{service} must publish one loopback port")
    return url


def _load_policy(policy: Path, content: bytes) -> str:
    with tempfile.TemporaryDirectory(dir=policy.parent) as temp:
        replacement = Path(temp) / policy.name
        replacement.write_bytes(content)
        replacement.chmod(0o644)
        replacement.replace(policy)
    version = _capture(
        "docker", "compose", "exec", "-T", "canary", "wget", "-qO-", "--post-data=",
        "http://127.0.0.1:9090/_/reload",
    ).decode().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", version):
        raise ValueError("canary reload did not return a policy digest")
    return version


def _replay(output: Path, name: str, corpus: Path, edge: str, control: str, version: str) -> dict:
    run_id = f"{output.name}-{name}"
    command = [sys.executable, str(ROOT / "scripts/gate_cli.py"), "run", "--corpus", str(corpus),
               "--run-id", run_id, "--out", str(output), "--edge", edge, "--control", control,
               "--expected-canary-version", version, "--docker-stats"]
    proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=45)
    path = output / run_id / "report.json"
    if proc.returncode not in (0, 1, 2) or not path.is_file():
        print(proc.stderr, file=sys.stderr)
        raise ValueError(f"{name} replay did not produce a gate report")
    report = json.loads(path.read_text())
    counts = report["counts"]
    reasons = ", ".join(report["reasons"])
    print(f"{name}: {report['decision']}, paired {counts['paired_valid']}/{counts['expected_total']}, {reasons}")
    return report


def check(base: str, stage: Path, output_root: Path) -> int:
    base_commit = _capture("git", "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").decode().strip()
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
    inputs = {"base_commit": base_commit, "corpus_source": "base" if base_has_corpus else "checkout_bootstrap",
              "changed_canary_policy": reference_bytes != candidate_bytes}
    (output / "inputs.json").write_text(json.dumps(inputs, indent=2) + "\n")
    print(f"PR gate artifacts: {output}")
    print(f"Boundary corpus source: {inputs['corpus_source']}")

    with tempfile.TemporaryDirectory() as temp:
        corpus = Path(temp) / "boundary.json"
        corpus.write_bytes(corpus_bytes)
        try:
            reference_version = _load_policy(policy, reference_bytes)
            reference = _replay(output, "reference", corpus, edge, control, reference_version)
            candidate_version = _load_policy(policy, candidate_bytes)
            candidate = _replay(output, "candidate", corpus, edge, control, candidate_version)
            rollback = None
            if inputs["changed_canary_policy"]:
                restored = _load_policy(policy, reference_bytes)
                rollback = _replay(output, "rollback", corpus, edge, control, restored)
            result = compare_runs(reference, candidate, rollback, max_new_benign_blocks=0)
        finally:
            _load_policy(policy, candidate_bytes)
    report = json.dumps(result, indent=2)
    (output / "comparison.json").write_text(report + "\n")
    print(report)
    return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[result["decision"]]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Locally available PR base commit")
    parser.add_argument("--policy-dir", required=True, type=Path, help="Directory mounted into the lab canary")
    parser.add_argument("--out", type=Path, default=ROOT / "reports" / "pr-policy")
    args = parser.parse_args()
    try:
        return check(args.base, args.policy_dir, args.out)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"PR policy check could not complete: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
