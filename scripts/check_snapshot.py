"""Exercise strict and diagnostic consumers against a disposable snapshot copy."""

import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile

from gate_cli import GateBudget, _evaluate_replay, verified_file
from offline_check import call


def check(source):
    report = verified_file(source / "report.json")
    manifest = json.loads((source / "manifest.json").read_bytes())
    observations = json.loads((source / "observations.json").read_bytes())
    budget = GateBudget(**manifest["replay_budget"])
    if report["decision"] != "PASS":
        raise ValueError("expected a healthy candidate")
    tid = next(iter(observations))
    mutations = [
        lambda m, o: m["collection"].pop("revision"),
        lambda m, o: m["collection"].pop("instances"),
        lambda m, o: m["collection"]["calls"].clear(),
        lambda m, o: o[tid].update(conflicts=[]),
        lambda m, o: o[tid]["events"]["baseline"].update(rule_ids=[]),
        lambda m, o: m["replay_evidence"]["node_stats_delta"]["canary"].update(attempts=0),
        lambda m, o: m.pop("modules"),
        lambda m, o: m["workload"].update(repeat=88),
        lambda m, o: o[tid].update(unexpected="sentinel"),
        lambda m, o: m["replay_evidence"].update(timed_out_traces=["absent"]),
        lambda m, o: o[tid].update(delta_us=True),
        lambda m, o: m.update(artifact_digest="f" * 64),
    ]
    for i, mutate in enumerate(mutations):
        m, o = copy.deepcopy((manifest, observations))
        mutate(m, o)
        try:
            result = _evaluate_replay(m, o, budget)
        except (ValueError, KeyError):
            continue
        if result["decision"] == "PASS":
            raise ValueError(f"mutation {i} accepted")
    bad = copy.deepcopy(observations)
    for ev in bad[tid]["events"].values():
        ev["build_sha256"] = "0" * 64
    counts = _evaluate_replay(manifest, bad, budget)["counts"]
    if counts["unknown"] != 1 or counts["invalid_pairs"] != 1:
        raise ValueError("double counted")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        folder = root / "snapshot"
        shutil.copytree(source, folder)
        for member in ("manifest.json", "observations.json", "report.json", "report.md", "complete.json"):
            f = folder / member
            f.rename(root / member)
            call(2, "propose", "--report", folder / "report.json")
            f.symlink_to(root / member)
            call(2, "propose", "--report", folder / "report.json")
            f.unlink()
            (root / member).rename(f)
        out = root / "analysis"
        call(
            0,
            "evaluate",
            "--manifest",
            folder / "manifest.json",
            "--observations",
            folder / "observations.json",
            "--max-delta-fpr",
            "0.25",
            "--out",
            out,
        )
        analysis = verified_file(out / "report.json")
        if not analysis["diagnostic"] or analysis["original_decision"] != "PASS":
            raise ValueError("unmarked override")
        call(1, "propose", "--report", out / "report.json")
        call(
            2,
            "evaluate",
            "--manifest",
            folder / "manifest.json",
            "--observations",
            folder / "observations.json",
            "--out",
            out,
        )
    print(
        "12 mutations rejected, invalid trace counted once, 5 missing files and 5 symlinks rejected, override diagnostic only"
    )


if __name__ == "__main__":
    check(Path(sys.argv[1]))
