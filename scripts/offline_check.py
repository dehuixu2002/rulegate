"""Verify a completed acceptance directory without access to a running lab."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def call(code, *args):
    result = subprocess.run(
        [sys.executable, "scripts/gate_cli.py", *args], cwd=ROOT, capture_output=True, timeout=20
    )
    if result.returncode != code:
        raise ValueError(f"{args[0]} expected {code}, got {result.returncode}")
    return result.stdout


def main(folder):
    if not json.loads((folder / "cleanup.json").read_text())["removed"]:
        raise ValueError("cleanup incomplete")
    runs = json.loads((folder / "summary.json").read_text())["runs"]

    def report(name):
        return Path(temp) / (folder.name + "-" + name) / "report.json"

    with tempfile.TemporaryDirectory() as temp:
        for name, decision in runs.items():
            run = folder / name
            out = Path(temp) / name
            call(
                {"PASS": 0, "FAIL": 1}[decision],
                "evaluate",
                "--manifest",
                run / "manifest.json",
                "--observations",
                run / "observations.json",
                "--out",
                out,
            )
            if json.loads((out / "report.json").read_text()) != json.loads((run / "report.json").read_text()):
                raise ValueError("offline result changed")
        scope = folder / "scope.json"
        call(0, "review", "--report", report("article"), "--scope", scope)
        call(1, "propose", "--report", report("article"), "--scope", scope)
        plan = call(0, "propose", "--report", report("demo-reference"))
        if json.loads(plan) != json.loads((folder / "plan.json").read_text()):
            raise ValueError("non-deterministic plan")
        for prefix, trial, code in [("demo-", "candidate", 0), ("", "negative", 1)]:
            call(
                code,
                "revalidate",
                "--reference",
                report(prefix + "reference"),
                "--candidate",
                report(prefix + trial),
                "--rollback",
                report(prefix + "rollback"),
            )
        run = report("synthetic").parent
        call(
            2,
            "evaluate",
            "--manifest",
            run / "manifest.json",
            "--observations",
            run / "observations.json",
            "--max-delta-fpr",
            "nan",
        )
        original = hashlib.sha256((run / "report.json").read_bytes()).digest()
        call(
            2,
            "run",
            "--run-id",
            run.name,
            "--out",
            temp,
            "--corpus",
            "corpora/synthetic_v1.json",
            "--edge",
            "http://127.0.0.1:1",
            "--control",
            "http://127.0.0.1:1",
            "--docker-stats",
        )
        if hashlib.sha256((run / "report.json").read_bytes()).digest() != original:
            raise ValueError("existing report overwritten")
    print(
        f"{len(runs)} offline reports matched, review, plans, comparisons, invalid budget and duplicate run verified"
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
