"""Kill only a newly launched isolated lab process group at a verified barrier."""

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "scripts/acceptance.py"]


def resources(project):
    return {
        kind: len(
            subprocess.check_output(
                [
                    "docker",
                    kind,
                    "ls",
                    "-aq" if kind == "container" else "-q",
                    "--filter",
                    "label=com.docker.compose.project=" + project,
                ]
            ).split()
        )
        for kind in ("container", "network", "volume")
    }


def wait_barrier(proc, path):
    deadline = time.monotonic() + 200
    while not path.exists():
        if proc.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError("lab did not reach barrier")
        time.sleep(0.1)
    return json.loads(path.read_text())


def interrupt_recovery(directory):
    proc = subprocess.Popen(
        [*CLI, "--recover", directory.name, "--pause-after-down"], cwd=ROOT, start_new_session=True
    )
    try:
        info = wait_barrier(proc, directory / "after-down.json")
        if info != {"pid": proc.pid, "owner": directory.name} or any(resources(directory.name).values()):
            raise RuntimeError("unexpected recovery barrier")
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(5)
    if proc.returncode != -signal.SIGKILL:
        raise RuntimeError("recovery was not interrupted")
    return proc.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--together", action="store_true", help="Kill both lab processes at the barrier")
    parser.add_argument("--partial", action="store_true", help="Remove one owned container before recovery")
    parser.add_argument("--phase", choices=("startup", "staged", "loaded"), default="loaded")
    parser.add_argument("--interrupt-recovery", action="store_true")
    args = parser.parse_args()
    if args.partial and args.phase == "startup":
        parser.error("container identities are not yet recorded at startup")
    parent = subprocess.Popen(
        [*CLI, "--orphan-drill", args.phase], cwd=ROOT, stdout=subprocess.PIPE,
        text=True, start_new_session=True
    )
    line = parent.stdout.readline().strip()
    if not line.startswith("Reports: "):
        raise RuntimeError("lab unavailable")
    directory = Path(line[9:])
    project = directory.name
    if directory.parent != ROOT / "reports" or directory.resolve() != directory:
        raise RuntimeError("unexpected output directory")
    print(directory, flush=True)

    def recover():
        return subprocess.run([*CLI, "--recover", project], cwd=ROOT, timeout=70).returncode

    data = {"phase": args.phase}
    try:
        info = wait_barrier(parent, directory / "barrier.json")
        worker = info.get("worker")
        if (
            info["parent"] != parent.pid or info["stage"] != args.phase or info["owner"] != project
            or parent.poll() is not None or os.getpgid(parent.pid) != parent.pid
            or (worker is None) != (args.phase == "startup")
            or (worker is not None and os.getpgid(worker) != parent.pid)
        ):
            raise RuntimeError("unverified lab")
        owner = json.loads((directory / "owner.json").read_text())
        if (owner["containers"] is None) != (args.phase == "startup") or owner["project"] != project:
            raise RuntimeError("unexpected ownership phase")
        data["before"] = resources(project)
        if data["before"] != {"container": 6, "network": 4, "volume": 1}:
            raise RuntimeError("incomplete lab")
        if args.together or worker is None:
            os.killpg(parent.pid, signal.SIGKILL)
            data["parent"] = parent.wait(5)
        else:
            parent.kill()
            data["parent"] = parent.wait(5)
            try:
                data["live_worker"] = recover()
                if data["live_worker"] != 2 or resources(project) != data["before"]:
                    raise RuntimeError("worker exclusion failed")
            finally:
                if os.getpgid(worker) == parent.pid:
                    os.kill(worker, signal.SIGKILL)
        if args.partial:
            containers = json.loads(subprocess.check_output(["docker", "inspect", *owner["containers"]]))
            edge = next(c for c in containers if c["Config"]["Labels"]["com.docker.compose.service"] == "edge")
            if edge["Config"]["Labels"]["com.docker.compose.project"] != project:
                raise RuntimeError("foreign edge")
            subprocess.run(["docker", "rm", "-f", edge["Id"]], check=True)
            data["partial"] = resources(project)
        if args.interrupt_recovery:
            data["interrupted"] = interrupt_recovery(directory)
            if not (directory / owner["stage"] / "policy.conf").is_file():
                raise RuntimeError("missed staged file window")
    finally:
        if parent.poll() is None and os.getpgid(parent.pid) == parent.pid:
            os.killpg(parent.pid, signal.SIGKILL)
            parent.wait(5)
        data["recovery"] = recover()
        data["again"] = recover()
        data["after"] = resources(project)
        owner = json.loads((directory / "owner.json").read_text())
        data["stage_removed"] = not (directory / owner["stage"]).exists()
        (directory / "drill.json").write_text(json.dumps(data, indent=2))
        print(json.dumps(data))
    if any(data["after"].values()) or data["recovery"] or data["again"] or not data["stage_removed"]:
        raise RuntimeError("recovery incomplete")


if __name__ == "__main__":
    main()
