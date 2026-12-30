"""Run independent temporary SQLite retention controls. No production database input."""

import argparse
from pathlib import Path
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
import tracemalloc

ROOT = Path(__file__).resolve().parents[1]


def exercise(work, mode):
    sys.path.insert(0, str(work / "control-plane"))
    from api import create_app
    from fastapi.testclient import TestClient

    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "control.sqlite"
        with TestClient(create_app(str(path))) as c:
            db = sqlite3.connect(path)
            try:
                tracemalloc.start()
                for i in range(12):
                    run = "trial" + str(0 if mode == "read" else i)
                    start = time.monotonic_ns()
                    if i == 0 or mode != "read":
                        events = [
                            dict(
                                run_id=run,
                                trace_id=run + "-" + str(t),
                                method="GET",
                                route="profile",
                                policy_version="a" * 64,
                                node=node,
                                verdict="allow",
                                waf_eval_us=1,
                                rule_ids=[100031],
                                rule_meta=[dict(id=100031, phase=2, severity=2, tags=[])],
                            )
                            for t in range(100)
                            for node in ("baseline", "canary")
                        ]
                        for j in range(0, len(events), 32):
                            acks = c.post("/v1/events/batch", json=events[j : j + 32]).json()
                            if not all(r["inserted"] for r in acks):
                                raise RuntimeError("unconfirmed event")
                    written = time.monotonic_ns()
                    size = 0
                    if mode != "write":
                        response = c.get("/v1/runs/" + run + "/observations")
                        size = len(response.content)
                        if len(response.json()["observations"]) != 100:
                            raise RuntimeError("incomplete read")
                        del response
                    done = time.monotonic_ns()
                    if mode == "window" and i >= 3:
                        # This DB is private to this process. Reuse is forbidden by the synthetic ID schedule.
                        with db:
                            db.execute("DELETE FROM events WHERE run_id=?", ("trial" + str(i - 3),))
                    current, peak = tracemalloc.get_traced_memory()
                    files = {
                        ext: Path(str(path) + ext).stat().st_size
                        for ext in ("", "-wal", "-shm")
                        if Path(str(path) + ext).exists()
                    }
                    rows.append(
                        dict(
                            round=i,
                            heap=current,
                            peak=peak,
                            bytes=files,
                            rows=db.execute("SELECT count(*) FROM events").fetchone()[0],
                            pages=db.execute("PRAGMA page_count").fetchone()[0],
                            freelist=db.execute("PRAGMA freelist_count").fetchone()[0],
                            response_bytes=size,
                            write_us=(written - start) // 1000,
                            read_us=(done - written) // 1000,
                        )
                    )
                time.sleep(3)
                summary = [
                    (Path(k.traceback[0].filename).name, k.traceback[0].lineno, k.size)
                    for k in tracemalloc.take_snapshot().statistics("lineno")[:8]
                ]
                print(
                    json.dumps(
                        dict(
                            mode=mode,
                            samples=rows,
                            heap_after_idle=tracemalloc.get_traced_memory()[0],
                            hotspots=summary,
                            checkpoint=db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone(),
                        )
                    )
                )
            finally:
                db.close()
                tracemalloc.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--child", choices=["read", "write", "mixed", "window"])
    args = parser.parse_args()
    if args.child:
        return exercise(args.baseline_dir.resolve(), args.child)
    args.output.mkdir(parents=True)
    for name, work in (("B", args.baseline_dir), ("C", ROOT)):
        for mode in ("read", "write", "mixed", "window"):
            data = subprocess.check_output(
                [sys.executable, __file__, "--baseline-dir", str(work), "--child", mode],
                text=True,
                timeout=120,
            )
            result = json.loads(data)
            (args.output / f"{name}-{mode}.json").write_text(json.dumps(result, indent=2))
            print(name, mode, result["samples"][-1]["rows"], result["heap_after_idle"], flush=True)


if __name__ == "__main__":
    main()
