"""Exercise the gateway idle boundary using only clean reads in a fresh lab."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
import json
from threading import Barrier
import time
import uuid

WORKERS = 24
ERRORS = ("queue_full", "send_failed", "send_rejected", "send_conflict", "inflight")


def delivered(initial, stats, expected):
    if set(initial) != set(stats) or set(stats) != {"baseline", "canary"}:
        return False
    return all(
        row["instance"] == initial[node]["instance"]
        and row["enqueued"] == row["sent_ok"] == expected
        and not any(row[key] for key in ERRORS)
        for node, row in stats.items()
    )


def exercise(edge, project, stage, rounds, read_stats):
    clients = [HTTPConnection(edge, timeout=6) for _ in range(WORKERS)]
    initial = read_stats()
    if any(stats["enqueued"] for stats in initial.values()):
        raise RuntimeError("expected a fresh stack")
    statuses = Counter()

    def send(client):
        headers = {"Host": "lab.example", "X-Trace-ID": uuid.uuid4().hex, "X-RuleGate-Run": project}
        barrier.wait(timeout=10)
        try:
            client.request("GET", "/api/v1/profile", headers=headers)
            with client.getresponse() as response:
                response.read()
                return response.status
        except (OSError, HTTPException):
            client.close()
            return 0

    try:
        with ThreadPoolExecutor(WORKERS) as pool, (stage / "bursts.jsonl").open("x") as log:
            for index in range(rounds):
                barrier = Barrier(WORKERS)
                counts = Counter(pool.map(send, clients))
                statuses.update(counts)
                completed = time.monotonic()
                print(json.dumps(dict(burst=index, statuses=counts, completed=completed)), file=log, flush=True)
                if index + 1 < rounds:
                    deadline = completed + 4.995 + (index % 5) / 1000
                    time.sleep(max(0, deadline - time.monotonic()))
    finally:
        for client in clients:
            client.close()

    expected = WORKERS * rounds
    deadline = time.monotonic() + 10
    while True:
        stats = read_stats()
        complete = delivered(initial, stats, expected)
        if complete or time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    delivery = {
        node: {k: s[k] for k in ("enqueued", "sent_ok", *ERRORS)}
        for node, s in stats.items()
    }
    ok = complete and statuses == {200: expected}
    result = dict(expected=expected, statuses=statuses, delivery=delivery, complete=ok)
    (stage / "idle.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result), flush=True)
    if not ok:
        raise SystemExit(2)
