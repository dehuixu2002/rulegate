"""Loopback collector client with revision-consistent paging."""

import time
import json
from collections import Counter
from urllib.error import HTTPError
from urllib.request import Request

from contracts import strict_json, require, matches, IDENTIFIER, integer


class Collector:
    def __init__(self, opener, root, run_id, timeout):
        self.opener = opener
        self.root = root.rstrip("/")
        self.run = "/v1/runs/" + run_id
        self.calls = Counter()
        self.timeout = timeout
        self.deadline = time.monotonic() + timeout
        self.revision = None

    def request(self, path, phase, deadline, body=None):
        remaining = min(self.deadline, deadline) - time.monotonic()
        require(remaining > 0, "deadline")
        self.calls[phase] += 1
        req = Request(
            self.root + path,
            None if body is None else json.dumps(body).encode(),
            {"Content-Type": "application/json"},
        )
        with self.opener.open(req, timeout=min(remaining, 5)) as response:
            return strict_json(response.read(32 * 1024**2))

    def reserve(self, traces):
        deadline = self.deadline
        require(self.request(self.run, "reserve", deadline, {"exclusive": True}) == {"reserved": True})
        for start in range(0, len(traces), 100):
            found = self.request("/v1/traces/precheck", "precheck", deadline, traces[start : start + 100])
            require(found == [], "trace_reuse")

    def collect(self, expected):
        deadline = self.deadline
        phase = "first_read"
        while True:
            rows = {}
            revision = None
            cursor = ""
            try:
                while True:
                    query = "" if not cursor else f"?cursor={cursor}&revision={revision}"
                    page = self.request(self.run + "/observations" + query, phase, deadline)
                    require(integer(page["revision"]) and revision in (None, page["revision"]))
                    revision = page["revision"]
                    require(not rows.keys() & page["observations"].keys())
                    rows.update(page["observations"])
                    cursor = page["next"]
                    if cursor is None:
                        break
                    require(matches(IDENTIFIER, cursor) and cursor in rows)
                self.revision = revision
                pending = expected - {tid for tid, row in rows.items() if row["state"] != "pending"}
                if not pending or time.monotonic() + 0.05 >= deadline:
                    return rows, pending
            except HTTPError as exc:
                if exc.code != 409:
                    raise
                exc.close()
            phase = "retry_read"
            time.sleep(0.03)

    def seal(self, traces, stats):
        result = self.request(
            self.run + "/seal",
            "confirm",
            self.deadline,
            {
                "traces": traces,
                "revision": self.revision,
                "sent": {k: s["sent_ok"] for k, s in stats.items()},
            },
        )
        require(result == {"revision": self.revision, "state": "sealed"})

    def confirm(self):
        page = self.request(
            self.run + f"/observations?limit=1&revision={self.revision}",
            "confirm",
            self.deadline,
        )
        require(page["state"] == "sealed" and page["revision"] == self.revision, "snapshot_changed")
