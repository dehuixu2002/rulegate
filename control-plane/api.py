"""Store one immutable observation per (trace, node), in either arrival order."""

import os
import json
from pydantic import model_validator
from contracts import integer, rule_mapping
from queue import Empty
from queue import Queue
from contextlib import contextmanager
from contracts import ROUTES, IDENTIFIER, TAG, matches, strict_json
from fastapi import Request, Query
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from typing import Annotated
import sqlite3
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator


class RuleMeta(BaseModel):
    """Redacted static rule metadata only (never matched data, URI, or message text)."""

    model_config = ConfigDict(extra="forbid", strict=True)
    id: int = Field(ge=0, le=10**9)
    phase: int = Field(ge=0, le=5)
    severity: int = Field(ge=0, le=7)
    tags: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("tags")
    @classmethod
    def check_tags(cls, values: list[str]) -> list[str]:
        for tag in values:
            if len(tag) > 128 or not TAG.fullmatch(tag):
                raise ValueError("disallowed rule tag")
        return values


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    trace_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    node: Literal["baseline", "canary"]
    policy_version: str = Field(pattern=r"^[0-9a-f]{64}$")
    method: str = Field(pattern=r"^[A-Z]{1,20}$")
    route: str
    artifact_digest: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    instance: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-]{1,80}$")

    @model_validator(mode="after")
    def verify_rules(self):
        if not rule_mapping(
            self.rule_ids, [{"id": m.id} for m in self.rule_meta], complete=bool(self.artifact_digest)
        ):
            raise ValueError("rule_mismatch")
        return self

    truncated: bool = False
    routes_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    build_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @field_validator("route")
    @classmethod
    def check_route(cls, value):
        if value not in ROUTES and value != "other":
            raise ValueError("unknown route")
        return value

    verdict: Literal["allow", "block", "error"]
    waf_eval_us: int = Field(ge=0, le=10**12)
    rule_ids: list[Annotated[int, Field(ge=0, le=10**9)]] = Field(max_length=512)
    run_id: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    inbound_anomaly_score: int | None = Field(default=None, ge=0, le=10**6)
    rule_meta: list[RuleMeta] = Field(default_factory=list, max_length=512)


def migrate(db):
    db.execute("PRAGMA journal_mode=WAL")
    with db:
        db.execute("BEGIN IMMEDIATE")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version > 3:
            raise RuntimeError("unsupported database schema")
        db.execute("""CREATE TABLE IF NOT EXISTS events (
            trace TEXT, node TEXT, payload TEXT NOT NULL, run_id TEXT,
            PRIMARY KEY(trace,node))""")
        db.execute("""CREATE TABLE IF NOT EXISTS conflicts (
            trace TEXT, node TEXT, conflict_count INTEGER NOT NULL,
            PRIMARY KEY(trace,node))""")
        if "run_id" not in {r[1] for r in db.execute("PRAGMA table_info(events)")}:
            db.execute("ALTER TABLE events ADD COLUMN run_id TEXT")
        if version < 2:
            for trace, node, payload in db.execute(
                "SELECT trace,node,payload FROM events WHERE run_id IS NULL"
            ):
                try:
                    ev = Event.model_validate(strict_json(payload))
                except ValueError:
                    continue
                if ev.run_id and ev.trace_id == trace and ev.node == node:
                    db.execute(
                        "UPDATE events SET run_id=? WHERE trace=? AND node=?", (ev.run_id, trace, node)
                    )
        db.execute("CREATE INDEX IF NOT EXISTS run_trace ON events(run_id, trace)")
        db.execute(
            "CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, revision INTEGER NOT NULL DEFAULT 0)"
        )
        db.execute(
            "INSERT OR IGNORE INTO runs(id) SELECT DISTINCT run_id FROM events WHERE run_id IS NOT NULL"
        )
        if "sealed" not in {r[1] for r in db.execute("PRAGMA table_info(runs)")}:
            db.execute("ALTER TABLE runs ADD COLUMN sealed INTEGER")
        db.execute("CREATE TABLE IF NOT EXISTS lease (slot INTEGER PRIMARY KEY,owner TEXT,expires REAL)")
        db.execute("PRAGMA user_version=3")


def record(db, event, changes=None):
    key = event.trace_id, event.node
    inserted = db.execute(
        "INSERT OR IGNORE INTO events(trace,node,payload,run_id) VALUES(?,?,?,?)",
        (*key, event.model_dump_json(), event.run_id),
    ).rowcount
    status = 200
    if not inserted:
        previous = db.execute("SELECT payload FROM events WHERE trace=? AND node=?", key).fetchone()[0]
        if Event.model_validate(strict_json(previous)) != event:
            db.execute(
                """INSERT INTO conflicts VALUES(?,?,1)
                ON CONFLICT(trace,node) DO UPDATE SET conflict_count=conflict_count+1""",
                key,
            )
            status = 409
    if (inserted or status == 409) and changes is not None:
        changes[event.trace_id] = changes.get(event.trace_id, 0) + 1
    elif inserted or status == 409:
        if event.run_id:
            db.execute("INSERT OR IGNORE INTO runs(id) VALUES(?)", (event.run_id,))
        db.execute(
            "UPDATE runs SET revision=revision+1 WHERE id IN (SELECT run_id FROM events WHERE trace=?)",
            (event.trace_id,),
        )
    return {"trace_id": event.trace_id, "node": event.node, "status": status, "inserted": bool(inserted)}


def observations(db, traces, run_id=None):
    if not traces:
        return {}
    marks = ",".join("?" for _ in traces)
    rows = db.execute(
        f"""SELECT e.trace,e.node,e.payload,c.conflict_count,e.run_id
        FROM events e LEFT JOIN conflicts c USING(trace,node)
        WHERE e.trace IN ({marks}) ORDER BY e.trace,e.node""",
        traces,
    )
    results = {}
    for trace, node, payload, count, owner in rows:
        row = results.setdefault(trace, {"state": "pending", "events": {}, "conflicts": {}})
        if run_id is not None and owner != run_id:
            row["state"] = "invalid"
            continue
        row["events"][node] = Event.model_validate_json(payload).model_dump()
        if count:
            row["conflicts"][node] = count
    for row in results.values():
        pair = row["events"]
        if len(pair) == 2:
            a, b = pair["baseline"], pair["canary"]
            if any(a[k] != b[k] for k in ("run_id", "method", "route")) or "error" in (
                a["verdict"],
                b["verdict"],
            ):
                row["state"] = "invalid"
            else:
                row.update(
                    state="paired",
                    transition=a["verdict"] + "->" + b["verdict"],
                    delta_us=b["waf_eval_us"] - a["waf_eval_us"],
                )
    return results


def create_app(path: str):
    pool = Queue(4)

    @contextmanager
    def transaction(write=False):
        db = pool.get(timeout=0.3)
        try:
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield db
        finally:
            pool.put(db)

    @asynccontextmanager
    async def lifespan(app):
        try:
            for index in range(pool.maxsize):
                db = sqlite3.connect(path, timeout=5, check_same_thread=False)
                pool.put(db)
                db.execute("PRAGMA busy_timeout=300")
                if index == 0:
                    migrate(db)
            yield
        finally:
            while not pool.empty():
                pool.get().close()

    api = FastAPI(title="RuleGate", lifespan=lifespan)

    @api.exception_handler(Empty)
    @api.exception_handler(sqlite3.OperationalError)
    async def busy(request, error):
        return JSONResponse({"detail": "storage_unavailable"}, status_code=503)

    @api.exception_handler(RequestValidationError)
    async def invalid(request, error):
        return JSONResponse({"detail": "invalid_input"}, status_code=422)

    @api.middleware("http")
    async def validate(request: Request, call_next):
        if request.method == "POST":
            data = bytearray()
            async for chunk in request.stream():
                data.extend(chunk)
                if len(data) > 2**20:
                    return JSONResponse({"detail": "too_large"}, status_code=413)
            try:
                request.state.data = strict_json(data)
            except (ValueError, RecursionError):
                return await invalid(request, None)
        return await call_next(request)

    @api.get("/healthz")
    def health():
        return {"ok": True}

    @api.post("/v1/events")
    def ingest(request: Request):
        try:
            event = Event.model_validate(request.state.data)
        except ValueError:
            raise HTTPException(422, "invalid_event")
        with transaction(True) as db:
            ack = record(db, event)
        if ack["status"] == 409:
            raise HTTPException(409, "conflicting observation")
        return {"inserted": ack["inserted"]}

    @api.post("/v1/events/batch")
    def batch(request: Request):
        data = request.state.data
        if not isinstance(data, list) or not 1 <= len(data) <= 100:
            raise HTTPException(422, "invalid_batch")
        parsed = []
        for raw in data:
            try:
                parsed.append(Event.model_validate(raw))
            except ValueError:
                parsed.append(None)
        # A second side can introduce a new owner halfway through a batch.
        # Only aggregate when every trace's owner set changes at most once.
        traces = [ev.trace_id for ev in parsed if ev]
        changes = {} if len(set(traces)) == len(traces) else None
        with transaction(True) as db:
            receipts = [
                {"index": i, **(record(db, ev, changes) if ev else {"status": 422})}
                for i, ev in enumerate(parsed)
            ]
            if changes:
                for owner in {ev.run_id for ev in parsed if ev and ev.run_id}:
                    db.execute("INSERT OR IGNORE INTO runs(id) VALUES(?)", (owner,))
                # One increment per changed event for every affected run, including conflicts.
                values = ",".join("(?,?)" for _ in changes)
                db.execute(
                    f"""WITH changed(trace,n) AS (VALUES {values}),
                    affected AS (SELECT DISTINCT e.run_id,c.trace,c.n FROM changed c JOIN events e USING(trace)),
                    totals AS (SELECT run_id,sum(n) AS delta FROM affected GROUP BY run_id)
                    UPDATE runs SET revision=revision+t.delta FROM totals t WHERE t.run_id=runs.id""",
                    [x for pair in changes.items() for x in pair],
                )
        return receipts

    @api.post("/v1/traces/precheck")
    def precheck(request: Request):
        traces = request.state.data
        if (
            not isinstance(traces, list)
            or not 1 <= len(traces) <= 100
            or not all(matches(IDENTIFIER, tid) for tid in traces)
            or len(set(traces)) != len(traces)
        ):
            raise HTTPException(422, "invalid_traces")
        marks = ",".join("?" for _ in traces)
        with transaction() as db:
            return [
                r[0]
                for r in db.execute(f"SELECT DISTINCT trace FROM events WHERE trace IN ({marks})", traces)
            ]

    @api.get("/v1/traces/{trace_id}")
    def correlate(trace_id: str):
        with transaction() as db:
            row = observations(db, [trace_id]).get(trace_id)
        if not row:
            raise HTTPException(404, "trace not found")
        return row

    @api.post("/v1/runs/{run_id}")
    def reserve(run_id: str, request: Request):
        if not matches(IDENTIFIER, run_id):
            raise HTTPException(422, "invalid_run")
        with transaction(True) as db:
            if request.state.data == {"exclusive": True}:
                db.execute("DELETE FROM lease WHERE expires<=unixepoch()")
                if not db.execute(
                    "INSERT OR IGNORE INTO lease VALUES(1,?,unixepoch()+305)", (run_id,)
                ).rowcount:
                    raise HTTPException(409, "busy")
            if not db.execute("INSERT OR IGNORE INTO runs(id) VALUES(?)", (run_id,)).rowcount:
                raise HTTPException(409, "run_exists")
        return {"reserved": True}

    @api.post("/v1/runs/{run_id}/seal")
    def seal(run_id: str, request: Request):
        data = request.state.data
        if (
            not isinstance(data, dict)
            or set(data) != {"traces", "revision", "sent"}
            or not integer(data["revision"])
        ):
            raise HTTPException(422, "invalid_seal")
        ids = data["traces"]
        if (
            not isinstance(ids, list)
            or not 0 < len(ids) <= 10000
            or not all(matches(IDENTIFIER, t) for t in ids)
            or len(set(ids)) != len(ids)
        ):
            raise HTTPException(422, "invalid_set")
        if (
            not isinstance(data["sent"], dict)
            or set(data["sent"]) != {"baseline", "canary"}
            or not all(integer(n) and n == len(ids) for n in data["sent"].values())
        ):
            raise HTTPException(409, "delivery_incomplete")
        with transaction(True) as db:
            actual = db.execute(
                """SELECT trace,count(*),sum(coalesce(conflict_count,0)) FROM events
                LEFT JOIN conflicts USING(trace,node) WHERE run_id=? GROUP BY trace""",
                (run_id,),
            ).fetchall()
            if len(actual) != len(ids) or {t for t, n, bad in actual if n == 2 and not bad} != set(ids):
                raise HTTPException(409, "set_changed")
            if not db.execute(
                "UPDATE runs SET sealed=revision WHERE id=? AND revision=? AND (sealed IS NULL OR sealed=revision)",
                (run_id, data["revision"]),
            ).rowcount:
                raise HTTPException(409, "revision_changed")
            db.execute("DELETE FROM lease WHERE owner=?", (run_id,))
        return {"revision": data["revision"], "state": "sealed"}

    @api.get("/v1/runs/{run_id}/observations")
    def page(
        run_id: str,
        cursor: str = "",
        limit: int = Query(100, ge=1, le=100),
        revision: int | None = Query(None, ge=0),
    ):
        if not matches(IDENTIFIER, run_id) or cursor and not matches(IDENTIFIER, cursor):
            raise HTTPException(422, "invalid_cursor")
        with transaction() as db:
            current = db.execute("SELECT revision,sealed FROM runs WHERE id=?", (run_id,)).fetchone()
            if current is None:
                raise HTTPException(404, "unknown_run")
            if revision is not None and revision != current[0]:
                raise HTTPException(409, "snapshot_changed")
            if cursor and (
                revision is None
                or not db.execute(
                    "SELECT 1 FROM events WHERE run_id=? AND trace=?", (run_id, cursor)
                ).fetchone()
            ):
                raise HTTPException(422, "invalid_cursor")
            ids = [
                r[0]
                for r in db.execute(
                    """SELECT DISTINCT trace FROM events
                WHERE run_id=? AND trace>? ORDER BY trace LIMIT ?""",
                    (run_id, cursor, limit + 1),
                )
            ]
            rows = observations(db, ids[:limit], run_id)
        # Encode only after releasing the read transaction.
        while True:
            response = JSONResponse(
                {
                    "state": "open"
                    if current[1] is None
                    else "sealed"
                    if current[1] == current[0]
                    else "revoked",
                    "revision": current[0],
                    "next": ids[limit - 1] if len(ids) > limit else None,
                    "observations": rows,
                }
            )
            if len(response.body) <= 24 * 1024**2:
                return response
            if len(rows) < 2:
                raise HTTPException(413, "oversize_observation")
            limit = len(rows) // 2
            rows = {t: rows[t] for t in ids[:limit]}

    return api


app = create_app(os.environ.get("DB_PATH", "traces.sqlite"))
