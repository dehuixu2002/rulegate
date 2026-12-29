"""Store one immutable observation per (trace, node), in either arrival order."""
import os
import sqlite3
from contextlib import asynccontextmanager, closing
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    trace_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    node: Literal["baseline", "canary"]
    policy_version: str = Field(pattern=r"^[0-9a-f]{64}$")
    method: str = Field(pattern=r"^[A-Z]{1,20}$")
    route: Literal["articles", "orders", "search", "profile", "other"]
    verdict: Literal["allow", "block", "error"]
    waf_eval_us: int = Field(ge=0, le=10**12)
    rule_ids: list[int] = Field(max_length=512)


def create_app(path: str):
    def connect():
        return sqlite3.connect(path, timeout=5)

    @asynccontextmanager
    async def lifespan(app):
        with closing(connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS events (
                trace TEXT, node TEXT, payload TEXT NOT NULL,
                PRIMARY KEY (trace, node))""")
        yield

    api = FastAPI(title="RuleGate", lifespan=lifespan)

    @api.get("/healthz")
    def health():
        return {"ok": True}

    @api.post("/v1/events")
    def ingest(event: Event):
        key = event.trace_id, event.node
        payload = event.model_dump_json()
        with closing(connect()) as db, db:
            inserted = db.execute("INSERT OR IGNORE INTO events VALUES (?, ?, ?)",
                                  (*key, payload)).rowcount
            if not inserted:
                previous = db.execute(
                    "SELECT payload FROM events WHERE trace=? AND node=?", key
                ).fetchone()[0]
                if previous != payload:
                    raise HTTPException(409, "conflicting observation")
        return {"inserted": bool(inserted)}

    @api.get("/v1/traces/{trace_id}")
    def correlate(trace_id: str):
        with closing(connect()) as db:
            pair = {node: Event.model_validate_json(payload) for node, payload in db.execute(
                "SELECT node, payload FROM events WHERE trace=?", (trace_id,)
            )}
        if not pair:
            raise HTTPException(404, "trace not found")
        if len(pair) != 2:
            return {"state": "pending", "events": pair}
        a, b = pair["baseline"], pair["canary"]
        if (a.method, a.route) != (b.method, b.route) or "error" in (a.verdict, b.verdict):
            return {"state": "invalid", "events": pair}
        return {"state": "paired", "events": pair,
                "transition": f"{a.verdict}->{b.verdict}",
                "delta_us": b.waf_eval_us - a.waf_eval_us}

    return api


app = create_app(os.environ.get("DB_PATH", "traces.sqlite"))
