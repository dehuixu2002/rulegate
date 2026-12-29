"""Store one immutable observation per (trace, node), in either arrival order."""
import os
import re
import sqlite3
from contextlib import asynccontextmanager, closing
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

SAFE_TAG_RE = re.compile(
    r"^(?:paranoia-level/[1-4]|attack-[a-z0-9-]+|OWASP_CRS(?:/[A-Z0-9_-]+)?|capec/[0-9/]+)$"
)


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
            if not SAFE_TAG_RE.match(tag):
                raise ValueError("disallowed rule tag")
        return values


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
    run_id: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    inbound_anomaly_score: int | None = Field(default=None, ge=0, le=10**6)
    rule_meta: list[RuleMeta] = Field(default_factory=list, max_length=512)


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
            db.execute("""CREATE TABLE IF NOT EXISTS conflicts (
                trace TEXT, node TEXT, conflict_count INTEGER NOT NULL,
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
        conflict = False
        with closing(connect()) as db, db:
            inserted = db.execute("INSERT OR IGNORE INTO events VALUES (?, ?, ?)",
                                  (*key, payload)).rowcount
            if not inserted:
                previous = db.execute(
                    "SELECT payload FROM events WHERE trace=? AND node=?", key
                ).fetchone()[0]
                if previous != payload:
                    db.execute(
                        """INSERT INTO conflicts (trace, node, conflict_count)
                           VALUES (?, ?, 1)
                           ON CONFLICT(trace, node)
                           DO UPDATE SET conflict_count = conflict_count + 1""",
                        key,
                    )
                    conflict = True
        if conflict:
            raise HTTPException(409, "conflicting observation")
        return {"inserted": bool(inserted)}

    @api.get("/v1/traces/{trace_id}")
    def correlate(trace_id: str):
        with closing(connect()) as db:
            pair = {node: Event.model_validate_json(payload) for node, payload in db.execute(
                "SELECT node, payload FROM events WHERE trace=?", (trace_id,)
            )}
            conflicts = {node: count for node, count in db.execute(
                "SELECT node, conflict_count FROM conflicts WHERE trace=?", (trace_id,)
            )}
        if not pair:
            raise HTTPException(404, "trace not found")
        if len(pair) != 2:
            return {"state": "pending", "events": pair, "conflicts": conflicts}
        a, b = pair["baseline"], pair["canary"]
        if (a.method, a.route) != (b.method, b.route) or "error" in (a.verdict, b.verdict):
            return {"state": "invalid", "events": pair, "conflicts": conflicts}
        return {"state": "paired", "events": pair, "conflicts": conflicts,
                "transition": f"{a.verdict}->{b.verdict}",
                "delta_us": b.waf_eval_us - a.waf_eval_us}

    return api


app = create_app(os.environ.get("DB_PATH", "traces.sqlite"))
