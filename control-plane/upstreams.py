from contracts import ROUTES
import hashlib
import threading

from fastapi import FastAPI, Request, Response

app = FastAPI(title="Mock API")
sink = FastAPI(title="Discard only", docs_url=None, redoc_url=None, openapi_url=None)

_lock = threading.Lock()
_stats = {
    "requests_total": 0,
    "last_body_bytes": 0,
    "last_body_sha256": None,
    "corpus_label_seen_total": 0,
    "run_header_seen_total": 0,
}


@app.get("/healthz")
@sink.get("/healthz")
def health():
    return {"ok": True}


@app.get("/_stats")
def stats():
    """Return aggregate metadata only (no headers, bodies, cookies, or query strings)."""
    with _lock:
        return dict(_stats)


async def business(request: Request):
    body = await request.body()
    digest = hashlib.sha256(body).hexdigest()
    has_label = "x-corpus-label" in request.headers
    has_run = "x-rulegate-run" in request.headers
    with _lock:
        _stats["requests_total"] += 1
        _stats["last_body_bytes"] = len(body)
        _stats["last_body_sha256"] = digest
        if has_label:
            _stats["corpus_label_seen_total"] += 1
        if has_run:
            _stats["run_header_seen_total"] += 1
    return {"served_by": "primary"}


for route in ROUTES.values():
    app.add_api_route(route["path"], business, methods=[route["method"]], status_code=route["status"])


@sink.api_route("/api/v1/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def discard():
    return Response(status_code=204)
