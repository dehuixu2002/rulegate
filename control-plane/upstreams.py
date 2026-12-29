from fastapi import FastAPI, Response

app = FastAPI(title="Mock API")
sink = FastAPI(title="Discard only", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/healthz")
@sink.get("/healthz")
def health():
    return {"ok": True}


@app.post("/api/v1/articles")
@app.post("/api/v1/orders")
@app.get("/api/v1/search")
@app.get("/api/v1/profile")
def business():
    return {"served_by": "primary"}


@sink.api_route("/api/v1/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def discard():
    return Response(status_code=204)
