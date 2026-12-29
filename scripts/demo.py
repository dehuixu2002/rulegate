"""Exercise the real collector in-process with synthetic events and a disposable DB."""
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "control-plane"))
from api import create_app


def demo(client):
    print("Synthetic observations | FastAPI + SQLite | no WAF or network")
    for marker in (False, True):
        trace = uuid4().hex
        path = f"/v1/traces/{trace}"
        common = dict(trace_id=trace, method="POST", route="orders")
        candidate = dict(common, node="canary", policy_version="b"*64,
                         verdict="block" if marker else "allow", waf_eval_us=120,
                         rule_ids=[100002] if marker else [])
        baseline = dict(common, node="baseline", policy_version="a"*64,
                        verdict="allow", waf_eval_us=100, rule_ids=[])
        client.post("/v1/events", json=candidate).raise_for_status()
        first = client.get(path).raise_for_status().json()
        client.post("/v1/events", json=baseline).raise_for_status()
        pair = client.get(path).raise_for_status().json()
        expected = "allow->block" if marker else "allow->allow"
        if first["state"] != "pending" or pair.get("transition") != expected:
            raise RuntimeError("unexpected correlation result")
        print(f"POST /api/v1/orders  marker={str(marker):5}  {first['state']} -> "
              f"{pair['state']}  {pair['transition']}  delta={pair['delta_us']:+d} us")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp, TestClient(create_app(f"{tmp}/demo.sqlite")) as client:
        demo(client)
