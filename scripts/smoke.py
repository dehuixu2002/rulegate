"""Run two local requests and wait for actual shadow delivery."""
import json
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

client = build_opener(ProxyHandler({}))


def check(marker):
    trace = uuid.uuid4().hex
    headers = {"Host": "lab.example", "X-Trace-ID": trace, "Accept": "application/json",
               "Content-Type": "application/json", "User-Agent": "RuleGate/1"}
    if marker:
        headers["X-RuleGate-Demo"] = "block"
    request = Request("http://127.0.0.1:10000/api/v1/orders", b'{"note":"hello"}', headers)
    with client.open(request, timeout=5) as response:
        if response.headers.get("X-Trace-ID") != trace or json.load(response) != {"served_by": "primary"}:
            raise RuntimeError("unexpected primary response")
    for _ in range(60):
        try:
            with client.open(f"http://127.0.0.1:18080/v1/traces/{trace}", timeout=2) as result:
                report = json.load(result)
            if report["state"] != "pending":
                print(json.dumps(report, indent=2))
                expected = "allow->block" if marker else "allow->allow"
                if report.get("transition") != expected:
                    raise RuntimeError(f"expected {expected}")
                if marker and 100002 not in report["events"]["canary"]["rule_ids"]:
                    raise RuntimeError("expected canary marker rule")
                return
        except HTTPError as exc:
            if exc.code != 404:
                raise
        time.sleep(.15)
    raise TimeoutError(f"missing observation for {trace}")


if __name__ == "__main__":
    for attempt in range(30):
        try:
            check(False)
            break
        except (URLError, ConnectionError) as exc:
            if (isinstance(exc, HTTPError) and exc.code != 503) or attempt == 29:
                raise
            time.sleep(1)
    check(True)
