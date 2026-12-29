# RuleGate

Compare two Web Application Firewall policies against the same request. Envoy returns the baseline response and mirrors a copy to a candidate. Only the baseline can reach the mock business API.

**Stage 1 · local lab.** The demo shows a policy change and checks trace delivery. It does not estimate real-world false positive rates or provide a release decision.

```mermaid
flowchart TD
    Client -->|HTTP :10000| Edge[Envoy]
    Edge -->|primary| B[Coraza · PL1]
    Edge -.->|mirror| C[Coraza · PL2]
    B -->|allowed| App[Mock API]
    C -->|allowed| Sink[Discard · 204]
    B -->|events| Control[FastAPI · :18080]
    C -->|events| Control
    Control --> DB[(SQLite WAL)]
```

## Try the collector offline

With Python 3.13, run `make setup` once to install dependencies, then `make demo`.
This sends synthetic events through the actual FastAPI routes in a temporary SQLite database.
The example deliberately delivers the canary first. The timings and WAF verdicts are fixtures.
No Docker, network access or persistent data is needed after setup.

## Run the lab

Use Docker Compose v2, Make and Python 3.13. Go tests run during the image build. The initial build needs access to the public image and package registries.

```sh
make setup test
make up
make smoke
```

The smoke test sends two synthetic orders. Both should return the primary response. The first should pair as `allow->allow`. On the second, a harmless `X-RuleGate-Demo: block` header should trigger canary rule 100002, yielding `allow->block`. Missing telemetry fails the check. These are expectations for the included policies.

Inspect an individual trace using a fresh ID per request.

```sh
trace=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
curl -i -H "X-Trace-ID: $trace" -H 'Host: lab.example' -H 'X-RuleGate-Demo: block' \
  http://127.0.0.1:10000/api/v1/profile
curl -s "http://127.0.0.1:18080/v1/traces/$trace" | python3 -m json.tool
```

The second request may initially return 404 or `pending` while events arrive. Retry the lookup with the same ID. API docs are at http://127.0.0.1:18080/docs.

Edit `policies/canary/policy.conf`, then run `make reload`. The canary compiles the file before swapping the active snapshot. A failed compilation leaves the old snapshot live. The admin listener is restricted to container loopback. Baseline changes require a restart. Run `make down` to stop services and retain observations.

## Design boundaries

- **Ingress** accepts /api/v1/ routes. Supply a unique X-Trace-ID or use Envoy's generated request ID. The edge preserves the mirror host and strips corpus labels. Use only synthetic requests. Both branches see the full request.
- **WAF nodes** inspect request headers and bodies up to 1 MiB. The policy digest covers the configured engine and CRS versions plus directives. The timer measures local inspection, excluding network time, reading the incoming body and upstream work. There is no response inspection.
- **Telemetry** uses a bounded, best-effort queue. Only route names, methods, opaque trace IDs, policy digests, verdicts, timings and rule IDs enter SQLite. A verdict describes inspection only. Upstream failures are separate. The local collector trusts its callers and is for a single-user lab.
- **Control plane** accepts identical retries, rejects conflicting observations with HTTP 409 and flags method or route mismatches and engine failures as invalid. Reusing an ID across requests to the same route can mispair events. Keep the external test manifest authoritative for missing samples and labels.
- **CI** runs the unit tests, builds containers and checks the mirror before and after reloading. The first Go build resolves transitive modules inside Docker. Commit the generated go.sum after a native Go module tidy for reproducible dependency review.

## Next milestones

1. Join an expected-trace manifest with paired events. Treat lost or invalid observations as inconclusive. Calculate false positives, missed detections and latency percentiles separately.
2. Add reviewed policy proposals, scope checks and repeatable local revalidation.
3. Publish measured results with sample counts, hardware, dependency versions and load profiles.
