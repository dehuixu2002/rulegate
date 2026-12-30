# RuleGate

Compare two Web Application Firewall policies against the same HTTP request. Envoy returns the baseline response and mirrors a copy to a candidate. Only the baseline can reach the mock business API.

The local lab compares protection, false positives, and latency on a sealed revision of paired telemetry. Each Go node batches up to 32 events, validates each acknowledgement and drains its queue on shutdown. The gate can replay its decision offline.

The patch engine is a **fail-closed, finite-template prototype**. It tests one registered lab exception against a 12-case matrix and four held-out cases, then reloads the previous policy and checks the verdicts. Real CRS rule 932236 stays on hold because the available fixtures do not establish field-level protection after a change.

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
    Gate[gate_cli.py] -->|manifest + replay| Edge
    Gate -->|reserve, read revision, seal| Control
    Gate -->|stats delta| B
    Gate -->|stats delta| C
    Gate -->|sealed evidence| Plan[Local template verifier]
    Plan -->|candidate preview| Runner[Host lab supervisor]
    Runner -->|stage, reload and restore| C
```

The host supervisor owns the staged file and uses Compose exec to reach the canary's loopback admin endpoint. The node compiles a policy before swapping it into service. The control container has no Docker socket. This keeps host privileges outside the evidence store and leaves deployment to the operator.

## Run the acceptance suite

Use Python 3.13, Docker Compose v2, and Make. From the repository root run

```sh
make setup
make acceptance
```

The suite runs the Python tests, builds the WAF with Go vet and tests, and starts an isolated Compose project with random loopback ports. It checks fourteen replays covering the historical 487 pairs, an 18-request title/body matrix and three passes over 12 lab fixtures plus four held-out controls per pass. The 553 pairs include repeated requests. It removes the disposable stack and its data volume on exit. Look under `reports/rulegate-accept-*/` for `summary.json`, the comparison, review scope, and individual gate reports.

The current acceptance contract expects the deliberately stricter policy to fail and the original verdicts to return after rollback. It also expects the known `benign-33` false positive. A successful exercise produces `acceptance: PASS` alongside `release_gate: FAIL`. Use `make gate` on a running lab for the release decision. Changes to the known regression require reviewing the fixture expectations.

The article corpus pairs a harmless rule-preservation fixture with a clean control differing only in the JSON `body` value. The protected label marks an expected synthetic detection. The check requires a canary block with rule 932236 and a clean control that passes. `REVIEWABLE` means that the local evidence can be assessed by a person. The lab keeps the original policy in effect and the production protection impact remains unknown.

## Reproduce the lab and check the evidence

Use a fresh acceptance project for each trial. The supervisor uses random loopback ports and a temporary policy mount. These commands operate on the local lab.

```sh
make verify-patch
# Set lab to the directory printed by verify-patch.
lab=reports/rulegate-accept-REPLACE_ME
run="$lab/$(basename "$lab")"
python3 scripts/offline_check.py "$lab"
python3 scripts/gate_cli.py propose --report "$run-demo-reference/report.json"
python3 scripts/gate_cli.py evaluate --manifest "$run-synthetic/manifest.json" --observations "$run-synthetic/observations.json"
# Exit 1 is expected for the current synthetic corpus.
python3 scripts/acceptance.py --release
```

The release command returns the gate exit code. Make wraps command failures with its own exit status. CI checks the specific expected failure separately from the boundary gate. The PR comparison measures policy differences on one checkout runtime. It does not establish compatibility across application builds. The route hash covers the shared file and the dependency hash identifies the two embedded Coraza modules. Neither authenticates the executable.

### How a field qualifies

At startup each WAF builds its route table from `config/routes.json`. A request must match the method and exact path, carry one exact `application/json` content type and contain exactly one declared string field. Queries, duplicate keys, extra fields, nested values and trailing data do not qualify. The WAF sets Coraza's transaction-local `TX:rulegate_shape` to a precomputed `method:path:field` token. For example, the configured orders route yields `POST:/api/v1/orders:memo`. Only configuration text enters this variable. A client-supplied `X-RuleGate-Shape` is discarded.

Restart the nodes to pick up route changes. Adding a field does not grant an exception. The control plane pins the lab corpus and registers only the articles body scope for marker 100031. The candidate requires a positive shape match and absence of the lab marker header. Missing evidence leaves the rule in effect. Independent rule 100032 remains active. Minimality is relative to the registered template set. Inspect `plan.json`, `candidate.diff`, `matrix.json`, `holdout-comparison.json` and `rollback.json` together.

Run directories are exclusive. A completed schema 2 report can be reconstructed from its manifest and observations. Keep those files and `complete.json` together. Digests detect accidental drift. A writer with access to all files can replace the digest too. Offline evaluation only covers the captured revision. Live reads check revision continuity and the CLI checks node instances and delivery counters. Use one replay at a time per project because the counters are shared. Budget overrides and runs without Docker stats are diagnostic. Use a new output directory for each evaluation.

### Storage and recovery

Before upgrading an existing lab, stop writers and back up the entire SQLite volume including WAL files. The collector migrates to schema 3 at startup, adds run indexing, and normalizes valid legacy events for idempotent retries. Legacy events without run identity remain accessible by trace. Restore the backup into a separate volume before reverting to the earlier collector. No automatic schema downgrade is provided.

`make crash-drill` kills the disposable worker with the demo candidate active. The parent tears down the project and records a resource check in `cleanup.json`. If the parent dies after startup, inspect `owner.json` and `state.json`, ensure the worker has exited, and use `python3 scripts/acceptance.py --recover rulegate-accept-REPLACE_ME`. Recovery checks the lock, container IDs and live mount. If ownership cannot be established, inspect the project manually. This procedure discards an isolated lab. It does not recover a persistent deployed policy.

### Evidence lifecycle

```mermaid
sequenceDiagram
    participant L as Lab supervisor
    participant C as CLI
    participant E as Envoy
    participant W as Baseline and canary
    participant D as Collector and WAL
    participant F as Local snapshot
    L->>C: Start worker with owner record and mount
    C->>W: Capture instances, executable, policy and counters
    C->>D: Acquire exclusive lease and check unique traces
    C->>E: Dispatch fixture once, time to completed response
    E->>W: Primary and asynchronous mirror
    W-->>E: Only baseline reaches app, canary reaches sink
    E-->>C: Primary response ends client timer
    loop Bounded retries of unconfirmed batches
        W->>D: Redacted events keyed by trace and node
        D-->>W: Per-item receipts after commit
    end
    C->>W: Wait for delivery and compare stable counters
    C->>D: Page at one revision, then seal exact trace set
    D-->>C: Committed revision or conflict
    C->>F: Write evidence and publish complete.json last
    F-->>L: Recompute report, review and preview
    L->>D: Recheck sealed revision before lab-only reload
    L->>W: Trial, replay and restore
    L->>L: Verify ownership, tear down and recheck absence
```

The current strict contract uses schema 2 with evaluator `gate-v2`, full Docker counters, node instances, executable SHA-256, the dependency digest in `build_sha256`, and a route digest. The older schema 2 module-only snapshots are historical diagnostics. Legacy unsealed reports can inform manual review. Strict CLI comparison and automatic proposal require a complete current snapshot. Each repeated rule match carries its own metadata in engine order. The collector permits historical events with absent metadata for trace lookup. Versioned evidence with a missing identity cannot authorize a proposal.

A run acquires a local exclusive lease for at most 305 seconds. An abandoned lease may delay the next replay. The seal checks the supplied delivery watermark, complete event pairs and absence of conflicts in one write transaction. An identical resend leaves the revision intact. A conflicting or additional event advances the revision and revokes live use. A snapshot is historical from the sealing instant, including if a change arrives while local files are being written. Confirmation and hot reload are separate operations. Independent administrators must serialize policy changes. Completion digests provide consistency checks. The worker flushes files before atomic replacement, but recovery from power loss also depends on filesystem directory persistence.

Use `make recovery-drill` for a live worker exclusion check and a second process-group crash with partial teardown. Run `make recovery-windows` to include the gap before container IDs are saved, a staged replacement before reload, and a second interruption after Compose teardown but before staged files are removed. The last policy checkpoint and the lifecycle of the disposable resources are recorded separately. Discarding an owned project is safe only after checking ownership and mount records. Keep the host reports directory under trusted local control. The control service has no Docker socket.

### Profiling and packaging

Use an extracted, trusted B package for comparisons. No Git lookup occurs in the benchmark. Run one experiment at a time on Docker with cgroup v2.

```sh
make benchmark BASELINE_DIR=/path/to/extracted-v1
.venv/bin/python scripts/benchmark.py --baseline-dir /path/to/extracted-v1 --mode probe
.venv/bin/python scripts/benchmark.py --baseline-dir /path/to/extracted-v1 --mode soak
.venv/bin/python scripts/benchmark.py --summarize reports/benchmark-REPLACE_ME
make storage-lab BASELINE_DIR=/path/to/extracted-v1
```

Formal comparisons reverse B/C order across two blocks. Each block starts a fresh stack for each version and resource setting, alternating one and eight workers, with one warm-up and five measured runs per cell. Each run sends 200 requests from eight repeated fixtures. Reports include raw rows, a median and IQR summary, signed percentage changes and a p99 SVG. Each round's nearest-rank p99 is observation 198. The median across rounds differs from a pooled quantile. Two independent blocks give limited evidence about variability. A single probe block adds identical SQLite trace callbacks. A soak uses a fresh volume for each version with one warm-up and 50 measured runs. The separate storage lab uses synthetic process-local temporary databases to compare read, write, mixed and rolling three-run retention. It has no production database input or maintenance command.

The CLI wall timer surrounds the child process. Add drain and read times per round before computing the median time from dispatch completion to the last page. Keep sealing and report publication separate. The earlier 400 HTTP requests were a lower bound for a pre-batch implementation. Current prechecks and first reads use four requests for 200 ready traces. Reservation and sealing each use another request. Node queue maxima are lifetime measurements. Memory file pages, process RSS and cgroup totals overlap. Client timing tuples in `timings.json` contain queue, connection, response-header wait including send, and body read microseconds. The worker-local HTTP connection is closed at the end of dispatch. Uncertain application requests are never retried. Use `--fresh-connections` for the urllib control.

`make package` publishes a deterministic `reports/rulegate-v2-<sha256>.zip` using `config/package-v1.txt`, the reviewed file list. Listed uncommitted changes are included. HEAD archives omit them. Local reports, credentials, databases, development caches and virtual environments are excluded. Run `make setup test acceptance` in the extracted directory. Local experiments may reuse source-matched, digest-checked Docker images via a trusted host registry file in `RULEGATE_LOCAL_IMAGES`. Default runs build from source.

### Delivery during shutdown

A node stops accepting new requests, waits for handlers, then closes the event queue and flushes the tail batch. The sender has its own cancellation context so the first shutdown signal does not discard queued work. The shared 12-second grace period bounds drainage within Compose’s 16-second stop timeout. Timeout, queue overflow or unconfirmed events cause an unsuccessful exit. There is no durable local retry spool.

The sender validates every receipt before accounting for any of them. Duplicate keys, unknown fields, reordered slots or conflicting identities invalidate the entire response. Only telemetry can be retried, with the same event IDs and at most three attempts. A valid per-item 409 is a terminal rejection. A retry after a lost response can repeat a conflict observation, so conflict counts are observations rather than unique requests.

### Check idle connection reuse

Each WAF uses a separate HTTP transport for its app or sink. At startup it reads the local cgroup v2 `cpu.max`. An explicit `max` and a positive period enable up to eight idle connections per host for three seconds. The larger idle pool increased tail latency in quota-limited experiments, so a finite quota or an unreadable or invalid setting keeps Go's default pool settings. Parent quotas may still apply. Restart the WAF after changing its quota. Active requests can exceed eight. Both modes close idle sockets during shutdown. The telemetry sender keeps its own connection and retry policy. Run `go test -run 'TestUpstream|TestProxyCopy' -count=20 ./...` in `waf-node` to exercise pool selection, synchronized POST waves, response copying and a dropped response after the upstream has read the request.

The benchmark records the change in Linux TCP `ActiveOpens` in each WAF network namespace. These counts include telemetry, stats and health probes. Use the loopback test to count only connections accepted by the upstream. No request addresses or bodies are needed for either measurement.

Keep the full run directory when using `--summarize`. The driver checks every sealed replay, including warm-ups, against the rows before writing comparisons. It verifies the boundary corpus, workload, budget, HTTP outcomes, binary consistency within each version, delivery counts, client and WAF percentiles, and stage timings from the reports. CLI wall time and OS counters are independent host measurements. Preserve the raw files under trusted local control.

Run `make idle-drill` to send 11 bursts of 24 clean profile reads to a disposable stack. Each burst starts about five seconds after the previous responses finish. Envoy retires idle upstream HTTP/1 connections after three seconds, before the WAF's five-second read timeout also closes idle sockets. A longer gap can therefore require a new upstream connection. Keep both clusters aligned when changing these deadlines.

Check the printed directory for `bursts.jsonl` and `idle.json` under the project subdirectory. The drill compares client responses with both nodes' enqueue and delivery counters. It exits 2 on a mismatch without retrying application requests. This is a transport diagnostic. Use `make acceptance` for per-trace policy verification.

### Compare CPU quota periods

`make quota-drill` runs the same build at eight workers with both WAFs limited to one CPU and 384 MiB each. Here B and C identify 100 ms and 20 ms quota periods respectively. The driver verifies both effective cgroup v2 CPU limits. It reverses order across two blocks, with one warm-up and five measured rounds of 200 requests per setting per block. A shorter period replenishes the CPU budget sooner and may increase scheduling overhead. Check throughput and collection time alongside client p99 before selecting a period. This experiment leaves the standard benchmark and normal Compose defaults unchanged.

## Try the collector offline

With Python 3.13, run `make setup` once to install dependencies, then `make test demo`.
The unit suite covers correlation, conflict tracking, redacted metadata validation, isolation rules, and all 3D gate outcomes (`PASS`, `FAIL`, `INCONCLUSIVE`). The offline demo sends fixture events through the real FastAPI routes and a disposable SQLite database (no Docker or WAF required).

## Run the lab

Use Docker Compose v2, Make, and Python 3.13. Go dependency checksums are locked in `waf-node/go.sum`; the Docker build runs `go mod download`, `go mod verify`, `go vet ./...`, and `go test ./...` before building the static binary.

```sh
make setup test
make up
make smoke
make reload
make smoke
```

The smoke test sends two synthetic orders. Both return the primary response (`{"served_by": "primary"}`). The first pairs as `allow->allow`; the second includes the harmless header `X-RuleGate-Demo: block`, triggers canary rule `100002`, and pairs as `allow->block`. Missing telemetry fails the check.

Inspect an individual trace using a fresh ID per request:

```sh
trace=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
curl -i -H "X-Trace-ID: $trace" -H 'Host: lab.example' -H 'X-RuleGate-Demo: block' \
  http://127.0.0.1:10000/api/v1/profile
curl -s "http://127.0.0.1:18080/v1/traces/$trace" | python3 -m json.tool
```

Edit `policies/canary/policy.conf`, then run `make reload`. The canary compiles the candidate before atomically swapping the active snapshot; invalid policies return HTTP `422` and keep the previous snapshot active. `coraza.WAF` exposes no `Close()` method (only `types.Transaction` implements `io.Closer`), so retired snapshots are reclaimed by Go's GC after in-flight transactions finish and call `tx.Close()`. The admin listener (`127.0.0.1:9090`: `/healthz`, `/stats`, and `/_/reload` on canary only) is not exposed on host ports or Envoy routes. Baseline policy changes require a restart. Run `make down` to stop services and retain the `events` volume.

## Run the auditable 3D gate

```sh
make gate-boundary   # 8-item deterministic boundary corpus (pipeline check)
make gate            # 60-item synthetic CRS fixture corpus (40 benign, 20 PL2/marker triggers)
```

Or invoke `scripts/gate_cli.py` directly with configurable budgets:

```sh
python3 scripts/gate_cli.py run --corpus corpora/synthetic_v1.json --docker-stats \
  --max-delta-fpr 0.0 --max-p99-delta-us 2000 --min-benign-samples 40 --min-attack-samples 20
python3 scripts/gate_cli.py evaluate --manifest reports/<run_id>/manifest.json \
  --control http://127.0.0.1:18080
```

Each run generates a fresh `run_id` and fresh `trace_id` per manifest item, keeps ground-truth labels strictly inside the local `manifest.json` (Envoy and the WAF nodes strip `X-Corpus-Label`, and the WAF nodes strip `X-RuleGate-Run`), and writes `manifest.json`, `observations.json`, `report.json`, `report.md` and a completion digest file under `reports/<run_id>/`.

Exit codes and precedence:
- `FAIL` (`1`): confirmed `block->allow` regression on any labeled `attack` sample (`new_leak_detected`), or (when data is complete) a breached FP or latency budget or a client HTTP 5xx response.
- `INCONCLUSIVE` (`2`): missing both or single-side observations, timeout, HTTP `409` conflict, cross-run trace reuse or manifest mismatch, duplicate manifest trace, mixed or unexpected policy version, engine error, invalid pair, node telemetry drop (`queue_full`, `send_failed`, `send_rejected`, `send_conflict`), client transport error, missing denominator, or insufficient valid paired samples.
- `PASS` (`0`): complete, conflict-free, single-version observations meeting sample minimums and configured budgets.

Latency reporting uses the **nearest-rank** quantile (`sorted[ceil(p / 100 * n) - 1]`) separately for baseline WAF evaluation, canary WAF evaluation, `allow->allow` subsets, per-request delta (`canary - baseline`), and primary-path client end-to-end latency. Marginal tail shift `p99(canary) - p99(baseline)` is reported separately from `p99(canary - baseline)` because the tail traces on each node need not coincide.

Live replays save the gate budget, HTTP status counts, transport errors, per-trace client timings, timeout and trace reuse records, load measurements, and available node counter deltas in the local manifest. `evaluate` combines this evidence with the supplied or current collector observations. Explicit budget options override individual saved settings. An explicit `--stats-delta` replaces the saved counters. Older manifests use CLI defaults and can only reproduce metrics supported by the available evidence.

## Review new false positives

The JSON and Markdown reports group valid benign `allow->block` pairs by HTTP method, route label, baseline and canary policy digests, and the set of canary rule IDs with positive severity. CRS rule `949110` is excluded from this set because it evaluates the blocking threshold. JSON includes the opaque trace IDs for follow-up with the collector.

For each group, the report shows the number of protected samples expected on the same method and route, the number paired under the same policy digests, and the number of those pairs blocked by canary with at least one matching candidate rule. A protected trace contributes at most once to the overlap count. Zero overlap describes the available fixtures. Check the manifest coverage and run integrity before drawing conclusions.

Use the review status to guide follow-up. `scope_unresolved` requires an exact route and both policy versions. `rule_evidence_missing` requires telemetry with redacted rule metadata. `field_attribution_required` calls for a local, isolated replay to confirm the specific field and compare protection coverage before drafting a policy change. The reports provide evidence for manual review.

### Check a proposed review scope

```sh
python3 scripts/gate_cli.py review --report reports/<run_id>/report.json --scope scope.json
```

Set each of these fields in the scope JSON.

- `run_id` and `false_positive_trace_id` identify the source run and one benign `allow->block` trace.
- `method`, `path`, `json_field`, and `rule_id` name one `POST` to `/api/v1/articles` or `/api/v1/orders`, one literal top-level JSON field, and one numeric rule ID.
- `policy_versions` contains the full `baseline` and `canary` digests from the run.
- `protected_field_trace_ids` lists protected traces the reviewer has confirmed cover that field. Use an empty list while field coverage is unverified. The checker verifies each listed trace against the canary blocks for the exact rule, method, route, and policy versions. Field confirmation comes from the reviewer's fixture evidence.

The command prints JSON and exits `0` for `REVIEWABLE`, `1` for `HOLD`, or `2` for `INVALID_INPUT`. A source run can be reviewable after a false positive budget failure if the telemetry is complete and the scoped protection evidence is present. A protection regression or missing evidence puts the scope on hold. Reviewable scopes can proceed to human review. For older reports, rerun `evaluate` to populate `protected_blocked_trace_ids_by_rule`.

## Revalidate a candidate and its rollback

In an isolated lab stack, use `gate_cli.py run` with the same fixture file and gate budget before loading the proposed policy, after loading it, and after restoring the reference policy. Use `--docker-stats` to capture the active policy versions and telemetry counter deltas. Each run stores a digest of the corpus file and the two verdicts per fixture in corpus order, with opaque trace IDs.

```sh
python3 scripts/gate_cli.py revalidate \
  --reference reports/<reference_run>/report.json \
  --candidate reports/<candidate_run>/report.json \
  --rollback reports/<rollback_run>/report.json
```

Omit `--rollback` to compare just the reference and candidate. The comparison requires distinct, complete runs with the same corpus, workload settings, baseline policy, baseline verdicts, and budgets. It reports protection lost by the candidate, newly blocked benign fixtures, and resolved benign blocks separately. By default, zero new benign blocks are allowed even when other blocks were resolved. For a manual comparison, `--max-new-benign-blocks` sets that count budget. The PR check uses zero. With rollback evidence, the check verifies the restored digest and every fixture verdict against the reference.

The command prints JSON with `PASS` (`0`), `FAIL` (`1`), or `INCONCLUSIVE` (`2`). A candidate gate failure, a lost protected block, a breached benign block budget, a confirmed rollback mismatch, or a rollback HTTP 5xx produces `FAIL`. Missing or incomparable evidence, including an HTTP 5xx in the reference run, produces `INCONCLUSIVE`. Replay with the current CLI to obtain client outcomes and fixture evidence for older runs. Interpret results within the coverage of the replayed fixture set.

### PR canary policy check

The PR workflow starts the lab with a read-only bind mount to a staged canary policy directory. The check uses the PR checkout's runtime and the same baseline policy bytes as the base commit. It replays the base and PR canary policies on the base commit's boundary and full synthetic corpora and any changed checkout versions, then verifies a rollback when the canary policy bytes changed. For the first PR from a base without a boundary corpus, the check records that it used the checkout's boundary corpus. A baseline policy change requires separate review and returns `INCONCLUSIVE`.

For a local run, start a disposable Compose lab with `RULEGATE_CANARY_POLICY_DIR` set to a separate directory containing the candidate `policy.conf`. The script verifies that the running canary mounts that directory read-only and discovers the lab's loopback ports from Compose. It restores the staged candidate when it finishes. Reports and the base commit reference are saved under `reports/pr-policy/`.

```sh
python3 scripts/pr_policy_check.py --base <local-base-commit> --policy-dir "$RULEGATE_CANARY_POLICY_DIR"
```

## Measure local replay under load

With a local lab stack running, use `make gate-load` to send 200 requests per profile over the same eight boundary fixtures, first serially and then with up to eight requests in flight. Each request has a new trace ID. Use `gate_cli.py run --repeat N --concurrency N --docker-stats` to set the number of passes and maximum concurrency. Repeated and concurrent replay use loopback IP endpoints and report redirects as HTTP responses.

Reports show HTTP status counts, transport errors, client attempt rate, and trace collection time. Attempt rate divides the number of attempts by elapsed dispatch time. Client latency covers completed HTTP responses from dispatch through reading the response, and uses the same nearest-rank percentiles as WAF timing. The replay timeout is a total budget covering setup, dispatch, delivery, collection, evaluation and publication. On POSIX the command also interrupts slow streaming responses and handles SIGTERM. A cancelled or expired run that has reserved a directory records its last phase in `incomplete.json` and exits 2. An uncatchable SIGKILL can leave only an unfinished directory. Treat the absence of `complete.json` as incomplete evidence. Docker stats provide per-node counter deltas for checking queue fullness and telemetry delivery. A counter decrease, deadline miss, or client transport error makes the measurements inconclusive. An observed HTTP 5xx fails the profile when the other evidence is complete.

Record the machine, Docker resources, policy digests, corpus, and sample count alongside measurements. The profiles describe this closed-loop synthetic replay on its test host.

## Design boundaries

- **Ingress** accepts `/api/v1/` routes only, generates `X-Request-ID` when `X-Trace-ID` is absent, preserves `Host` on mirrored requests (`disable_shadow_host_suffix_append: true`), strips `x-corpus-label`, and returns `404` for all non-API paths (including admin paths).
- **WAF nodes** inspect headers and request bodies up to 1 MiB (`>1 MiB` returns `413` and emits `verdict: "error"`). Under `@coraza.conf-recommended`, rule `200001` parses `application/json` bodies into `ARGS` rather than `REQUEST_BODY`; form bodies populate `REQUEST_BODY`. Embedded `coraza-coreruleset/v4 v4.25.0` bundles OWASP CRS `4.25.0`. There is no response inspection.
- **Telemetry** uses a bounded queue (`1024`) with atomic drop/send/conflict/reload counters exposed on loopback `GET /stats`. Only opaque IDs, route names, methods, policy digests, verdicts, timings, rule IDs, `inbound_anomaly_score` (from CRS `TX:blocking_inbound_anomaly_score`), and redacted static `rule_meta` (`id`, `phase`, `severity`, allowlisted taxonomy `tags`) leave the WAF nodes. Raw matched data, messages, URIs, query strings, cookies, and request bodies are never stored.
- **Control plane** stores immutable observations per `(trace, node)` in SQLite WAL, accepts identical retries, rejects conflicting observations with HTTP `409`, and persists conflict counts in a separate `conflicts` table (without storing conflicting payloads) so gate reports detect conflicts. `app` exposes aggregate-only `GET /_stats` on the internal `primary` network for body-hash and header-stripping checks; `sink` stays stateless (`204 No Content`).
- **Scope limits** Synthetic corpora validate plumbing, PL1/PL2 rule separation, and gate mechanics. Do not cite synthetic marker or CRS fixture results as real-world FPR or exploit detection rates.
- **CI** `.github/workflows/checks.yml` configures unit tests, builds, and smoke/reload checks. PRs use the staged policy comparison and push runs use `make gate-boundary`. Policy scope checks run locally through the review CLI.
