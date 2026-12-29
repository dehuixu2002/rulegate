# RuleGate

Compare two Web Application Firewall policies against the same HTTP request. Envoy returns the baseline response and mirrors a copy to a candidate. Only the baseline can reach the mock business API.

The local lab measures protection, false positives, and latency across two policies. Reports include per-fixture verdict changes, delivery checks, scoped review evidence, and rollback verification.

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
    Gate -->|poll + conflicts| Control
    Gate -->|stats delta| B
    Gate -->|stats delta| C
```

## Run the acceptance suite

Use Python 3.13, Docker Compose v2, and Make. From the repository root run

```sh
make setup
make acceptance
```

The suite runs the Python tests, builds the WAF with Go vet and tests, and starts an isolated Compose project with random loopback ports. It checks seven replays across the boundary corpus, a deliberately stricter test policy, rollback, the full synthetic corpus, an article field control, and two load profiles. It removes the disposable stack and its data volume on exit. Look under `reports/rulegate-accept-*/` for `summary.json`, the comparison, review scope, and individual gate reports.

The current acceptance contract expects the deliberately stricter policy to fail and the original verdicts to return after rollback. It also expects the known `benign-33` false positive. A successful exercise produces `acceptance: PASS` alongside `release_gate: FAIL`. Use `make gate` on a running lab for the release decision. Changes to the known regression require reviewing the fixture expectations.

The article corpus pairs a harmless rule-preservation fixture with a clean control differing only in the JSON `body` value. The protected label marks an expected synthetic detection. The check requires a canary block with rule 932236 and a clean control that passes. `REVIEWABLE` means that the local evidence can be assessed by a person. The lab keeps the original policy in effect and the production protection impact remains unknown.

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

Each run generates a fresh `run_id` and fresh `trace_id` per manifest item, keeps ground-truth labels strictly inside the local `manifest.json` (Envoy and the WAF nodes strip `X-Corpus-Label`, and the WAF nodes strip `X-RuleGate-Run`), and writes `manifest.json`, `report.json`, and `report.md` under `reports/<run_id>/`.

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

The PR workflow starts the lab with a read-only bind mount to a staged canary policy directory. The check uses the PR checkout's runtime and the same baseline policy bytes as the base commit. It replays the base and PR canary policies on the base commit's boundary corpus, then verifies a rollback when the canary policy bytes changed. For the first PR from a base without a boundary corpus, the check records that it used the checkout's boundary corpus. A baseline policy change requires separate review and returns `INCONCLUSIVE`.

For a local run, start a disposable Compose lab with `RULEGATE_CANARY_POLICY_DIR` set to a separate directory containing the candidate `policy.conf`. The script verifies that the running canary mounts that directory read-only and discovers the lab's loopback ports from Compose. It restores the staged candidate when it finishes. Reports and the base commit reference are saved under `reports/pr-policy/`.

```sh
python3 scripts/pr_policy_check.py --base <local-base-commit> --policy-dir "$RULEGATE_CANARY_POLICY_DIR"
```

## Measure local replay under load

With a local lab stack running, use `make gate-load` to send 200 requests per profile over the same eight boundary fixtures, first serially and then with up to eight requests in flight. Each request has a new trace ID. Use `gate_cli.py run --repeat N --concurrency N --docker-stats` to set the number of passes and maximum concurrency. Repeated and concurrent replay use loopback IP endpoints and report redirects as HTTP responses.

Reports show HTTP status counts, transport errors, client attempt rate, and trace collection time. Attempt rate divides the number of attempts by elapsed dispatch time. Client latency covers completed HTTP responses from dispatch through reading the response, and uses the same nearest-rank percentiles as WAF timing. Trace collection begins after dispatch and has a separate deadline. Docker stats provide per-node counter deltas for checking queue fullness and telemetry delivery. A counter decrease, deadline miss, or client transport error makes the measurements inconclusive. An observed HTTP 5xx fails the profile when the other evidence is complete.

Record the machine, Docker resources, policy digests, corpus, and sample count alongside measurements. The profiles describe this closed-loop synthetic replay on its test host.

## Design boundaries

- **Ingress** accepts `/api/v1/` routes only, generates `X-Request-ID` when `X-Trace-ID` is absent, preserves `Host` on mirrored requests (`disable_shadow_host_suffix_append: true`), strips `x-corpus-label`, and returns `404` for all non-API paths (including admin paths).
- **WAF nodes** inspect headers and request bodies up to 1 MiB (`>1 MiB` returns `413` and emits `verdict: "error"`). Under `@coraza.conf-recommended`, rule `200001` parses `application/json` bodies into `ARGS` rather than `REQUEST_BODY`; form bodies populate `REQUEST_BODY`. Embedded `coraza-coreruleset/v4 v4.25.0` bundles OWASP CRS `4.25.0`. There is no response inspection.
- **Telemetry** uses a bounded queue (`1024`) with atomic drop/send/conflict/reload counters exposed on loopback `GET /stats`. Only opaque IDs, route names, methods, policy digests, verdicts, timings, rule IDs, `inbound_anomaly_score` (from CRS `TX:blocking_inbound_anomaly_score`), and redacted static `rule_meta` (`id`, `phase`, `severity`, allowlisted taxonomy `tags`) leave the WAF nodes. Raw matched data, messages, URIs, query strings, cookies, and request bodies are never stored.
- **Control plane** stores immutable observations per `(trace, node)` in SQLite WAL, accepts identical retries, rejects conflicting observations with HTTP `409`, and persists conflict counts in a separate `conflicts` table (without storing conflicting payloads) so gate reports detect conflicts. `app` exposes aggregate-only `GET /_stats` on the internal `primary` network for body-hash and header-stripping checks; `sink` stays stateless (`204 No Content`).
- **Scope limits** Synthetic corpora validate plumbing, PL1/PL2 rule separation, and gate mechanics. Do not cite synthetic marker or CRS fixture results as real-world FPR or exploit detection rates.
- **CI** `.github/workflows/checks.yml` configures unit tests, builds, and smoke/reload checks. PRs use the staged policy comparison and push runs use `make gate-boundary`. Policy scope checks run locally through the review CLI.
