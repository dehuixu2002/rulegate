"""Finite policy experiments for the RuleGate lab's own marker rule only."""

from contracts import ROUTES, ROUTE_HASH, digest, require
from gate import has_complete_pairs

SCOPE = {"method": "POST", "path": "/api/v1/articles", "json_field": "body", "rule_id": 100031}
REFERENCE = b"""# rulegate-lab-demo-v1
SecRule ARGS "@streq RG-DEMO-PROTECT" "id:100032,phase:2,deny,status:403,nolog,severity:2"
SecRule ARGS|REQUEST_HEADERS:X-Lab-Marker "@streq RG-DEMO-REVIEW" "id:100031,phase:2,deny,status:403,nolog,severity:2"
"""
CANDIDATE = REFERENCE.replace(
    b'SecRule ARGS|REQUEST_HEADERS:X-Lab-Marker "@streq RG-DEMO-REVIEW" "id:100031,phase:2,deny,status:403,nolog,severity:2"',
    b'''SecRule REQUEST_HEADERS:X-RuleGate-Shape "!@streq article-body" "id:100031,phase:2,deny,status:403,nolog,severity:2,chain"
    SecRule ARGS|REQUEST_HEADERS:X-Lab-Marker "@streq RG-DEMO-REVIEW" "t:none"''',
)


REGISTRY = {
    "version": 2,
    "scope": SCOPE,
    "corpus": "289692feb30e0a03fb2ece2a30565d31ba7d42de43534d15643ffc4874bf1d04",
    "template": CANDIDATE.decode(),
    "reference": REFERENCE.decode(),
}


def propose(report, scope):
    reasons = []
    plan = {
        "generator": "lab-v2",
        "registry_digest": digest(REGISTRY),
        "run_id": report.get("run_id"),
        "revision": (report.get("collection") or {}).get("revision"),
        "artifact_digest": report.get("artifact_digest"),
        "evaluator": report.get("evaluator"),
        "status": "HOLD",
        "reasons": reasons,
        "routes_sha256": ROUTE_HASH,
        "source": report.get("evidence_sha256"),
        "corpus_sha256": report.get("corpus_sha256"),
        "build_sha256": report.get("build_sha256"),
        "rollback": report.get("policy_versions", {}).get("observed"),
        "expired_by": ["policy_change", "build_change", "route_change", "corpus_change", "revision_change"],
        "templates": {"no_change": "target_remains_blocked", "wider": "outside_allowlist"},
    }
    route = ROUTES.get("articles", {})
    if (
        scope != SCOPE
        or route.get("path") != SCOPE["path"]
        or route.get("method") != "POST"
        or "body" not in route.get("fields", [])
        or "application/json" not in route.get("media", [])
    ):
        reasons.append("outside_lab_allowlist")
    if scope.get("rule_id") == 932236:
        reasons.append("no_independent_field_protection_evidence")
    if (
        report.get("schema") != 2
        or not report.get("collection")
        or report.get("diagnostic")
        or not has_complete_pairs(report.get("counts"))
        or report.get("routes_sha256") != ROUTE_HASH
        or not plan["source"]
        or not plan["build_sha256"]
        or not plan["artifact_digest"]
        or plan["evaluator"] != "gate-v2"
        or plan["revision"] is None
    ):
        reasons.append("unverified_evidence")
    rows = {f["fixture_id"]: f for f in report.get("fixture_results", [])}
    target = rows.get("target", {})
    if (
        report.get("corpus_name") != "lab_demo"
        or report.get("decision") != "FAIL"
        or report["metrics"]["benign"]["new_fp"] != 1
        or report["metrics"]["benign"]["denominator"] != 2
        or report["http_mismatches"]
        or report["required_misses"]
        or any(r.split(":")[0] != "delta_fpr_budget_exceeded" for r in report["reasons"])
        or target.get("canary") != "block"
        or target.get("label") != "benign"
        or target.get("media") != "application/json"
        or target.get("route") != "articles"
        or 100031 not in target.get("canary_rules", [])
        or rows.get("clean", {}).get("canary") != "allow"
        or report["metrics"]["attack"]["canary_fn"]
    ):
        reasons.append("demo_preconditions_missing")
    if (
        report.get("corpus_sha256") != REGISTRY["corpus"]
        or len(rows) != 12
        or 100032 not in rows.get("independent", {}).get("canary_rules", [])
    ):
        reasons.append("unregistered_demo_contract")
    if not reasons:
        plan.update(
            status="PREVIEW",
            scope=SCOPE,
            media="application/json",
            template="single-key-body",
            template_id=digest([SCOPE, CANDIDATE.decode()]),
            candidate_id=digest([plan, SCOPE, "application/json"]),
            remaining_risk="Synthetic markers only. Human review required.",
        )
    return plan
