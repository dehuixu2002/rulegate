"""Finite policy experiments for the RuleGate lab's own marker rule only."""

from contracts import ROUTES, ROUTE_HASH, digest
from gate import has_complete_pairs

SCOPE = {"method": "POST", "path": "/api/v1/articles", "json_field": "body", "rule_id": 100031}
# Only trusted registry constants enter the policy. Request data and submitted
# scopes are never interpolated. The default is to enforce the reference rule.
_SHAPE = "{method}:{path}:{json_field}".format(**SCOPE)
_PROTECTION = 'SecRule ARGS "@streq RG-DEMO-PROTECT" "id:100032,phase:2,deny,status:403,nolog,severity:2"'
_REVIEW = 'ARGS|REQUEST_HEADERS:X-Lab-Marker "@streq RG-DEMO-REVIEW"'
_DENY = "id:100031,phase:2,deny,status:403,nolog,severity:2"
REFERENCE = f'''{_PROTECTION}
SecRule {_REVIEW} "{_DENY}"
'''.encode()
CANDIDATE = f'''{_PROTECTION}
SecRule TX:rulegate_shape "@streq {_SHAPE}" "id:100033,phase:1,pass,nolog,t:none,chain"
    SecRule &REQUEST_HEADERS:X-Lab-Marker "@eq 0" "t:none,setvar:tx.rulegate_review_scope=1"
SecRule &TX:rulegate_review_scope "@eq 0" "{_DENY},chain"
    SecRule {_REVIEW} "t:none"
'''.encode()


REGISTRY = {
    "version": 3,
    "scope": SCOPE,
    "corpus": "289692feb30e0a03fb2ece2a30565d31ba7d42de43534d15643ffc4874bf1d04",
    "template": CANDIDATE.decode(),
    "reference": REFERENCE.decode(),
}


def propose(report, scope):
    reasons = []
    plan = {
        "generator": "lab-v3",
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
        or route.get("method") != SCOPE["method"]
        or SCOPE["json_field"] not in route.get("fields", [])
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
        or SCOPE["rule_id"] not in target.get("canary_rules", [])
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
