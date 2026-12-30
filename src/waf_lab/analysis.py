from __future__ import annotations

from collections import defaultdict
import difflib
from typing import Any

SCORE_ONLY_RULE_IDS = {"949110", "959100", "980130", "980140"}

_CONFIG_DIFF_FIELDS = [
    "config_id",
    "config_hash",
    "engine",
    "modsecurity_version",
    "loaded_rules_count",
    "waf_image_digest",
    "crs_version",
    "blocking_paranoia_level",
    "detection_paranoia_level",
    "inbound_anomaly_threshold",
    "outbound_anomaly_threshold",
    "rule_engine",
    "audit_engine",
    "allowed_methods",
    "exclusions_before_crs_sha256",
    "exclusions_after_crs_sha256",
    "exclusions_before_crs",
    "exclusions_after_crs",
    "verified_against_container",
]


def _delta(before: float | int | None, after: float | int | None) -> float | None:
    if before is None or after is None:
        return None
    return round(float(after) - float(before), 4)


def _unique_rule_ids(result: dict[str, Any]) -> list[str]:
    seen: list[str] = []
    for match in result.get("matched_rules") or []:
        rid = str(match.get("rule_id") or "").strip()
        if rid and rid not in SCORE_ONLY_RULE_IDS and rid not in seen:
            seen.append(rid)
    return seen


def diff_runs(base_run: dict[str, Any], target_run: dict[str, Any]) -> dict[str, Any]:
    """Compare two stored runs: config diff, metric deltas, and per-request regressions."""
    cfg_a = base_run.get("config") or {}
    cfg_b = target_run.get("config") or {}

    config_diff = []
    for field in _CONFIG_DIFF_FIELDS:
        val_a = cfg_a.get(field)
        val_b = cfg_b.get(field)
        if val_a != val_b:
            config_diff.append({"field": field, "before": val_a, "after": val_b})

    sum_a = base_run.get("summary") or {}
    sum_b = target_run.get("summary") or {}

    metric_deltas = {
        "detection_rate": {
            "before": sum_a.get("detection_rate"),
            "after": sum_b.get("detection_rate"),
            "delta": _delta(sum_a.get("detection_rate"), sum_b.get("detection_rate")),
        },
        "false_positive_rate": {
            "before": sum_a.get("false_positive_rate"),
            "after": sum_b.get("false_positive_rate"),
            "delta": _delta(sum_a.get("false_positive_rate"), sum_b.get("false_positive_rate")),
        },
        "true_positives": {
            "before": sum_a.get("true_positives"),
            "after": sum_b.get("true_positives"),
            "delta": _delta(sum_a.get("true_positives"), sum_b.get("true_positives")),
        },
        "false_negatives": {
            "before": sum_a.get("false_negatives"),
            "after": sum_b.get("false_negatives"),
            "delta": _delta(sum_a.get("false_negatives"), sum_b.get("false_negatives")),
        },
        "false_positives": {
            "before": sum_a.get("false_positives"),
            "after": sum_b.get("false_positives"),
            "delta": _delta(sum_a.get("false_positives"), sum_b.get("false_positives")),
        },
        "avg_overhead_ms": {
            "before": sum_a.get("avg_overhead_ms"),
            "after": sum_b.get("avg_overhead_ms"),
            "delta": _delta(sum_a.get("avg_overhead_ms"), sum_b.get("avg_overhead_ms")),
        },
        "p95_overhead_ms": {
            "before": sum_a.get("p95_overhead_ms"),
            "after": sum_b.get("p95_overhead_ms"),
            "delta": _delta(sum_a.get("p95_overhead_ms"), sum_b.get("p95_overhead_ms")),
        },
        "errors_count": {
            "before": sum_a.get("errors_count", 0),
            "after": sum_b.get("errors_count", 0),
            "delta": _delta(sum_a.get("errors_count", 0), sum_b.get("errors_count", 0)),
        },
        "inconclusive_count": {
            "before": sum_a.get("inconclusive_count", 0),
            "after": sum_b.get("inconclusive_count", 0),
            "delta": _delta(sum_a.get("inconclusive_count", 0), sum_b.get("inconclusive_count", 0)),
        },
    }

    before_excl_diff = list(
        difflib.unified_diff(
            (cfg_a.get("exclusions_before_crs_content") or "").splitlines(),
            (cfg_b.get("exclusions_before_crs_content") or "").splitlines(),
            fromfile="before:REQUEST-900",
            tofile="after:REQUEST-900",
            lineterm="",
        )
    )
    after_excl_diff = list(
        difflib.unified_diff(
            (cfg_a.get("exclusions_after_crs_content") or "").splitlines(),
            (cfg_b.get("exclusions_after_crs_content") or "").splitlines(),
            fromfile="before:RESPONSE-999",
            tofile="after:RESPONSE-999",
            lineterm="",
        )
    )

    cats_a = sum_a.get("by_category") or {}
    cats_b = sum_b.get("by_category") or {}
    all_cats = sorted(set(cats_a) | set(cats_b))
    category_deltas = []
    for cat in all_cats:
        ca = cats_a.get(cat) or {}
        cb = cats_b.get(cat) or {}
        dr_d = _delta(ca.get("detection_rate"), cb.get("detection_rate"))
        fpr_d = _delta(ca.get("false_positive_rate"), cb.get("false_positive_rate"))
        category_deltas.append(
            {
                "category": cat,
                "before_dr": ca.get("detection_rate"),
                "after_dr": cb.get("detection_rate"),
                "dr_delta": dr_d,
                "before_fpr": ca.get("false_positive_rate"),
                "after_fpr": cb.get("false_positive_rate"),
                "fpr_delta": fpr_d,
                "before_fp": ca.get("FP", 0),
                "after_fp": cb.get("FP", 0),
                "before_fn": ca.get("FN", 0),
                "after_fn": cb.get("FN", 0),
            }
        )

    map_a = {r["request_id"]: r for r in base_run.get("results") or []}
    map_b = {r["request_id"]: r for r in target_run.get("results") or []}
    shared_ids = sorted(set(map_a) & set(map_b))

    newly_caught_attacks = []
    newly_missed_attacks = []
    new_false_positives = []
    resolved_false_positives = []
    changed_rules = []

    for req_id in shared_ids:
        ra = map_a[req_id]
        rb = map_b[req_id]
        oa = ra["outcome"]
        ob = rb["outcome"]
        rules_a = _unique_rule_ids(ra)
        rules_b = _unique_rule_ids(rb)

        entry = {
            "request_id": req_id,
            "label": rb["label"],
            "category": rb["category"],
            "method": rb["method"],
            "path": rb["path"],
            "before_outcome": oa,
            "after_outcome": ob,
            "before_score": ra["inbound_anomaly_score"],
            "after_score": rb["inbound_anomaly_score"],
            "before_rules": rules_a,
            "after_rules": rules_b,
        }

        if oa == "FN" and ob == "TP":
            newly_caught_attacks.append(entry)
        elif oa == "TP" and ob == "FN":
            newly_missed_attacks.append(entry)
        elif oa == "TN" and ob == "FP":
            new_false_positives.append(entry)
        elif oa == "FP" and ob == "TN":
            resolved_false_positives.append(entry)
        elif rules_a != rules_b:
            changed_rules.append(entry)

    return {
        "base_run_id": base_run["run_id"],
        "target_run_id": target_run["run_id"],
        "shared_requests": len(shared_ids),
        "only_in_base": len(set(map_a) - set(map_b)),
        "only_in_target": len(set(map_b) - set(map_a)),
        "config_diff": config_diff,
        "exclusions_diff": {
            "before_crs": before_excl_diff,
            "after_crs": after_excl_diff,
        },
        "metric_deltas": metric_deltas,
        "category_deltas": category_deltas,
        "request_changes": {
            "newly_caught_attacks": newly_caught_attacks,
            "newly_missed_attacks": newly_missed_attacks,
            "new_false_positives": new_false_positives,
            "resolved_false_positives": resolved_false_positives,
            "changed_rules_count": len(changed_rules),
            "changed_rules": changed_rules[:50],
        },
    }


def _clean_modsec_target(variable: str) -> str:
    """Normalize ModSecurity variable strings for exclusion directives."""
    return variable.strip()


def suggest_exclusions(run: dict[str, Any]) -> list[dict[str, Any]]:
    """Generate narrow, justified ModSecurity exclusion snippets for false positives."""
    results = run.get("results") or []

    # Map rule_id -> TP attack request IDs so we can quantify protection overlap.
    tp_by_rule: dict[str, set[str]] = defaultdict(set)
    for res in results:
        if res.get("outcome") == "TP":
            for match in res.get("matched_rules") or []:
                rid = str(match.get("rule_id") or "").strip()
                if rid and rid not in SCORE_ONLY_RULE_IDS:
                    tp_by_rule[rid].add(res["request_id"])

    # Group FP rule triggers by (rule_id, path, variable) for route-and-field scoping.
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for res in results:
        if res.get("outcome") != "FP":
            continue
        for match in res.get("matched_rules") or []:
            rid = str(match.get("rule_id") or "").strip()
            if not rid or rid in SCORE_ONLY_RULE_IDS:
                continue
            variable = _clean_modsec_target(str(match.get("variable") or ""))
            path = str(res.get("path") or "/")
            key = (rid, path, variable)
            if key not in grouped:
                grouped[key] = {
                    "rule_id": rid,
                    "path": path,
                    "variable": variable,
                    "message": str(match.get("message") or ""),
                    "paranoia_level": match.get("paranoia_level"),
                    "severity": str(match.get("severity") or ""),
                    "file": str(match.get("file") or ""),
                    "fp_requests": [],
                }
            if res["request_id"] not in grouped[key]["fp_requests"]:
                grouped[key]["fp_requests"].append(res["request_id"])

    suggestions: list[dict[str, Any]] = []
    local_id = 100100

    for item in sorted(grouped.values(), key=lambda x: (-len(x["fp_requests"]), x["rule_id"], x["path"])):
        rid = item["rule_id"]
        path = item["path"]
        variable = item["variable"]
        fp_reqs = item["fp_requests"]
        tp_overlap = sorted(tp_by_rule.get(rid, set()))

        if rid == "911100":
            placement = ".env / docker-compose.yml (ALLOWED_METHODS)"
            snippet = "ALLOWED_METHODS=GET HEAD POST PUT PATCH DELETE OPTIONS"
            risk = "low"
            justification = (
                f"CRS rule 911100 blocked {len(fp_reqs)} benign request(s) ({', '.join(fp_reqs)}) "
                f"on `{path}` because the HTTP method is outside the default CRS allowlist "
                "(GET HEAD POST OPTIONS). Expand `ALLOWED_METHODS` to include only the REST verbs "
                "your application actually serves rather than disabling rule 911100."
            )
        elif rid == "920350":
            placement = "Client / runner Host header configuration"
            snippet = "# Use a DNS hostname (e.g. localhost:8088 or app.example.com) instead of a raw IP."
            risk = "low"
            justification = (
                f"CRS rule 920350 added warning anomaly score (+3) on {len(fp_reqs)} benign request(s) "
                "because the Host header was a numeric IP address. Fix the hostname in production or "
                "replay tooling rather than removing the rule."
            )
        elif variable:
            placement = "lab/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"
            local_id += 1
            snippet = (
                f'SecRule REQUEST_URI "@streq {path}" \\\n'
                f'    "id:{local_id},phase:2,pass,nolog,\\\n'
                f'    ctl:ruleRemoveTargetById={rid};{variable}"'
            )
            risk = "medium" if tp_overlap else "low"
            overlap_note = (
                f"Note: rule {rid} also helped block {len(tp_overlap)} true attack(s) "
                f"({', '.join(tp_overlap[:4])}{'...' if len(tp_overlap) > 4 else ''}). "
                "Scoping to this exact route and field keeps protection active everywhere else."
                if tp_overlap
                else f"Rule {rid} did not solely carry any TP attacks in this run, though scoping to `{path}` and `{variable}` is still strongly preferred."
            )
            justification = (
                f"Benign request(s) {', '.join(fp_reqs)} triggered CRS rule {rid} "
                f"({item['message'] or 'rule match'}) inside `{variable}` on `{path}`. "
                f"Applying a phase-2 `ctl:ruleRemoveTargetById` rule in `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` "
                f"carves out only that single parameter on that single endpoint. {overlap_note}"
            )
        else:
            placement = "lab/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"
            local_id += 1
            snippet = (
                f'SecRule REQUEST_URI "@streq {path}" \\\n'
                f'    "id:{local_id},phase:2,pass,nolog,\\\n'
                f'    ctl:ruleRemoveById={rid}"'
            )
            risk = "high" if tp_overlap else "medium"
            justification = (
                f"Benign request(s) {', '.join(fp_reqs)} triggered CRS rule {rid} "
                f"({item['message'] or 'rule match'}) on `{path}`, and no specific matched variable "
                "was extracted from the audit log. Verify the exact variable manually before deploying; "
                f"this rule overlaps with {len(tp_overlap)} true attack detection(s) in this run."
            )

        suggestions.append(
            {
                "rule_id": rid,
                "message": item["message"],
                "paranoia_level": item["paranoia_level"],
                "path": path,
                "variable": variable or "(unspecified)",
                "fp_count": len(fp_reqs),
                "fp_requests": fp_reqs,
                "tp_overlap_count": len(tp_overlap),
                "tp_overlap_sample": tp_overlap[:5],
                "risk": risk,
                "placement": placement,
                "snippet": snippet,
                "justification": justification,
            }
        )

    return suggestions
