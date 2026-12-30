from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field


Label = Literal["attack", "benign"]
Outcome = Literal["TP", "FN", "FP", "TN", "ERROR", "INCONCLUSIVE"]
ParanoiaLevel = Literal[1, 2, 3, 4]


class CorpusRequest(BaseModel):
    id: str
    corpus: str = "day1-smoke"
    label: Label
    category: str
    method: str = "GET"
    path: str
    query: dict[str, str] = Field(default_factory=dict)
    query_params: list[tuple[str, str]] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | dict[str, Any] | None = None
    content_type: str | None = None
    expected_app_status: int = 200
    body_available: bool = True
    import_warnings: list[str] = Field(default_factory=list)
    source: str = "day1-synthetic"
    tags: list[str] = Field(default_factory=list)
    notes: str = ""


class WafConfig(BaseModel):
    config_id: str
    engine: str = "nginx-modsecurity-v3"
    modsecurity_version: str = ""
    loaded_rules_count: int | None = None
    container_started_at: str = ""
    waf_image: str = "owasp/modsecurity-crs:nginx"
    waf_image_digest: str = ""
    crs_version: str = "unknown"
    blocking_paranoia_level: ParanoiaLevel = 1
    detection_paranoia_level: ParanoiaLevel = 1
    inbound_anomaly_threshold: int = 5
    outbound_anomaly_threshold: int = 4
    rule_engine: str = "On"
    audit_engine: str = "On"
    exclusions_before_crs: list[str] = Field(default_factory=list)
    exclusions_after_crs: list[str] = Field(default_factory=list)
    exclusions_before_crs_sha256: str = ""
    exclusions_after_crs_sha256: str = ""
    exclusions_before_crs_content: str = ""
    exclusions_after_crs_content: str = ""
    allowed_methods: str = "GET HEAD POST PUT PATCH DELETE OPTIONS"
    verified_against_container: bool = False
    verification_warnings: list[str] = Field(default_factory=list)

    @property
    def config_hash(self) -> str:
        payload = self.model_dump(mode="json")
        # Hash effective WAF behavior, excluding labels and verification metadata.
        for key in ("config_id", "verified_against_container", "verification_warnings", "container_started_at"):
            payload.pop(key, None)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    def snapshot(self) -> dict[str, Any]:
        data = self.model_dump(mode="json")
        data["config_hash"] = self.config_hash
        return data


class RuleMatch(BaseModel):
    rule_id: str
    message: str = ""
    severity: str = ""
    paranoia_level: int | None = None
    variable: str = ""
    matched_data: str = ""
    tags: list[str] = Field(default_factory=list)
    file: str = ""
    line: str = ""


class AuditTransaction(BaseModel):
    transaction_id: str
    lab_request_id: str | None = None
    timestamp: str = ""
    method: str = ""
    uri: str = ""
    response_status: int | None = None
    interrupted: bool = False
    disruptive_action: bool = False
    blocking_rule_ids: list[str] = Field(default_factory=list)
    inbound_anomaly_score: int = 0
    outbound_anomaly_score: int = 0
    score_estimated: bool = False
    matched_rules: list[RuleMatch] = Field(default_factory=list)
    raw_messages_count: int = 0


class RequestResult(BaseModel):
    request_id: str
    lab_trace_id: str
    label: Label
    category: str
    method: str
    path: str
    baseline_status: int | None = None
    baseline_latency_ms: float | None = None
    waf_status: int | None = None
    waf_latency_ms: float | None = None
    latency_overhead_ms: float | None = None
    blocked: bool = False
    outcome: Outcome
    classification_reason: str = ""
    error: str | None = None
    audit_transaction_id: str | None = None
    inbound_anomaly_score: int = 0
    outbound_anomaly_score: int = 0
    score_estimated: bool = False
    matched_rules: list[RuleMatch] = Field(default_factory=list)
    request_snapshot: dict[str, Any] | None = None


class RunSummary(BaseModel):
    total_requests: int
    attacks_total: int
    benign_total: int
    valid_attacks_total: int = 0
    valid_benign_total: int = 0
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    errors_count: int = 0
    inconclusive_count: int = 0
    detection_rate: float | None = None
    false_positive_rate: float | None = None
    avg_baseline_latency_ms: float | None = None
    avg_waf_latency_ms: float | None = None
    avg_overhead_ms: float | None = None
    p50_overhead_ms: float | None = None
    p95_overhead_ms: float | None = None
    p99_overhead_ms: float | None = None
    audit_matched_requests: int = 0
    audit_unmatched_requests: int = 0
    audit_coverage: float | None = None
    estimated_score_count: int = 0
    top_triggered_rules: list[dict[str, Any]] = Field(default_factory=list)
    top_fp_rules: list[dict[str, Any]] = Field(default_factory=list)
    rule_metrics: list[dict[str, Any]] = Field(default_factory=list)
    by_paranoia_level: dict[str, dict[str, int]] = Field(default_factory=dict)
    by_category: dict[str, dict[str, Any]] = Field(default_factory=dict)


class RunRecord(BaseModel):
    run_id: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    corpus_name: str
    config: dict[str, Any]
    target_waf_url: str
    target_app_url: str
    summary: RunSummary
    results: list[RequestResult]
