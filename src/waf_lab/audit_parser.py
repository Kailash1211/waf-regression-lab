from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import AuditTransaction, RuleMatch

# Example CRS anomaly messages:
# "Inbound Anomaly Score Exceeded (Total Score: 5)"
# "Outbound Anomaly Score Exceeded (Total Score: 4)"
_INBOUND_SCORE_RE = re.compile(
    r"Inbound Anomaly Score Exceeded\s*\(Total Score:\s*(\d+)\)",
    re.IGNORECASE,
)
_OUTBOUND_SCORE_RE = re.compile(
    r"Outbound Anomaly Score Exceeded\s*\(Total Score:\s*(\d+)\)",
    re.IGNORECASE,
)
# Matches ModSecurity detail strings like:
# "Matched Data: union select found within ARGS:q: 1' UNION SELECT 1--"
# "Matched Data: /../ found within REQUEST_URI_RAW: /api/files?path=../../../../etc/passwd"
_MATCHED_VAR_RE = re.compile(r"found within\s+([A-Z0-9_]+(?::[^\s:]+)?)", re.IGNORECASE)
_DISRUPTIVE_MSG_RE = re.compile(
    r"(inbound anomaly score exceeded|outbound anomaly score exceeded|access denied with code|disrupting transaction|connection closed)",
    re.IGNORECASE,
)
_BLOCKING_RULE_IDS = {"949110", "959100"}
_SCORE_RULE_IDS = {"949110", "959100", "980130", "980140"}
_SEVERITY_WEIGHTS = {
    "2": 5,
    "CRITICAL": 5,
    "3": 4,
    "ERROR": 4,
    "4": 3,
    "WARNING": 3,
    "5": 2,
    "NOTICE": 2,
}


def _get_header_ci(headers: dict[str, Any], name: str) -> str | None:
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            if isinstance(val, list):
                return str(val[0]) if val else None
            return str(val)
    return None


def _extract_paranoia_level(tags: list[str]) -> int | None:
    for tag in tags:
        if tag.startswith("paranoia-level/"):
            suffix = tag.split("/", 1)[1].strip()
            if suffix.isdigit():
                return int(suffix)
    return None


def _parse_rule_match(msg: dict[str, Any]) -> RuleMatch:
    details = msg.get("details") or {}
    raw_tags = details.get("tags") or []
    tags = [str(t) for t in raw_tags] if isinstance(raw_tags, list) else []

    data_text = str(details.get("data") or "")
    variable = ""
    match_var = _MATCHED_VAR_RE.search(data_text)
    if match_var:
        variable = match_var.group(1).strip()

    rule_id = str(details.get("ruleId") or "").strip()
    return RuleMatch(
        rule_id=rule_id,
        message=str(msg.get("message") or "").strip(),
        severity=str(details.get("severity") or "").strip(),
        paranoia_level=_extract_paranoia_level(tags),
        variable=variable,
        matched_data=data_text.strip(),
        tags=tags,
        file=str(details.get("file") or "").strip(),
        line=str(details.get("lineNumber") or "").strip(),
    )


def parse_audit_entry(entry: dict[str, Any], trace_header: str = "X-Lab-Request-ID") -> AuditTransaction:
    """Parse one ModSecurity v3 JSON audit log object into an AuditTransaction."""
    tx = entry.get("transaction") or {}
    req = tx.get("request") or {}
    resp = tx.get("response") or {}
    headers = req.get("headers") or {}
    raw_messages = tx.get("messages") or []

    matched_rules: list[RuleMatch] = []
    inbound_score = 0
    outbound_score = 0
    tx_interrupted_flag = tx.get("is_interrupted")
    has_explicit_flag = isinstance(tx_interrupted_flag, bool)
    interrupted = bool(tx_interrupted_flag) if has_explicit_flag else False
    disruptive_action = interrupted
    blocking_rule_ids: list[str] = []
    score_estimated = False
    has_direct_score_rule = False

    for raw_msg in raw_messages:
        if not isinstance(raw_msg, dict):
            continue
        rm = _parse_rule_match(raw_msg)
        matched_rules.append(rm)

        in_match = _INBOUND_SCORE_RE.search(rm.message)
        if in_match:
            inbound_score = max(inbound_score, int(in_match.group(1)))
            has_direct_score_rule = True
            if rm.rule_id == "949110" and (not has_explicit_flag or interrupted):
                interrupted = True
                disruptive_action = True
                if rm.rule_id not in blocking_rule_ids:
                    blocking_rule_ids.append(rm.rule_id)

        out_match = _OUTBOUND_SCORE_RE.search(rm.message)
        if out_match:
            outbound_score = max(outbound_score, int(out_match.group(1)))
            has_direct_score_rule = True
            if rm.rule_id == "959100" and (not has_explicit_flag or interrupted):
                interrupted = True
                disruptive_action = True
                if rm.rule_id not in blocking_rule_ids:
                    blocking_rule_ids.append(rm.rule_id)

    if inbound_score == 0 and not has_direct_score_rule and matched_rules:
        # CRS only emits rule 949110 once the threshold is exceeded; estimate
        # non-blocking inbound score from matched rule severities.
        estimated = sum(
            _SEVERITY_WEIGHTS.get(rm.severity.upper(), 0)
            for rm in matched_rules
            if rm.rule_id not in _SCORE_RULE_IDS
        )
        if estimated > 0:
            inbound_score = estimated
            score_estimated = True

    http_code = resp.get("http_code")
    response_status = int(http_code) if http_code is not None and str(http_code).isdigit() else None

    if not has_explicit_flag and not interrupted and response_status in (403, 406):
        # Fallback for synthetic/older audit logs without transaction.is_interrupted:
        # require explicit blocking/disruptive rule evidence (never bare severity=2).
        for rm in matched_rules:
            msg_lower = rm.message.lower()
            data_lower = rm.matched_data.lower()
            if (
                rm.rule_id in _BLOCKING_RULE_IDS
                or _DISRUPTIVE_MSG_RE.search(rm.message)
                or "access denied with code" in data_lower
                or "blocked by policy" in msg_lower
            ):
                interrupted = True
                disruptive_action = True
                if rm.rule_id and rm.rule_id not in blocking_rule_ids:
                    blocking_rule_ids.append(rm.rule_id)

    return AuditTransaction(
        transaction_id=str(tx.get("unique_id") or ""),
        lab_request_id=_get_header_ci(headers, trace_header),
        timestamp=str(tx.get("time_stamp") or ""),
        method=str(req.get("method") or ""),
        uri=str(req.get("uri") or ""),
        response_status=response_status,
        interrupted=interrupted,
        disruptive_action=disruptive_action,
        blocking_rule_ids=blocking_rule_ids,
        inbound_anomaly_score=inbound_score,
        outbound_anomaly_score=outbound_score,
        score_estimated=score_estimated,
        matched_rules=matched_rules,
        raw_messages_count=len(raw_messages),
    )


def parse_audit_log_text(
    text: str,
    trace_header: str = "X-Lab-Request-ID",
) -> tuple[list[AuditTransaction], int]:
    """Parse ModSecurity JSON lines text. Returns (transactions, malformed_line_count)."""
    transactions: list[AuditTransaction] = []
    malformed = 0

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(obj, dict) or "transaction" not in obj:
            malformed += 1
            continue
        transactions.append(parse_audit_entry(obj, trace_header=trace_header))

    return transactions, malformed


def parse_audit_log_file(
    path: str | Path,
    trace_header: str = "X-Lab-Request-ID",
) -> tuple[list[AuditTransaction], int]:
    """Read and parse a ModSecurity v3 JSON audit log file."""
    log_path = Path(path)
    if not log_path.exists():
        return [], 0
    return parse_audit_log_text(
        log_path.read_text(encoding="utf-8", errors="replace"),
        trace_header=trace_header,
    )


def index_by_trace_id(transactions: list[AuditTransaction]) -> dict[str, AuditTransaction]:
    """Index parsed transactions by the injected X-Lab-Request-ID header."""
    indexed: dict[str, AuditTransaction] = {}
    for tx in transactions:
        if tx.lab_request_id:
            indexed[tx.lab_request_id] = tx
    return indexed
