from __future__ import annotations

import json
import os
import re
import time
from typing import Any

from src.agent.schemas import (
    Citation,
    Hypothesis,
    RecommendedAction,
    SeverityLevel,
    ToolCallTrace,
    TriageReport,
    TriageResponse,
)
from src.agent.tools import TriageToolset

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOST_RE = re.compile(r"\b[a-z]+-(?:prod|stage|dev|db|web|app)-\d+\b", re.IGNORECASE)


def _extract_entities(prompt: str) -> tuple[str | None, str | None]:
    ip_match = IPV4_RE.search(prompt)
    host_match = HOST_RE.search(prompt)
    source_ip = ip_match.group(0) if ip_match else None
    host = host_match.group(0).lower() if host_match else None
    return host, source_ip


def _synthesize_with_gemini(
    prompt: str,
    evidence_bundle: dict[str, Any],
) -> TriageReport | None:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None

    try:
        from google import genai
        from google.genai import types
    except ImportError:
        return None

    model_name = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    client = genai.Client(api_key=api_key)

    system_instruction = (
        "You are a senior SOC incident triage analyst. Analyze only the provided "
        "log records, incident runbook chunks, and IOC enrichment results. "
        "Ground every finding in concrete evidence identifiers and do not invent logs or IOCs."
    )

    user_content = (
        f"Alert / Investigation Prompt:\n{prompt}\n\n"
        f"Collected Evidence:\n{json.dumps(evidence_bundle, indent=2)}"
    )

    try:
        response = client.models.generate_content(
            model=model_name,
            contents=user_content,
            config=types.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=0.1,
                response_mime_type="application/json",
                response_schema=TriageReport,
            ),
        )
        raw_text = (response.text or "").strip()
        if not raw_text:
            return None
        return TriageReport.model_validate_json(raw_text)
    except Exception:
        return None


def _synthesize_heuristic(
    prompt: str,
    logs: dict[str, Any] | list[dict[str, Any]],
    runbooks: dict[str, Any] | list[dict[str, Any]],
    ioc_results: list[dict[str, Any]],
) -> TriageReport:
    log_items = (
        logs.get("logs", [])
        if isinstance(logs, dict)
        else (list(logs) if logs else [])
    )
    runbook_items = (
        runbooks.get("runbooks", [])
        if isinstance(runbooks, dict)
        else (list(runbooks) if runbooks else [])
    )

    observed_text = " ".join(
        [prompt]
        + [str(item.get("document", "")) for item in log_items if isinstance(item, dict)]
    ).lower()

    has_malicious_ioc = any(
        str(ioc.get("reputation", "")).lower() in {"malicious", "suspicious"}
        for ioc in ioc_results
    )
    has_found_ioc = any(bool(ioc.get("found")) for ioc in ioc_results)

    is_sparse_anomaly = (
        any(tok in prompt.lower() for tok in ("truncated", "sparse", "missing", "unknown-host"))
        and not has_malicious_ioc
    )
    is_sparse_anomaly = (
        any(tok in prompt.lower() for tok in ("truncated", "sparse", "missing", "unknown-host"))
        and not has_malicious_ioc
    )
    is_authorized_scanner = any(
        tok in observed_text
        for tok in ("authorized", "nessus", "chg-", "change ticket", "maintenance window")
    )
    has_sudo_or_escalation = any(
        tok in observed_text
        for tok in ("sudo", "privilege escalation", "/bin/bash", "lateral movement")
    )
    has_lotl_or_script = any(
        tok in observed_text
        for tok in ("powershell", "-enc", "encodedcommand", "certutil", "urlcache", "wmic", "mshta", "rundll32")
    )
    has_credential_takeover = (
        ("auth_failure" in observed_text or "failed" in observed_text or "brute" in observed_text)
        and ("auth_success" in observed_text or "login" in observed_text or "tor" in observed_text)
    ) or any(
        tok in observed_text for tok in ("credential stuffing", "account takeover", "ssh_login_failed")
    )
    has_auth_anomaly = has_credential_takeover or any(
        tok in observed_text for tok in ("failed ssh", "auth_failure", "brute", "credential", "login")
    )
    is_benign_key_login = (
        ("publickey" in observed_text or "svc_backup" in observed_text)
        and not has_malicious_ioc
        and not has_lotl_or_script
        and not has_credential_takeover
        and "sudo" not in observed_text
    )

    if (is_authorized_scanner or is_sparse_anomaly) and not has_lotl_or_script and not has_credential_takeover:
        severity: SeverityLevel = "low"
        confidence = 0.85
    elif has_malicious_ioc and (has_sudo_or_escalation or has_lotl_or_script or has_credential_takeover):
        severity = "critical"
        confidence = 0.95
    elif has_malicious_ioc or has_lotl_or_script or has_credential_takeover or (has_sudo_or_escalation and not is_benign_key_login):
        severity = "high"
        confidence = 0.85
    elif has_auth_anomaly:
        severity = "medium"
        confidence = 0.78
    elif is_benign_key_login:
        severity = "informational"
        confidence = 0.85
    else:
        severity = "low"
        confidence = 0.85

    citations: list[Citation] = []
    for item in log_items[:5]:
        meta = item.get("metadata") or {}
        citations.append(
            Citation(
                source_type="log",
                identifier=str(item.get("id", "unknown-log")),
                timestamp=str(meta["timestamp"]) if meta.get("timestamp") else None,
                excerpt=str(item.get("document", ""))[:240],
            )
        )
    for item in runbook_items[:2]:
        meta = item.get("metadata") or {}
        citations.append(
            Citation(
                source_type="runbook",
                identifier=str(meta.get("source_file") or item.get("id") or "runbook"),
                timestamp=None,
                excerpt=str(item.get("document", ""))[:240],
            )
        )
    for ioc in ioc_results:
        indicator = str(ioc.get("indicator", "ioc"))
        rep = str(ioc.get("reputation", "unknown"))
        notes = str(ioc.get("notes", ""))
        citations.append(
            Citation(
                source_type="ioc",
                identifier=indicator,
                timestamp=None,
                excerpt=f"Reputation: {rep} ({notes})".strip(),
            )
        )

    hypotheses = [
        Hypothesis(
            title=(
                "Credential Compromise, Execution, or Privilege Escalation"
                if severity in {"critical", "high"}
                else "Routine, Scanner, or Low-Risk Activity"
            ),
            mitre_tactic=(
                "Privilege Escalation"
                if has_sudo_or_escalation
                else ("Execution" if has_lotl_or_script else "Valid Accounts")
            ),
            likelihood="high" if severity in {"critical", "high", "low"} else "medium",
            rationale=(
                f"Retrieved {len(log_items)} log event(s), {len(runbook_items)} runbook chunk(s), "
                f"and {len(ioc_results)} IOC lookup(s); credential/auth signals evaluated against observed logs."
            ),
        )
    ]

    actions = [
        RecommendedAction(
            priority="immediate" if severity in {"critical", "high"} else "follow_up",
            action=(
                "Isolate affected host sessions, block malicious source IPs, and rotate credentials."
                if severity in {"critical", "high"}
                else "Verify activity matches scheduled automation, scanner change tickets, or maintenance windows."
            ),
            owner="SOC",
        )
    ]

    missing_context: list[str] = []
    if len(log_items) == 0:
        missing_context.append("Insufficient log evidence: no matching log events found for this query.")
    elif not has_found_ioc and ioc_results:
        missing_context.append("Insufficient threat intel context: no known IOC match found in enrichment lookup.")
    if len(runbook_items) == 0:
        missing_context.append("No matching runbook chunks retrieved for this alert pattern.")

    highlights = " | ".join(
        str(item.get("document", ""))
        for item in log_items[:3]
        if isinstance(item, dict) and item.get("document")
    )
    gap_note = f" Notes: {'; '.join(missing_context)}" if missing_context else ""
    highlight_note = f" Evidence: {highlights}" if highlights else ""

    summary = (
        f"Investigated '{prompt}' across {len(log_items)} log event(s), {len(runbook_items)} runbook chunk(s), "
        f"and {len(ioc_results)} IOC lookup(s). Assessed severity as {severity.upper()}."
        f"{highlight_note}{gap_note}"
    )
    return TriageReport(
        incident_summary=summary,
        severity_assessment=severity,
        confidence_score=confidence,
        hypotheses=hypotheses,
        recommended_actions=actions,
        citations=citations,
        missing_context=missing_context,
    )


def run_triage_agent(
    prompt: str,
    toolset: TriageToolset,
    max_steps: int = 6,
) -> TriageResponse:
    trace: list[ToolCallTrace] = []
    host, source_ip = _extract_entities(prompt)
    step_num = 0

    logs: list[dict[str, Any]] = []
    runbooks: list[dict[str, Any]] = []
    ioc_results: list[dict[str, Any]] = []

    if step_num < max_steps:
        step_num += 1
        t0 = time.perf_counter()
        args_1 = {"query": prompt, "limit": 6, "host": host, "source_ip": source_ip}
        logs = toolset.search_logs(**args_1)
        dt_ms = round((time.perf_counter() - t0) * 1000, 2)
        trace.append(
            ToolCallTrace(
                step=step_num,
                tool_name="search_logs",
                arguments={k: v for k, v in args_1.items() if v is not None},
                result_summary=f"count={len(logs)}",
                latency_ms=dt_ms,
            )
        )

    if step_num < max_steps:
        step_num += 1
        t0 = time.perf_counter()
        args_2 = {"query": prompt, "limit": 3}
        runbooks = toolset.search_runbooks(**args_2)
        dt_ms = round((time.perf_counter() - t0) * 1000, 2)
        trace.append(
            ToolCallTrace(
                step=step_num,
                tool_name="search_runbooks",
                arguments=args_2,
                result_summary=f"count={len(runbooks)}",
                latency_ms=dt_ms,
            )
        )

    if source_ip and step_num < max_steps:
        step_num += 1
        t0 = time.perf_counter()
        args_3 = {"indicator": source_ip, "indicator_type": "ip"}
        ioc_res = toolset.enrich_ioc(**args_3)
        ioc_results.append(ioc_res)
        dt_ms = round((time.perf_counter() - t0) * 1000, 2)
        trace.append(
            ToolCallTrace(
                step=step_num,
                tool_name="enrich_ioc",
                arguments=args_3,
                result_summary=f"found={ioc_res.get('found')} rep={ioc_res.get('reputation')}",
                latency_ms=dt_ms,
            )
        )

    report = _synthesize_with_gemini(
        prompt=prompt,
        evidence_bundle={
            "logs": logs,
            "runbooks": runbooks,
            "ioc_enrichment": ioc_results,
        },
    )
    if report is None:
        report = _synthesize_heuristic(
            prompt=prompt,
            logs=logs,
            runbooks=runbooks,
            ioc_results=ioc_results,
        )

    return TriageResponse(
        prompt=prompt,
        report=report,
        tool_trace=trace,
    )
