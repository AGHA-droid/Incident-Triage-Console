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
    has_sudo_or_escalation = any(
        tok in observed_text for tok in ("sudo", "privilege escalation", "/bin/bash", "root")
    )
    has_failed_ssh = any(
        tok in observed_text for tok in ("failed ssh", "ssh_login_failed", "brute")
    )
    is_benign_key_login = (
        ("publickey" in observed_text or "svc_backup" in observed_text)
        and not has_malicious_ioc
        and not has_failed_ssh
        and "sudo" not in observed_text
    )

    if has_malicious_ioc and (has_sudo_or_escalation or has_failed_ssh):
        severity: SeverityLevel = "critical"
        confidence = 0.95
    elif has_malicious_ioc or (has_sudo_or_escalation and not is_benign_key_login):
        severity = "high"
        confidence = 0.85
    elif has_failed_ssh:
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
                "Credential Compromise & Privilege Escalation"
                if severity in {"critical", "high"}
                else "Routine or Low-Risk Authentication Activity"
            ),
            mitre_tactic="Privilege Escalation" if has_sudo_or_escalation else "Valid Accounts",
            likelihood="high" if severity in {"critical", "high", "low"} else "medium",
            rationale=(
                f"Retrieved {len(logs)} log events, {len(runbooks)} runbook sections, and "
                f"{len(ioc_results)} IOC enrichment record(s) matching the investigation query."
            ),
        )
    ]

    actions = [
        RecommendedAction(
            priority="immediate" if severity in {"critical", "high"} else "follow_up",
            action=(
                "Isolate affected host sessions, block malicious source IPs, and rotate credentials."
                if severity in {"critical", "high"}
                else "Verify activity matches scheduled automation or maintenance windows."
            ),
            owner="SOC Tier 2" if severity in {"critical", "high"} else "SOC Tier 1",
        )
    ]

    missing_context: list[str] = []
    if not logs:
        missing_context.append("No matching log events found in vector store; run /ingest or widen filters.")
    if not runbooks:
        missing_context.append("No matching runbook chunks retrieved for this alert pattern.")

    summary = (
        f"Investigated '{prompt}' across {len(log_items)} log event(s), {len(runbook_items)} runbook chunk(s), "
        f"and {len(ioc_results)} IOC lookup(s). Assessed severity as {severity.upper()}."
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
