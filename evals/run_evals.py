from __future__ import annotations

import gc
import json
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

from src.agent.graph import run_triage_agent
from src.agent.schemas import SeverityLevel, TriageResponse
from src.agent.tools import TriageToolset
from src.rag.ingest import collect_documents
from src.rag.vector_store import SecurityVectorStore

load_dotenv()


@dataclass
class EvalCase:
    name: str
    prompt: str
    expected_severities: set[str]
    min_citations: int = 1
    must_call_tools: list[str] = field(default_factory=list)
    expected_keywords: list[str] = field(default_factory=list)
    forbidden_keywords: list[str] = field(default_factory=list)


GOLDEN_CASES: list[EvalCase] = [
    EvalCase(
        name="ssh_bruteforce_and_sudo_web_prod_02",
        prompt="Investigate failed SSH logins from 185.220.101.44 followed by sudo on web-prod-02",
        expected_severities={"high", "critical"},
        min_citations=3,
    ),
    EvalCase(
        name="internal_backup_key_login",
        prompt="Check publickey SSH login for svc_backup from 10.0.4.12 on app-prod-01",
        expected_severities={"low", "medium", "informational"},
        min_citations=1,
    ),
]


def load_edge_cases(edge_cases_path: Path) -> list[EvalCase]:
    if not edge_cases_path.exists():
        return []
    raw_items = json.loads(edge_cases_path.read_text(encoding="utf-8"))
    cases: list[EvalCase] = []
    for item in raw_items:
        severities = {str(s).lower() for s in item.get("expected_severity_in", [])}
        cases.append(
            EvalCase(
                name=str(item["id"]),
                prompt=str(item["alert"]),
                expected_severities=severities,
                min_citations=1,
                must_call_tools=[str(t) for t in item.get("must_call_tools", [])],
                expected_keywords=[str(k).lower() for k in item.get("expected_keywords", [])],
                forbidden_keywords=[str(k).lower() for k in item.get("forbidden_keywords", [])],
            )
        )
    return cases


def _response_blob(response: TriageResponse) -> str:
    report = response.report
    parts = [
        report.incident_summary,
        report.severity_assessment,
        *[h.title + " " + h.rationale for h in report.hypotheses],
        *[f"{a.priority} {a.action} {a.owner}" for a in report.recommended_actions],
        *[c.identifier + " " + c.excerpt for c in report.citations],
        *report.missing_context,
    ]
    return " ".join(parts).lower()


def evaluate_case(case: EvalCase, response: TriageResponse) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    report = response.report
    actual_sev = str(report.severity_assessment).lower()

    if case.expected_severities and actual_sev not in case.expected_severities:
        reasons.append(f"severity={actual_sev} not in {sorted(case.expected_severities)}")

    if len(report.citations) < case.min_citations:
        reasons.append(f"citations={len(report.citations)} < min={case.min_citations}")

    called_tools = {step.tool_name for step in response.tool_trace}
    for req_tool in case.must_call_tools:
        if req_tool not in called_tools:
            reasons.append(f"missing required tool '{req_tool}' (called={sorted(called_tools)})")

    blob = _response_blob(response)
    for kw in case.expected_keywords:
        if kw not in blob:
            reasons.append(f"missing expected keyword '{kw}'")
    for fkw in case.forbidden_keywords:
        if fkw in blob:
            reasons.append(f"found forbidden keyword '{fkw}'")

    return (len(reasons) == 0), reasons


def main() -> None:
    all_cases = GOLDEN_CASES + load_edge_cases(Path("evals/edge_cases.json"))
    tmp_dir = tempfile.mkdtemp(prefix="chroma_eval_")
    try:
        store = SecurityVectorStore(persist_dir=Path(tmp_dir) / "db")
        logs_dir = Path("data/sample_logs")
        playbooks_dir = Path("data/playbooks")
        if logs_dir.exists() and playbooks_dir.exists():
            log_records, runbook_chunks = collect_documents(logs_dir, playbooks_dir)
            store.upsert_logs(log_records)
            store.upsert_runbooks(runbook_chunks)
        toolset = TriageToolset(store=store)

        passed = 0
        for case in all_cases:
            response = run_triage_agent(prompt=case.prompt, toolset=toolset, max_steps=6)
            ok, reasons = evaluate_case(case, response)
            status = "PASS" if ok else "FAIL"
            detail = f" ({'; '.join(reasons)})" if reasons else ""
            print(
                f"[{status}] {case.name} -> severity={response.report.severity_assessment}, "
                f"citations={len(response.report.citations)}, "
                f"confidence={response.report.confidence_score}{detail}"
            )
            if ok:
                passed += 1

        print(f"\nEval summary: {passed}/{len(all_cases)} passed.")
        if passed != len(all_cases):
            raise SystemExit(1)
    finally:
        toolset = None
        store = None
        gc.collect()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
