from __future__ import annotations

import gc
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

from src.agent.graph import run_triage_agent
from src.agent.schemas import SeverityLevel
from src.agent.tools import TriageToolset
from src.rag.ingest import collect_documents
from src.rag.vector_store import SecurityVectorStore

load_dotenv()


@dataclass
class EvalCase:
    name: str
    prompt: str
    expected_severities: set[SeverityLevel]
    min_citations: int = 1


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


def main() -> None:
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
        for case in GOLDEN_CASES:
            response = run_triage_agent(prompt=case.prompt, toolset=toolset, max_steps=6)
            report = response.report
            sev_ok = report.severity_assessment in case.expected_severities
            cit_ok = len(report.citations) >= case.min_citations
            ok = sev_ok and cit_ok
            status = "PASS" if ok else "FAIL"
            print(
                f"[{status}] {case.name} -> severity={report.severity_assessment} "
                f"(expected={sorted(case.expected_severities)}), "
                f"citations={len(report.citations)} (min={case.min_citations}), "
                f"confidence={report.confidence_score}"
            )
            if ok:
                passed += 1

        print(f"\nEval summary: {passed}/{len(GOLDEN_CASES)} passed.")
        if passed != len(GOLDEN_CASES):
            raise SystemExit(1)
    finally:
        toolset = None
        store = None
        gc.collect()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
