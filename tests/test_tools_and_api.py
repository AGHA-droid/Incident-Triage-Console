from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from src.agent.tools import TriageToolset
from src.api import main as api_main
from src.rag.ingest import chunk_markdown_runbook, load_jsonl_logs
from src.rag.vector_store import SecurityVectorStore


def test_ingest_and_filtered_retrieval(tmp_path: Path) -> None:
    logs_file = tmp_path / "logs.jsonl"
    logs_file.write_text(
        '{"log_id": "t-1", "timestamp": "2026-12-17T08:00:00Z", "source_ip": "185.220.101.44", "host": "web-prod-02", "user": "deploy", "event_type": "ssh_login_failed", "severity": "high", "mitre_tactic": "Credential Access", "message": "Failed SSH login"}\n'
        '{"log_id": "t-2", "timestamp": "2026-12-17T08:05:00Z", "source_ip": "10.0.4.12", "host": "app-prod-01", "user": "svc_backup", "event_type": "ssh_login_success", "severity": "low", "mitre_tactic": "Valid Accounts", "message": "Accepted publickey"}\n',
        encoding="utf-8",
    )

    rb_file = tmp_path / "playbook.md"
    rb_file.write_text(
        "# SSH Escalation Playbook\nmitre_tactic: Privilege Escalation\n\n## Containment\nIsolate host and block IP.\n",
        encoding="utf-8",
    )

    logs = load_jsonl_logs(logs_file)
    chunks = chunk_markdown_runbook(rb_file)
    assert len(logs) == 2
    assert len(chunks) == 2

    store = SecurityVectorStore(persist_dir=tmp_path / "chroma")
    assert store.upsert_logs(logs) == 2
    assert store.upsert_runbooks(chunks) == 2

    filtered = store.query_logs("ssh login", host="web-prod-02")
    assert len(filtered) == 1
    assert filtered[0]["id"] == "t-1"


def test_toolset_and_api_endpoints(tmp_path: Path, monkeypatch) -> None:
    test_store = SecurityVectorStore(persist_dir=tmp_path / "chroma_api")
    test_toolset = TriageToolset(store=test_store)

    monkeypatch.setattr(api_main, "_store", test_store)
    monkeypatch.setattr(api_main, "_toolset", test_toolset)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    client = TestClient(api_main.app)

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"

    ingest_resp = client.post(
        "/ingest",
        json={"logs_dir": "data/sample_logs", "playbooks_dir": "data/playbooks"},
    )
    assert ingest_resp.status_code == 200
    assert ingest_resp.json()["indexed_logs"] >= 1

    triage_resp = client.post(
        "/triage",
        json={
            "prompt": "Investigate failed SSH logins from 185.220.101.44 followed by sudo on web-prod-02",
            "max_steps": 5,
        },
    )
    assert triage_resp.status_code == 200
    body = triage_resp.json()
    assert body["report"]["severity_assessment"] in {"critical", "high", "medium", "low", "informational"}
    assert len(body["tool_trace"]) >= 1
    assert len(body["report"]["citations"]) >= 1
