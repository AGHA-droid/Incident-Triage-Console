from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from pydantic import BaseModel, Field


class NormalizedLogRecord(BaseModel):
    """Normalized representation of a single security log event."""

    log_id: str
    timestamp: str
    source_ip: str = "unknown"
    host: str = "unknown"
    user: str = "unknown"
    event_type: str = "unknown"
    severity: str = "low"
    mitre_tactic: str = "unknown"
    text: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class RunbookChunk(BaseModel):
    """A section-level chunk from a Markdown incident response playbook."""

    chunk_id: str
    title: str
    section: str
    mitre_tactic: str = "general"
    text: str
    metadata: dict[str, Any] = Field(default_factory=dict)


def normalize_log_event(raw: dict[str, Any], index: int) -> NormalizedLogRecord:
    """Convert a raw JSON log event into searchable text + structured metadata."""
    log_id = str(raw.get("log_id") or raw.get("id") or f"log-{index:04d}")
    timestamp = str(raw.get("timestamp") or raw.get("@timestamp") or "")
    source_ip = str(raw.get("source_ip") or raw.get("src_ip") or "unknown")
    host = str(raw.get("host") or raw.get("hostname") or "unknown")
    user = str(raw.get("user") or raw.get("username") or "unknown")
    event_type = str(raw.get("event_type") or raw.get("category") or "event")
    severity = str(raw.get("severity") or "low").lower()
    mitre_tactic = str(raw.get("mitre_tactic") or "unknown")
    message = str(raw.get("message") or raw.get("raw") or json.dumps(raw, sort_keys=True))

    summary_text = (
        f"[{timestamp}] log_id={log_id} severity={severity} host={host} "
        f"src_ip={source_ip} user={user} type={event_type} tactic={mitre_tactic}: {message}"
    )

    metadata = {
        "doc_type": "log",
        "log_id": log_id,
        "timestamp": timestamp,
        "source_ip": source_ip,
        "host": host,
        "user": user,
        "event_type": event_type,
        "severity": severity,
        "mitre_tactic": mitre_tactic,
    }

    return NormalizedLogRecord(
        log_id=log_id,
        timestamp=timestamp,
        source_ip=source_ip,
        host=host,
        user=user,
        event_type=event_type,
        severity=severity,
        mitre_tactic=mitre_tactic,
        text=summary_text,
        metadata=metadata,
    )


def load_jsonl_logs(path: Path) -> list[NormalizedLogRecord]:
    """Load and normalize all JSONL log entries from a file."""
    records: list[NormalizedLogRecord] = []
    with path.open("r", encoding="utf-8") as handle:
        for idx, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            raw_event = json.loads(stripped)
            records.append(normalize_log_event(raw_event, idx))
    return records


def chunk_markdown_runbook(path: Path) -> list[RunbookChunk]:
    """Split a Markdown runbook by headings so procedures stay coherent."""
    content = path.read_text(encoding="utf-8")
    lines = content.splitlines()

    doc_title = path.stem.replace("-", " ").title()
    mitre_tactic = "general"
    for line in lines:
        if line.startswith("# "):
            doc_title = line[2:].strip()
        elif line.lower().startswith("mitre_tactic:"):
            mitre_tactic = line.split(":", 1)[1].strip().lower()

    sections: list[tuple[str, list[str]]] = []
    current_section = "Overview"
    current_lines: list[str] = []

    for line in lines:
        heading_match = re.match(r"^(#{2,3})\s+(.+)$", line)
        if heading_match:
            if current_lines:
                sections.append((current_section, current_lines))
            current_section = heading_match.group(2).strip()
            current_lines = [line]
        else:
            current_lines.append(line)

    if current_lines:
        sections.append((current_section, current_lines))

    chunks: list[RunbookChunk] = []
    for idx, (section_name, sec_lines) in enumerate(sections, start=1):
        body = "\n".join(sec_lines).strip()
        if not body:
            continue
        chunk_id = f"{path.stem}-sec-{idx:02d}"
        formatted_text = f"Runbook: {doc_title} | Section: {section_name}\n{body}"
        chunks.append(
            RunbookChunk(
                chunk_id=chunk_id,
                title=doc_title,
                section=section_name,
                mitre_tactic=mitre_tactic,
                text=formatted_text,
                metadata={
                    "doc_type": "runbook",
                    "chunk_id": chunk_id,
                    "source_file": path.name,
                    "title": doc_title,
                    "section": section_name,
                    "mitre_tactic": mitre_tactic,
                },
            )
        )

    return chunks


def collect_documents(logs_dir: Path, playbooks_dir: Path) -> tuple[list[NormalizedLogRecord], list[RunbookChunk]]:
    """Collect normalized logs and runbook chunks from data directories."""
    logs: list[NormalizedLogRecord] = []
    if logs_dir.exists():
        for log_file in sorted(logs_dir.glob("*.jsonl")):
            logs.extend(load_jsonl_logs(log_file))

    runbooks: list[RunbookChunk] = []
    if playbooks_dir.exists():
        for md_file in sorted(playbooks_dir.glob("*.md")):
            runbooks.extend(chunk_markdown_runbook(md_file))

    return logs, runbooks


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Normalize and index logs and runbooks.")
    parser.add_argument("--logs-dir", type=Path, default=Path("data/sample_logs"))
    parser.add_argument("--playbooks-dir", type=Path, default=Path("data/playbooks"))
    parser.add_argument("--persist-dir", type=Path, default=None)
    parser.add_argument("--seed", action="store_true", help="Upsert records into ChromaDB.")
    parser.add_argument("--dry-run", action="store_true", help="Print counts without indexing.")
    args = parser.parse_args()

    logs, runbooks = collect_documents(args.logs_dir, args.playbooks_dir)
    print(f"Prepared {len(logs)} normalized log records and {len(runbooks)} runbook chunks.")
    if args.dry_run or not args.seed:
        return

    from src.rag.vector_store import SecurityVectorStore

    store = SecurityVectorStore(persist_dir=args.persist_dir)
    log_count = store.upsert_logs(logs)
    rb_count = store.upsert_runbooks(runbooks)
    print(f"Indexed {log_count} logs and {rb_count} runbook chunks into {store.persist_dir}.")


if __name__ == "__main__":
    main()
