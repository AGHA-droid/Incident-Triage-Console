from __future__ import annotations

from typing import Any

from src.rag.vector_store import SecurityVectorStore

# Local deterministic threat-intel fixture for offline/reproducible triage
LOCAL_IOC_DB: dict[str, dict[str, Any]] = {
    "185.220.101.44": {
        "indicator": "185.220.101.44",
        "type": "ip",
        "reputation": "malicious",
        "risk_score": 0.92,
        "tags": ["ssh-bruteforce", "tor-exit-or-scanner", "external-recon"],
        "notes": "Known high-frequency SSH auth scanner / external suspicious source in sample intel.",
    },
    "10.0.4.12": {
        "indicator": "10.0.4.12",
        "type": "ip",
        "reputation": "internal_trusted",
        "risk_score": 0.1,
        "tags": ["rfc1918", "internal-subnet", "backup-host"],
        "notes": "Private RFC1918 address associated with internal backup workflows.",
    },
}


class TriageToolset:
    """Bounded toolset exposed to the incident triage agent."""

    def __init__(self, store: SecurityVectorStore | None = None) -> None:
        self.store = store or SecurityVectorStore()

    def search_logs(
        self,
        query: str,
        limit: int = 8,
        host: str | None = None,
        source_ip: str | None = None,
        severity: str | None = None,
        user: str | None = None,
    ) -> dict[str, Any]:
        """Search indexed security logs using semantic similarity and optional metadata filters."""
        matches = self.store.query_logs(
            query=query,
            limit=limit,
            host=host,
            source_ip=source_ip,
            severity=severity,
            user=user,
        )
        return {
            "count": len(matches),
            "filters": {
                "host": host,
                "source_ip": source_ip,
                "severity": severity,
                "user": user,
            },
            "logs": matches,
        }

    def search_runbooks(
        self,
        query: str,
        limit: int = 4,
        mitre_tactic: str | None = None,
    ) -> dict[str, Any]:
        """Search incident response playbooks and runbooks for containment and triage steps."""
        matches = self.store.query_runbooks(
            query=query,
            limit=limit,
            mitre_tactic=mitre_tactic,
        )
        return {
            "count": len(matches),
            "filters": {"mitre_tactic": mitre_tactic},
            "runbooks": matches,
        }

    def enrich_ioc(self, indicator: str, indicator_type: str = "ip") -> dict[str, Any]:
        """Look up indicator reputation and context from the local threat intelligence table."""
        key = indicator.strip()
        record = LOCAL_IOC_DB.get(key)
        if record:
            return {"found": True, **record}
        return {
            "found": False,
            "indicator": key,
            "type": indicator_type,
            "reputation": "unknown",
            "risk_score": 0.5,
            "tags": [],
            "notes": "No local threat intelligence record found; verify against SIEM/EDL/threat feed.",
        }
