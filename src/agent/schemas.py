from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["critical", "high", "medium", "low", "informational"]


class Citation(BaseModel):
    source_type: Literal["log", "runbook", "ioc"]
    identifier: str
    timestamp: str | None = None
    excerpt: str


class Hypothesis(BaseModel):
    title: str
    mitre_tactic: str = "Unknown"
    likelihood: Literal["high", "medium", "low"] = "medium"
    rationale: str


class RecommendedAction(BaseModel):
    priority: Literal["immediate", "short_term", "follow_up"] = "short_term"
    action: str
    owner: str = "SOC"


class ToolCallTrace(BaseModel):
    step: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    result_summary: str
    latency_ms: float = 0.0


class TriageReport(BaseModel):
    incident_summary: str
    severity_assessment: SeverityLevel
    confidence_score: float = Field(ge=0.0, le=1.0)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    citations: list[Citation] = Field(default_factory=list)
    missing_context: list[str] = Field(default_factory=list)


class TriageResponse(BaseModel):
    prompt: str
    report: TriageReport
    tool_trace: list[ToolCallTrace] = Field(default_factory=list)
