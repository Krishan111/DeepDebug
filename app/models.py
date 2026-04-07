from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, HttpUrl


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditCreateRequest(BaseModel):
    repo_url: HttpUrl


class StepEvent(BaseModel):
    timestamp: str = Field(default_factory=utc_now_iso)
    name: str
    status: Literal["pending", "running", "completed", "failed", "skipped"] = "pending"
    details: str = ""


class Finding(BaseModel):
    finding_id: str
    title: str
    severity: Literal["critical", "high", "medium", "low"]
    category: str
    file_path: str
    line: int | None = None
    code_snippet: str = ""
    evidence: str = ""
    explanation: str = ""
    attack_vector: str = ""
    recommended_fix: str = ""
    fix_patch_idea: str = ""
    fix_patch_unified_diff: str = ""
    before_risk: str = ""
    after_fix: str = ""
    security_impact: str = ""
    exploitability_verdict: Literal[
        "likely_exploitable", "context_blocked", "needs_manual_validation"
    ] = "needs_manual_validation"
    reachability_summary: str = ""
    poc_summary: str = ""
    proof_signals: list[str] = Field(default_factory=list)
    deep_context: dict[str, Any] = Field(default_factory=dict)
    cwe: str = ""
    confidence: float = 0.5


class AuditSummary(BaseModel):
    risk_level: Literal["critical", "high", "medium", "low", "info"] = "info"
    key_risks: list[str] = Field(default_factory=list)
    system_notes: list[str] = Field(default_factory=list)
    remediation_plan: list[str] = Field(default_factory=list)


class PullRequestState(BaseModel):
    status: Literal["idle", "running", "completed", "failed"] = "idle"
    url: str = ""
    branch: str = ""
    repo_full_name: str = ""
    message: str = ""


class AuditRun(BaseModel):
    audit_id: str
    repo_url: str
    status: Literal["queued", "running", "completed", "failed"] = "queued"
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    progress_pct: int = 0
    steps: list[StepEvent] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: AuditSummary = Field(default_factory=AuditSummary)
    errors: list[str] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)
    report_markdown: str = ""
    fix_pr: PullRequestState = Field(default_factory=PullRequestState)


class AuditCreateResponse(BaseModel):
    audit_id: str
    status: str


class CreatePRRequest(BaseModel):
    github_token: str | None = ""

