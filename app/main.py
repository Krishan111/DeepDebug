from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from app.audit_engine import new_audit, run_audit_pipeline
from app.config import settings
from app.models import AuditCreateRequest, AuditCreateResponse, CreatePRRequest, PullRequestState
from app.pr_engine import create_fix_pr
from app.store import audit_store

app = FastAPI(
    title="DeepDebug",
    description="Autonomous Codebase Security Auditor powered by GLM 5.1",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
async def health() -> dict:
    return {"ok": True, "glm_enabled": bool(settings.zai_api_key), "model": settings.zai_model}


@app.post("/api/audits", response_model=AuditCreateResponse)
async def create_audit(payload: AuditCreateRequest) -> AuditCreateResponse:
    run = new_audit(str(payload.repo_url))
    asyncio.create_task(run_audit_pipeline(run.audit_id))
    return AuditCreateResponse(audit_id=run.audit_id, status=run.status)


@app.get("/api/audits/{audit_id}")
async def get_audit(audit_id: str) -> dict:
    run = audit_store.get(audit_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Audit not found")
    return run.model_dump()


@app.get("/api/audits/{audit_id}/report.md")
async def get_audit_report(audit_id: str) -> PlainTextResponse:
    run = audit_store.get(audit_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Audit not found")
    if not run.report_markdown:
        raise HTTPException(status_code=409, detail="Report not ready yet")
    return PlainTextResponse(run.report_markdown, media_type="text/markdown")


@app.post("/api/audits/{audit_id}/create-fix-pr")
async def create_fix_pr_endpoint(audit_id: str, payload: CreatePRRequest) -> dict:
    run = audit_store.get(audit_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Audit not found")
    if run.status != "completed":
        raise HTTPException(status_code=409, detail="Audit must complete before PR creation")
    if not run.findings:
        raise HTTPException(status_code=409, detail="No findings available to build a fix PR")

    token = (payload.github_token or settings.github_token).strip()
    if not token:
        raise HTTPException(status_code=400, detail="GitHub token is required")

    existing = run.fix_pr.status
    if existing == "running":
        raise HTTPException(status_code=409, detail="Fix PR creation already in progress")

    audit_store.update(
        audit_id,
        fix_pr=PullRequestState(
            status="running",
            message="Creating fork/branch and preparing patch artifact commit...",
        ),
    )
    asyncio.create_task(_run_fix_pr_job(audit_id, token))
    return {"ok": True, "status": "running"}


async def _run_fix_pr_job(audit_id: str, token: str) -> None:
    run = audit_store.get(audit_id)
    if run is None:
        return
    try:
        result = await create_fix_pr(run, token)
        audit_store.update(
            audit_id,
            fix_pr=PullRequestState(
                status="completed",
                url=result.get("url", ""),
                branch=result.get("branch", ""),
                repo_full_name=result.get("repo_full_name", ""),
                message="Fix PR created successfully.",
            ),
        )
    except Exception as exc:
        audit_store.update(
            audit_id,
            fix_pr=PullRequestState(
                status="failed",
                message=str(exc),
            ),
        )
