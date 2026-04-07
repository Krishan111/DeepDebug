from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
from pathlib import Path
from textwrap import dedent
from uuid import uuid4

from app.config import settings
from app.context_extractor import extract_deep_context, format_deep_context_for_prompt
from app.glm_client import glm_client
from app.models import AuditRun, AuditSummary, Finding, StepEvent
from app.scanners import IGNORE_DIR_NAMES, detect_stack, run_static_scan
from app.store import audit_store


def _severity_score(severity: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(severity, 0)


def _to_risk_level(findings: list[Finding]) -> str:
    if not findings:
        return "info"
    top = max(_severity_score(f.severity) for f in findings)
    return {4: "critical", 3: "high", 2: "medium", 1: "low"}.get(top, "info")


def _build_budget_profile(estimated_files: int) -> dict[str, int | str]:
    medium_threshold = max(1, settings.medium_repo_file_threshold)
    large_threshold = max(medium_threshold + 1, settings.large_repo_file_threshold)
    triage_max = max(6, settings.glm_triage_max_findings)
    proof_max = max(6, settings.glm_proof_max_findings)
    patch_max = max(4, settings.glm_patch_max_findings)

    if estimated_files <= medium_threshold:
        profile = "full"
        ratio = 1.0
    elif estimated_files <= large_threshold:
        profile = "balanced"
        ratio = 0.75
    else:
        profile = "constrained"
        ratio = 0.55

    triage_limit = max(6, int(round(triage_max * ratio)))
    proof_limit = max(6, int(round(proof_max * ratio)))
    patch_limit = max(4, int(round(patch_max * ratio)))

    proof_limit = min(proof_limit, triage_limit)
    patch_limit = min(patch_limit, proof_limit)

    return {
        "profile": profile,
        "triage_limit": triage_limit,
        "proof_limit": proof_limit,
        "patch_limit": patch_limit,
        "estimated_files": max(estimated_files, 0),
    }


def _work_dir_for(audit_id: str) -> Path:
    root = Path(settings.work_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root / audit_id


def new_audit(repo_url: str) -> AuditRun:
    audit_id = str(uuid4())
    run = AuditRun(audit_id=audit_id, repo_url=repo_url, status="queued")
    audit_store.create(run)
    return run


async def run_audit_pipeline(audit_id: str) -> None:
    run = audit_store.get(audit_id)
    if run is None:
        return

    audit_store.update(audit_id, status="running")
    work_dir = _work_dir_for(audit_id)
    repo_dir = work_dir / "repo"

    try:
        _step(audit_id, "1) Clone repository", "running", "Cloning target repository")
        await asyncio.to_thread(_clone_repo, run.repo_url, repo_dir)
        _step(audit_id, "1) Clone repository", "completed", "Repository cloned successfully")
        audit_store.set_progress(audit_id, 12)

        _step(audit_id, "2) Map architecture", "running", "Detecting stack and repository shape")
        stack = await asyncio.to_thread(detect_stack, repo_dir)
        _step(
            audit_id,
            "2) Map architecture",
            "completed",
            f"Stack detected: python={stack['python']}, node={stack['node']}",
        )
        estimated_files = await asyncio.to_thread(_estimate_file_count, repo_dir, 20_000)
        budget = _build_budget_profile(estimated_files)
        audit_store.set_progress(audit_id, 24)

        _step(
            audit_id,
            "3) GLM planning",
            "running",
            f"Creating GLM-led security strategy ({budget['profile']} budget profile)",
        )
        planning = await _glm_plan(stack, int(budget["estimated_files"]), budget)
        _step(
            audit_id,
            "3) GLM planning",
            "completed",
            (
                "Audit plan prepared | "
                f"triage={budget['triage_limit']}, proof={budget['proof_limit']}, patch={budget['patch_limit']}"
            ),
        )
        audit_store.set_progress(audit_id, 36)

        _step(audit_id, "4) Static scan", "running", "Running multi-pattern vulnerability checks")
        findings, scan_metrics = await asyncio.to_thread(run_static_scan, repo_dir)
        _step(
            audit_id,
            "4) Static scan",
            "completed",
            (
                f"Found {len(findings)} candidate issues | "
                f"coverage={scan_metrics.get('scan_coverage_pct', 0)}%"
            ),
        )
        audit_store.set_progress(audit_id, 48)

        _step(
            audit_id,
            "5) Deep context extraction",
            "running",
            "Reading enclosing functions, imports, and cross-file callers",
        )
        contextualized = await asyncio.to_thread(_attach_deep_context, findings, repo_dir)
        ctx_count = sum(1 for f in contextualized if f.deep_context.get("enclosing_function_name"))
        _step(
            audit_id,
            "5) Deep context extraction",
            "completed",
            f"Extracted deep context for {ctx_count}/{len(contextualized)} findings",
        )
        audit_store.set_progress(audit_id, 56)

        _step(
            audit_id,
            "6) GLM triage",
            "running",
            f"Refining findings with deep code context (budget={budget['triage_limit']})",
        )
        refined = await _glm_refine_findings(contextualized, planning, int(budget["triage_limit"]))
        _step(
            audit_id,
            "6) GLM triage",
            "completed",
            f"Refined {len(refined)} findings (GLM-triaged up to {budget['triage_limit']})",
        )
        audit_store.set_progress(audit_id, 66)

        _step(
            audit_id,
            "7) Exploitability proof mode",
            "running",
            "Evaluating real reachability and safe PoC confidence",
        )
        proved = await _glm_exploitability_proof(refined, repo_dir, stack, int(budget["proof_limit"]))
        _step(
            audit_id,
            "7) Exploitability proof mode",
            "completed",
            f"Assigned exploitability verdicts (GLM up to {budget['proof_limit']}, heuristic fallback for rest)",
        )
        audit_store.set_progress(audit_id, 78)

        _step(
            audit_id,
            "8) Generate fix patches",
            "running",
            f"Producing actionable patch drafts (budget={budget['patch_limit']})",
        )
        enriched = await _glm_patch_generation(proved, int(budget["patch_limit"]))
        _step(
            audit_id,
            "8) Generate fix patches",
            "completed",
            f"Patch drafts attached (GLM up to {budget['patch_limit']}, template fallback for rest)",
        )
        audit_store.set_progress(audit_id, 90)

        _step(audit_id, "9) Final report", "running", "Building final security report")
        summary = await _glm_summarize(enriched, planning)
        report_metrics = {
            **scan_metrics,
            "budget_profile": budget.get("profile", "balanced"),
            "budget_triage_limit": budget.get("triage_limit", 0),
            "budget_proof_limit": budget.get("proof_limit", 0),
            "budget_patch_limit": budget.get("patch_limit", 0),
        }
        report_markdown = _build_markdown_report(run.repo_url, summary, enriched, report_metrics, stack)
        _step(audit_id, "9) Final report", "completed", "Final report ready")
        audit_store.set_progress(audit_id, 100)

        metrics = {
            "files_scanned": scan_metrics["files_scanned"],
            "python_files": scan_metrics["python_files"],
            "js_ts_files": scan_metrics["js_ts_files"],
            "scan_total_candidate_files": scan_metrics.get("scan_total_candidate_files", 0),
            "scan_selected_files": scan_metrics.get("scan_selected_files", 0),
            "scan_skipped_by_cap": scan_metrics.get("scan_skipped_by_cap", 0),
            "scan_truncated": scan_metrics.get("scan_truncated", 0),
            "oversized_files_skipped": scan_metrics.get("oversized_files_skipped", 0),
            "scan_selected_pct": scan_metrics.get("scan_selected_pct", 0.0),
            "scan_coverage_pct": scan_metrics.get("scan_coverage_pct", 0.0),
            "budget_profile": budget.get("profile", "balanced"),
            "budget_triage_limit": budget.get("triage_limit", 0),
            "budget_proof_limit": budget.get("proof_limit", 0),
            "budget_patch_limit": budget.get("patch_limit", 0),
            "estimated_repo_files": budget.get("estimated_files", estimated_files),
            "glm_enabled": glm_client.enabled,
            "stack": stack,
        }

        audit_store.update(
            audit_id,
            status="completed",
            findings=enriched,
            summary=summary,
            metrics=metrics,
            report_markdown=report_markdown,
        )
    except Exception as exc:
        fail_summary = AuditSummary(
            risk_level="info",
            key_risks=[],
            system_notes=[
                "Audit pipeline failed before completion.",
                "Most common causes: repository too large, checkout path length, or private/invalid URL.",
            ],
            remediation_plan=[
                "Retry with DEEPDEBUG_WORK_ROOT set to a short writable path (Linux: /tmp/dd_runs, Windows: C:/dd_runs)",
                "Verify repository URL is public and accessible",
                "Retry after checking network and git availability",
            ],
        )
        audit_store.append_error(audit_id, str(exc))
        audit_store.update(audit_id, status="failed", summary=fail_summary)
        _step(audit_id, "Pipeline", "failed", str(exc))
    finally:
        # Keep artifacts minimal; only source clone was needed during analysis.
        if work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)


def _step(audit_id: str, name: str, status: str, details: str) -> None:
    audit_store.append_step(
        audit_id,
        StepEvent(name=name, status=status, details=details),  # type: ignore[arg-type]
    )


def _clone_repo(repo_url: str, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst, ignore_errors=True)
    dst.parent.mkdir(parents=True, exist_ok=True)

    # On Windows, long nested repository paths can fail checkout unless longpaths is enabled.
    clone_cmd = ["git", "-c", "core.longpaths=true", "clone", "--depth", "1", repo_url, str(dst)]
    completed = _run_git(clone_cmd, timeout_sec=240)
    if completed.returncode == 0:
        return

    output = f"{completed.stdout}\n{completed.stderr}".strip()
    lower = output.lower()

    # Git can clone objects but fail checkout. Try to recover checkout in-place.
    if "checkout failed" in lower and (dst / ".git").exists():
        checkout_cmd = ["git", "-C", str(dst), "-c", "core.longpaths=true", "checkout", "-f", "HEAD"]
        recovered = _run_git(checkout_cmd, timeout_sec=120)
        if recovered.returncode == 0:
            return
        output = f"{output}\n{recovered.stdout}\n{recovered.stderr}".strip()

    if "filename too long" in lower or "checkout failed" in lower:
        raise RuntimeError(
            "Repository checkout failed (likely Windows path length issue). "
            "Set DEEPDEBUG_WORK_ROOT to a short writable path (Linux: /tmp/dd_runs, Windows: C:/dd_runs) and retry. "
            f"Git output: {output}"
        )
    raise RuntimeError(output or "git clone failed")


def _run_git(cmd: list[str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    # Extra guard for Windows long path handling in child git process.
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        env=env,
    )


async def _glm_plan(
    stack: dict[str, bool],
    file_count: int,
    budget: dict[str, int | str],
) -> dict:
    fallback = {
        "risk_areas": [
            "Authentication and authorization boundaries",
            "Input validation and output escaping",
            "Secret management and configuration leakage",
        ],
        "plan_steps": [
            "Map entry points and external interfaces",
            "Identify unsafe sinks and tainted data flows",
            "Validate dependency and secret hygiene",
            "Generate finding explanations and remediations",
        ],
        "notes": ["Fallback plan used because GLM response was unavailable."],
    }
    return await glm_client.chat_json(
        system_prompt=(
            "You are a senior application security architect. "
            "Output strict JSON only."
        ),
        user_prompt=(
            f"Create a focused security audit plan for this repository.\n"
            f"Stack: {stack}\n"
            f"Approximate file count: {file_count}\n"
            f"Budget profile: {budget}\n"
            "Return JSON with keys: risk_areas (array), plan_steps (array), notes (array)."
        ),
        fallback=fallback,
    )


def _estimate_file_count(repo_dir: Path, cap: int = 5000) -> int:
    count = 0
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIR_NAMES]
        count += len(files)
        if count >= cap:
            return cap
    return count


def _attach_deep_context(findings: list[Finding], repo_dir: Path) -> list[Finding]:
    for finding in findings:
        finding.deep_context = extract_deep_context(finding, repo_dir)
    return findings


async def _glm_refine_findings(
    findings: list[Finding],
    planning: dict,
    triage_limit: int,
) -> list[Finding]:
    if not findings:
        return findings

    ranked = sorted(
        findings,
        key=lambda f: (_severity_score(f.severity), f.confidence),
        reverse=True,
    )
    limit = max(1, triage_limit)
    limited = ranked[:limit]
    context = {
        "risk_areas": planning.get("risk_areas", []),
        "plan_steps": planning.get("plan_steps", []),
    }

    for finding in limited:
        deep_ctx = format_deep_context_for_prompt(finding.deep_context)
        fallback = {
            "explanation": (
                f"{finding.title} in {finding.file_path}. "
                "Potentially exploitable depending on attacker-controlled input paths."
            ),
            "attack_vector": "Attacker reaches vulnerable code path through untrusted input.",
            "recommended_fix": "Apply input validation, safer APIs, and strict context-aware escaping.",
            "fix_patch_idea": "Refactor the vulnerable line to use parameterization/sanitization and add a regression test.",
            "cwe": "CWE-20",
            "confidence": finding.confidence,
        }

        enrichment = await glm_client.chat_json(
            system_prompt=(
                "You are an AppSec engineer creating actionable vulnerability reports. "
                "You have access to the actual source code context surrounding the finding. "
                "Use it to produce precise, code-aware analysis. Respond as strict JSON."
            ),
            user_prompt=(
                f"Audit plan context: {context}\n\n"
                f"--- DEEP CODE CONTEXT ---\n{deep_ctx}\n--- END CONTEXT ---\n\n"
                f"Finding metadata: {finding.model_dump(exclude={'deep_context'})}\n\n"
                "Provide JSON keys: explanation, attack_vector, recommended_fix, fix_patch_idea, cwe, confidence."
            ),
            fallback=fallback,
            temperature=0.1,
        )
        finding.explanation = str(enrichment.get("explanation", fallback["explanation"]))
        finding.attack_vector = str(enrichment.get("attack_vector", fallback["attack_vector"]))
        finding.recommended_fix = str(enrichment.get("recommended_fix", fallback["recommended_fix"]))
        finding.fix_patch_idea = str(enrichment.get("fix_patch_idea", fallback["fix_patch_idea"]))
        finding.cwe = str(enrichment.get("cwe", fallback["cwe"]))
        try:
            finding.confidence = max(0.0, min(1.0, float(enrichment.get("confidence", finding.confidence))))
        except Exception:
            pass

    for finding in ranked[limit:]:
        if not finding.explanation:
            finding.explanation = (
                "Deferred detailed GLM triage due to budget limits. "
                "Finding remains in report with conservative confidence."
            )
        if not finding.attack_vector:
            finding.attack_vector = "Potential attacker-controlled path requires targeted follow-up."
        if not finding.recommended_fix:
            finding.recommended_fix = "Review this code path manually and apply strict validation/safe APIs."
        if not finding.fix_patch_idea:
            finding.fix_patch_idea = "Create a focused patch after validating exploit path."
        if not finding.cwe:
            finding.cwe = "CWE-20"

    return ranked


async def _glm_patch_generation(findings: list[Finding], patch_limit: int) -> list[Finding]:
    ranked = sorted(
        findings,
        key=lambda f: (_severity_score(f.severity), f.confidence),
        reverse=True,
    )
    limit = max(1, patch_limit)
    for idx, finding in enumerate(ranked):
        if idx >= limit:
            if not finding.before_risk:
                finding.before_risk = _fallback_diff_explanation(finding)["before_risk"]
            if not finding.after_fix:
                finding.after_fix = _fallback_diff_explanation(finding)["after_fix"]
            if not finding.security_impact:
                finding.security_impact = _fallback_diff_explanation(finding)["security_impact"]
            if not finding.fix_patch_unified_diff:
                finding.fix_patch_unified_diff = _fallback_patch(finding)
            continue

        deep_ctx = format_deep_context_for_prompt(finding.deep_context)
        explain_fallback = _fallback_diff_explanation(finding)
        explanation = await glm_client.chat_json(
            system_prompt=(
                "You explain security patches to engineering judges. "
                "You have the actual vulnerable function body. "
                "Return strict JSON with concise, plain language."
            ),
            user_prompt=(
                "Given this finding, its code context, and the patch idea, provide a before/after explanation.\n\n"
                f"--- DEEP CODE CONTEXT ---\n{deep_ctx}\n--- END CONTEXT ---\n\n"
                f"Finding metadata: {finding.model_dump(exclude={'deep_context'})}\n"
                "Return JSON keys: before_risk, after_fix, security_impact."
            ),
            fallback=explain_fallback,
            temperature=0.15,
        )
        finding.before_risk = str(explanation.get("before_risk", explain_fallback["before_risk"]))
        finding.after_fix = str(explanation.get("after_fix", explain_fallback["after_fix"]))
        finding.security_impact = str(
            explanation.get("security_impact", explain_fallback["security_impact"])
        )

        fallback = {
            "unified_diff": _fallback_patch(finding),
        }
        patch = await glm_client.chat_json(
            system_prompt=(
                "You are a secure coding engineer. Produce only strict JSON. "
                "You have the full source function to base your diff on. "
                "Your diff must be a plausible unified diff patch draft."
            ),
            user_prompt=(
                "Generate a concise patch draft for this finding.\n\n"
                f"--- DEEP CODE CONTEXT ---\n{deep_ctx}\n--- END CONTEXT ---\n\n"
                f"Finding metadata: {finding.model_dump(exclude={'deep_context'})}\n"
                "Return JSON with key unified_diff."
            ),
            fallback=fallback,
            temperature=0.1,
        )
        finding.fix_patch_unified_diff = str(patch.get("unified_diff", fallback["unified_diff"]))
    return ranked


async def _glm_exploitability_proof(
    findings: list[Finding],
    repo_dir: Path,
    stack: dict[str, bool],
    proof_limit: int,
) -> list[Finding]:
    if not findings:
        return findings

    repo_signals = await asyncio.to_thread(_collect_repo_exploitability_signals, repo_dir)
    ranked = sorted(
        findings,
        key=lambda f: (_severity_score(f.severity), f.confidence),
        reverse=True,
    )
    limit = max(1, proof_limit)

    for idx, finding in enumerate(ranked):
        deep_ctx = format_deep_context_for_prompt(finding.deep_context)
        heur = _heuristic_exploitability(finding, repo_signals)
        if idx >= limit:
            finding.exploitability_verdict = heur["verdict"]  # type: ignore[assignment]
            finding.reachability_summary = heur["reachability_summary"]
            finding.poc_summary = heur["poc_summary"]
            finding.proof_signals = [str(x) for x in heur["proof_signals"]][:8]
            continue
        fallback = {
            "exploitability_verdict": heur["verdict"],
            "reachability_summary": heur["reachability_summary"],
            "poc_summary": heur["poc_summary"],
            "proof_signals": heur["proof_signals"],
        }
        enriched = await glm_client.chat_json(
            system_prompt=(
                "You are an AppSec triage lead deciding exploitability with caution. "
                "You have the actual source code of the enclosing function and its callers. "
                "Use them to determine whether untrusted input actually reaches the sink. "
                "Return strict JSON only."
            ),
            user_prompt=(
                f"Repository signals: {repo_signals}\n"
                f"Stack: {stack}\n\n"
                f"--- DEEP CODE CONTEXT ---\n{deep_ctx}\n--- END CONTEXT ---\n\n"
                f"Finding metadata: {finding.model_dump(exclude={'deep_context'})}\n\n"
                "Return JSON keys: exploitability_verdict "
                "(one of likely_exploitable, context_blocked, needs_manual_validation), "
                "reachability_summary, poc_summary, proof_signals."
            ),
            fallback=fallback,
            temperature=0.1,
        )
        verdict = str(enriched.get("exploitability_verdict", fallback["exploitability_verdict"])).strip().lower()
        if verdict not in {"likely_exploitable", "context_blocked", "needs_manual_validation"}:
            verdict = fallback["exploitability_verdict"]

        finding.exploitability_verdict = verdict  # type: ignore[assignment]
        finding.reachability_summary = str(
            enriched.get("reachability_summary", fallback["reachability_summary"])
        )
        finding.poc_summary = str(enriched.get("poc_summary", fallback["poc_summary"]))
        proof_signals = enriched.get("proof_signals", fallback["proof_signals"])
        if isinstance(proof_signals, list):
            finding.proof_signals = [str(x) for x in proof_signals][:8]
        else:
            finding.proof_signals = fallback["proof_signals"]

    return ranked


async def _glm_summarize(findings: list[Finding], planning: dict) -> AuditSummary:
    risk = _to_risk_level(findings)
    fallback = AuditSummary(
        risk_level=risk,  # type: ignore[arg-type]
        key_risks=[f"{f.severity.upper()}: {f.title} in {f.file_path}" for f in findings[:5]],
        system_notes=[
            "Security report generated by DeepDebug.",
            "Use findings as triage input before manual verification.",
        ],
        remediation_plan=[
            "Fix critical/high findings first.",
            "Add regression tests for each fixed vulnerability.",
            "Add CI security scanning and secret detection.",
        ],
    )
    response = await glm_client.chat_json(
        system_prompt="You are a security lead. Return strict JSON.",
        user_prompt=(
            f"Planning context: {planning}\n"
            f"Findings: {[f.model_dump() for f in findings[:12]]}\n"
            "Return keys: risk_level, key_risks, system_notes, remediation_plan."
        ),
        fallback=fallback.model_dump(),
        temperature=0.2,
    )
    return AuditSummary(
        risk_level=str(response.get("risk_level", fallback.risk_level)).lower(),  # type: ignore[arg-type]
        key_risks=list(response.get("key_risks", fallback.key_risks)),
        system_notes=list(response.get("system_notes", fallback.system_notes)),
        remediation_plan=list(response.get("remediation_plan", fallback.remediation_plan)),
    )


def _fallback_patch(finding: Finding) -> str:
    return dedent(
        f"""\
        --- a/{finding.file_path}
        +++ b/{finding.file_path}
        @@
        -# vulnerable implementation
        +# secure implementation
        +# TODO: Replace vulnerable pattern for {finding.category}
        +# {finding.recommended_fix or "Apply strict input validation and safer APIs."}
        """
    ).strip()


def _build_markdown_report(
    repo_url: str,
    summary: AuditSummary,
    findings: list[Finding],
    scan_metrics: dict[str, int | float],
    stack: dict[str, bool],
) -> str:
    lines: list[str] = []
    lines.append("# DeepDebug Security Audit Report")
    lines.append("")
    lines.append(f"- Repository: `{repo_url}`")
    lines.append(f"- Risk level: **{summary.risk_level.upper()}**")
    lines.append(f"- Files scanned: **{scan_metrics.get('files_scanned', 0)}**")
    lines.append(
        f"- Stack: python={stack.get('python', False)} | node={stack.get('node', False)}"
    )
    lines.append(
        "- Coverage: "
        f"{scan_metrics.get('files_scanned', 0)}/{scan_metrics.get('scan_total_candidate_files', 0)} "
        f"files parsed ({scan_metrics.get('scan_coverage_pct', 0)}%)"
    )
    lines.append(
        "- Budget profile: "
        f"{scan_metrics.get('budget_profile', 'balanced')} "
        f"(triage={scan_metrics.get('budget_triage_limit', 0)}, "
        f"proof={scan_metrics.get('budget_proof_limit', 0)}, "
        f"patch={scan_metrics.get('budget_patch_limit', 0)})"
    )
    lines.append("")
    lines.append("## Key Risks")
    for risk in summary.key_risks:
        lines.append(f"- {risk}")
    lines.append("")
    lines.append("## Remediation Plan")
    for item in summary.remediation_plan:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## Findings")
    if not findings:
        lines.append("- No findings were detected in this run.")
        return "\n".join(lines)

    for idx, finding in enumerate(findings, start=1):
        lines.append(
            f"### {idx}. {finding.title} ({finding.severity.upper()}) - {finding.file_path}"
        )
        lines.append(f"- CWE: {finding.cwe or 'CWE-20'}")
        lines.append(f"- Confidence: {finding.confidence:.2f}")
        if finding.line:
            lines.append(f"- Location: `{finding.file_path}:{finding.line}`")

        ctx = finding.deep_context
        if ctx.get("enclosing_function_name"):
            lines.append(f"- Enclosing function: `{ctx['enclosing_function_name']}`")
        callers = ctx.get("callers", [])
        if callers:
            lines.append(f"- Called from: {', '.join(c.get('caller_file', '?') for c in callers[:4])}")

        lines.append(f"- Attack vector: {finding.attack_vector}")
        lines.append(f"- Recommended fix: {finding.recommended_fix}")
        lines.append(f"- Exploitability verdict: **{finding.exploitability_verdict}**")
        lines.append(f"- Reachability: {finding.reachability_summary}")
        lines.append(f"- Safe PoC simulation: {finding.poc_summary}")
        if finding.proof_signals:
            lines.append("- Proof signals:")
            for sig in finding.proof_signals:
                lines.append(f"  - {sig}")
        lines.append(f"- Before risk: {finding.before_risk or 'Potential exploit path remains open.'}")
        lines.append(f"- After fix: {finding.after_fix or 'Unsafe behavior is replaced with safer handling.'}")
        lines.append(
            f"- Security impact: {finding.security_impact or 'Attack surface is reduced and reliability improves.'}"
        )

        if ctx.get("enclosing_function_body"):
            lines.append("")
            lines.append("**Vulnerable function body:**")
            lines.append("```")
            body = ctx["enclosing_function_body"]
            lines.append(body[:1600] if len(body) > 1600 else body)
            lines.append("```")

        lines.append("")
        lines.append("```diff")
        lines.append(finding.fix_patch_unified_diff or _fallback_patch(finding))
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


def _fallback_diff_explanation(finding: Finding) -> dict[str, str]:
    return {
        "before_risk": (
            f"The current code in {finding.file_path} may allow attacker-controlled input "
            "to reach a sensitive operation."
        ),
        "after_fix": (
            "The patch introduces safer handling (validation, escaping, or safer API usage) "
            "before the sensitive operation executes."
        ),
        "security_impact": (
            "This reduces exploitability, lowers risk for this code path, and improves overall security posture."
        ),
    }


def _collect_repo_exploitability_signals(repo_dir: Path) -> dict[str, bool | int]:
    route_keywords = ("route", "router", "controller", "view", "endpoint", "api")
    auth_keywords = ("auth", "jwt", "oauth", "rbac", "permission", "login_required")
    waf_keywords = ("waf", "cloudflare", "modsecurity")

    route_like_files = 0
    auth_files = 0
    waf_files = 0
    total_files = 0

    for path in repo_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORE_DIR_NAMES for part in path.parts):
            continue
        total_files += 1
        p = str(path).lower()
        if any(k in p for k in route_keywords):
            route_like_files += 1
        if any(k in p for k in auth_keywords):
            auth_files += 1
        if any(k in p for k in waf_keywords):
            waf_files += 1
        if total_files >= 3000:
            break

    return {
        "route_like_files": route_like_files,
        "auth_files": auth_files,
        "waf_related_files": waf_files,
        "large_codebase": total_files >= 1200,
    }


def _heuristic_exploitability(finding: Finding, repo_signals: dict[str, bool | int]) -> dict:
    score = 0
    signals: list[str] = []

    if finding.severity == "critical":
        score += 3
        signals.append("Critical severity increases exploitability priority.")
    elif finding.severity == "high":
        score += 2
        signals.append("High severity finding.")
    elif finding.severity == "medium":
        score += 1

    fp = finding.file_path.lower()
    if any(k in fp for k in ("route", "router", "controller", "view", "api", "endpoint")):
        score += 2
        signals.append("Finding appears in a route/controller path.")
    if any(k in fp for k in ("test", "spec", "example", "docs", "readme")):
        score -= 2
        signals.append("File path suggests non-production/test context.")

    snippet = (finding.code_snippet or "").lower()
    if any(k in snippet for k in ("request", "req.", "query", "params", "body", "user_input")):
        score += 2
        signals.append("Untrusted input markers seen near vulnerable sink.")
    if "safe" in snippet and ("escape" in snippet or "sanitize" in snippet or "parameter" in snippet):
        score -= 1
        signals.append("Possible compensating sanitization/parameterization nearby.")

    category = finding.category.lower()
    if category in {"sql_injection", "command_injection", "unsafe_eval", "private_key"}:
        score += 2
        signals.append(f"Category {category} often has direct exploit paths.")
    if category in {"dependency_review"}:
        score -= 2
        signals.append("Dependency review finding typically needs context, not immediate exploitability.")

    auth_files = int(repo_signals.get("auth_files", 0))
    if auth_files > 0:
        signals.append("Auth-related files exist; path-level protections may apply.")

    if score >= 6:
        verdict = "likely_exploitable"
    elif score <= 1:
        verdict = "context_blocked"
    else:
        verdict = "needs_manual_validation"

    if verdict == "likely_exploitable":
        reachability = "Evidence suggests attacker-controlled input can likely reach this sink in runtime paths."
        poc = "Safe PoC candidate: trigger with benign payload in staging and confirm sink execution without destructive action."
    elif verdict == "context_blocked":
        reachability = "Current evidence indicates mitigating context or non-runtime/test path likely blocks practical exploitation."
        poc = "Safe PoC candidate: verify route exposure and auth boundary first; exploit path appears constrained."
    else:
        reachability = "Some exploit path signals exist, but code/context evidence is not yet sufficient for a strong verdict."
        poc = "Safe PoC candidate: add request-to-sink trace logging in staging to confirm reachability before escalation."

    return {
        "verdict": verdict,
        "reachability_summary": reachability,
        "poc_summary": poc,
        "proof_signals": signals[:6],
    }
