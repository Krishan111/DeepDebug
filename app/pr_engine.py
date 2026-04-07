from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import httpx

from app.config import settings
from app.models import AuditRun, Finding


def parse_repo_url(repo_url: str) -> tuple[str, str]:
    parsed = urlparse(repo_url)
    if "github.com" not in parsed.netloc.lower():
        raise RuntimeError("Only GitHub repositories are supported for PR mode.")
    clean_path = parsed.path.strip("/").replace(".git", "")
    pieces = clean_path.split("/")
    if len(pieces) < 2:
        raise RuntimeError("Invalid GitHub repository URL.")
    return pieces[0], pieces[1]


def _sanitize_branch(repo: str, audit_id: str) -> str:
    base = re.sub(r"[^a-zA-Z0-9._-]", "-", repo.lower()).strip("-")
    short = audit_id.split("-")[0]
    return f"deepdebug/{base}-fixes-{short}"


async def create_fix_pr(audit: AuditRun, token: str) -> dict:
    owner, repo = parse_repo_url(audit.repo_url)
    branch_name = _sanitize_branch(repo, audit.audit_id)
    repo_full = f"{owner}/{repo}"

    async with httpx.AsyncClient(timeout=45.0) as client:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        user_login = await _get_user_login(client, headers)
        base_branch = await _get_default_branch(client, headers, repo_full)
        fork_full = await _ensure_fork(client, headers, repo_full, user_login, repo)

    pr_title = _build_pr_title(audit)
    pr_body = _build_pr_body(audit)

    return await asyncio.to_thread(
        _git_commit_and_open_pr,
        token,
        user_login,
        fork_full,
        repo_full,
        branch_name,
        base_branch,
        audit,
        pr_title,
        pr_body,
    )


async def _get_user_login(client: httpx.AsyncClient, headers: dict[str, str]) -> str:
    resp = await client.get("https://api.github.com/user", headers=headers)
    if resp.status_code != 200:
        raise RuntimeError("Invalid GitHub token or insufficient token scope.")
    login = resp.json().get("login")
    if not login:
        raise RuntimeError("Unable to fetch GitHub username from token.")
    return str(login)


async def _get_default_branch(client: httpx.AsyncClient, headers: dict[str, str], repo_full: str) -> str:
    resp = await client.get(f"https://api.github.com/repos/{repo_full}", headers=headers)
    if resp.status_code != 200:
        raise RuntimeError(f"Unable to access repository metadata for {repo_full}.")
    return str(resp.json().get("default_branch", "main"))


async def _ensure_fork(
    client: httpx.AsyncClient,
    headers: dict[str, str],
    base_repo_full: str,
    user_login: str,
    repo_name: str,
) -> str:
    target_fork = f"{user_login}/{repo_name}"
    check = await client.get(f"https://api.github.com/repos/{target_fork}", headers=headers)
    if check.status_code == 200:
        return target_fork

    create = await client.post(f"https://api.github.com/repos/{base_repo_full}/forks", headers=headers, json={})
    if create.status_code not in {202, 201}:
        raise RuntimeError(_format_fork_creation_error(create, base_repo_full))

    # Wait briefly for fork provisioning.
    for _ in range(20):
        await asyncio.sleep(1.5)
        chk = await client.get(f"https://api.github.com/repos/{target_fork}", headers=headers)
        if chk.status_code == 200:
            return target_fork
    raise RuntimeError("Fork was requested but did not become ready in time.")


def _format_fork_creation_error(resp: httpx.Response, base_repo_full: str) -> str:
    raw = resp.text[:400]
    try:
        payload = resp.json()
    except Exception:
        payload = {}

    message = str(payload.get("message", "")).strip() or raw
    docs_url = str(payload.get("documentation_url", "")).strip()
    repo_hint = (
        f"Target repository: {base_repo_full}. "
        "Some repositories/orgs block forking or restrict external PR flows."
    )

    if resp.status_code == 403 and "resource not accessible by personal access token" in message.lower():
        guidance = (
            "Fork creation failed due to token permissions. "
            "Use a classic Personal Access Token with `public_repo` scope "
            "(or `repo` for private repositories), and enable SSO if the org requires it. "
            "Fine-grained PATs commonly fail for cross-owner fork creation."
        )
        if docs_url:
            guidance += f" Docs: {docs_url}"
        return f"{guidance} {repo_hint}"

    if resp.status_code == 403:
        guidance = (
            "Fork creation was forbidden by GitHub permissions/policy. "
            "Your token may lack required scopes, or the target owner blocks forks."
        )
        if docs_url:
            guidance += f" Docs: {docs_url}"
        return f"{guidance} {repo_hint}"

    return f"Fork creation failed: {message}"


def _git_commit_and_open_pr(
    token: str,
    user_login: str,
    fork_full: str,
    base_repo_full: str,
    branch_name: str,
    base_branch: str,
    audit: AuditRun,
    pr_title: str,
    pr_body: str,
) -> dict:
    temp_root = Path(tempfile.gettempdir()) / "deepdebug_pr"
    temp_root.mkdir(parents=True, exist_ok=True)
    workdir = temp_root / audit.audit_id
    if workdir.exists():
        shutil.rmtree(workdir, ignore_errors=True)

    clone_url = f"https://x-access-token:{token}@github.com/{fork_full}.git"
    try:
        _run_git(["git", "-c", "core.longpaths=true", "clone", "--depth", "1", clone_url, str(workdir)], timeout=240)
        _run_git(["git", "-C", str(workdir), "checkout", "-b", branch_name], timeout=120)
        _write_fix_artifacts(workdir, audit)
        _run_git(["git", "-C", str(workdir), "add", "."], timeout=60)
        _run_git(
            [
                "git",
                "-C",
                str(workdir),
                "-c",
                "user.name=DeepDebug Bot",
                "-c",
                "user.email=deepdebug-bot@users.noreply.github.com",
                "commit",
                "-m",
                "DeepDebug: add security fix patch artifacts",
            ],
            timeout=120,
        )
        _run_git(["git", "-C", str(workdir), "push", "-u", "origin", branch_name], timeout=180)
        pr_url = _create_pr_http(token, base_repo_full, user_login, branch_name, base_branch, pr_title, pr_body)
        return {"url": pr_url, "branch": branch_name, "repo_full_name": fork_full}
    finally:
        if workdir.exists():
            shutil.rmtree(workdir, ignore_errors=True)


def _run_git(cmd: list[str], timeout: int) -> None:
    done = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=timeout)
    if done.returncode != 0:
        msg = done.stderr.strip() or done.stdout.strip() or "git command failed"
        raise RuntimeError(msg)


def _write_fix_artifacts(repo_dir: Path, audit: AuditRun) -> None:
    out = repo_dir / ".deepdebug"
    out.mkdir(parents=True, exist_ok=True)
    patches = out / "patches"
    patches.mkdir(parents=True, exist_ok=True)

    report = audit.report_markdown or "# DeepDebug Report\n\nNo report generated.\n"
    (out / "security_audit_report.md").write_text(report, encoding="utf-8")

    findings_dump = [f.model_dump() for f in audit.findings]
    (out / "findings.json").write_text(json.dumps(findings_dump, indent=2), encoding="utf-8")

    for idx, finding in enumerate(audit.findings, start=1):
        patch_name = f"{idx:02d}_{_slugify(finding.category)}.patch"
        patch_body = finding.fix_patch_unified_diff or finding.fix_patch_idea or "# patch unavailable"
        (patches / patch_name).write_text(patch_body, encoding="utf-8")


def _slugify(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", value.strip().lower()).strip("-") or "patch"


def _build_pr_title(audit: AuditRun) -> str:
    highish = [f for f in audit.findings if f.severity in {"critical", "high"}]
    return f"DeepDebug security patch set ({len(highish)} critical/high findings)"


def _build_pr_body(audit: AuditRun) -> str:
    top = audit.findings[:8]
    lines = [
        "## Summary",
        "",
        "Automated PR generated by DeepDebug to propose security remediations.",
        f"- Audit ID: `{audit.audit_id}`",
        f"- Repository scanned: `{audit.repo_url}`",
        f"- Total findings attached: **{len(audit.findings)}**",
        "",
        "## Included artifacts",
        "",
        "- `.deepdebug/security_audit_report.md`",
        "- `.deepdebug/findings.json`",
        "- `.deepdebug/patches/*.patch`",
        "",
        "## Top findings",
        "",
    ]
    if not top:
        lines.append("- No findings were captured in this run.")
    else:
        for finding in top:
            loc = f"{finding.file_path}:{finding.line}" if finding.line else finding.file_path
            lines.append(f"- `{finding.severity.upper()}` {finding.title} at `{loc}`")
    lines.extend(
        [
            "",
            "## Test plan",
            "",
            "- [ ] Review generated patch files",
            "- [ ] Manually validate each finding and exploitability",
            "- [ ] Apply/adjust patches in source code",
            "- [ ] Run project test suite and security checks",
        ]
    )
    return "\n".join(lines)


def _create_pr_http(
    token: str,
    base_repo_full: str,
    user_login: str,
    branch_name: str,
    base_branch: str,
    title: str,
    body: str,
) -> str:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
    }
    payload = {
        "title": title,
        "head": f"{user_login}:{branch_name}",
        "base": base_branch,
        "body": body,
    }
    resp = httpx.post(f"https://api.github.com/repos/{base_repo_full}/pulls", headers=headers, json=payload, timeout=45.0)
    if resp.status_code not in {200, 201}:
        detail = resp.text[:350]
        raise RuntimeError(f"PR creation failed: {detail}")
    return str(resp.json().get("html_url", ""))
