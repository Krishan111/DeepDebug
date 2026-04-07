# DeepDebug

DeepDebug is a staged AI security auditor for GitHub repositories.

You give it a repo URL. It clones, maps, scans, validates context, reasons about exploitability, drafts fixes, and can open a GitHub PR with patch artifacts.

The key idea is simple: **do not ask an LLM to read an entire codebase at once**.  
Instead, run a deterministic pipeline that progressively increases understanding and spends LLM budget where it matters.

---

## Why this exists

Most scanners fail in one of two ways:

1. They are fast but noisy (lots of pattern matches, weak context).
2. They are smart but expensive/fragile at large-repo scale.

DeepDebug is built to sit in the middle:

- deterministic first pass to keep cost and runtime stable,
- targeted GLM-5.1 reasoning for high-value findings,
- explicit coverage and budget transparency so engineers can trust what was and was not analyzed.

---

## Architecture at a glance

DeepDebug uses a **single-brain, staged pipeline** (not a swarm of independent agents).

Reason: multi-agent systems look impressive, but they are harder to make deterministic, harder to debug, and expensive at scale.  
A single orchestrator with clear stages gives better repeatability for CI-like workflows.

### Pipeline

1. Clone repository
2. Map architecture (stack + repo shape)
3. GLM planning
4. Static scan (patterns + AST + dependency checks)
5. Deep context extraction
6. GLM triage
7. Exploitability proof mode
8. Patch generation
9. Final report

---

## The two core engineering choices

### 1) Budgeted multi-path execution

Large repos can exceed practical LLM limits fast, even with long context windows.

DeepDebug solves this with a budget controller:

- estimates repo size,
- chooses a budget profile (`full`, `balanced`, `constrained`),
- dynamically sets per-stage limits:
  - `triage_limit`
  - `proof_limit`
  - `patch_limit`

Top findings get full GLM treatment. Lower-ranked findings fall back to deterministic heuristics/templates.

This gives graceful degradation instead of timeout-or-crash behavior.

### 2) Deep context extraction (targeted understanding)

Instead of feeding giant file chunks, DeepDebug extracts context around each finding:

- enclosing function/method body,
- import surface,
- cross-file caller hints.

That context is injected into GLM prompts for triage, exploitability reasoning, and patch drafting.

This is what moves results from "regex alarm" to "actionable triage signal".

---

## What gets scanned

Current static layer includes:

- secret patterns (`AKIA...`, private keys, generic token patterns),
- Python sink patterns (`execute(f"...")`, `shell=True`, unsafe `yaml.load`),
- JavaScript sink patterns (`innerHTML`, `eval`, `child_process.exec`),
- Python AST checks for `eval`/`exec`,
- lightweight dependency review hints (`requirements.txt`, `package.json`).

Coverage metrics are emitted per run:

- total candidate files,
- selected files,
- files skipped by scan cap,
- oversized files skipped,
- effective coverage percentage.

---

## Reliability details

Several implementation choices are there specifically for real-world reliability:

- blocking work is offloaded with `asyncio.to_thread(...)` so API endpoints stay responsive,
- Windows-safe clone/checkouts via `git -c core.longpaths=true`,
- checkout-recovery path if clone succeeds but checkout fails,
- thread-safe in-memory state store (`AuditStore`) with immutable copies on reads,
- fallback behavior when GLM/API is unavailable (pipeline still completes).

---

## GLM-5.1 integration

DeepDebug uses GLM-5.1 for tasks that benefit from long-horizon reasoning:

- audit planning,
- finding refinement,
- exploitability verdict reasoning,
- before/after security explanations,
- patch draft generation,
- report summarization.

Calls are JSON-structured and include deterministic fallback payloads.

---

## GitHub fix PR mode

After an audit completes, DeepDebug can:

- validate token and fork target repo,
- create an audit branch,
- commit generated artifacts under `.deepdebug/`,
- push and open a PR automatically.

Artifacts include:

- `.deepdebug/security_audit_report.md`
- `.deepdebug/findings.json`
- `.deepdebug/patches/*.patch`

This keeps generated output reviewable and auditable before any source merge.

### Token requirements for cross-owner PRs

If you can create PRs for your own repos but get `403 Resource not accessible by personal access token` on other owners' repos, this is a GitHub token policy issue.

Use:

- a **classic Personal Access Token** with `public_repo` (public targets),
- or `repo` (private targets),
- and enable org SSO for the token if required.

Notes:

- Fine-grained PATs often fail fork creation across owners.
- Some organizations/repositories block forking entirely. In that case no token can bypass policy; fork/PR must follow the maintainer's contribution flow.

---

## Quickstart

### 1) Install

```bash
pip install -r requirements.txt
```

### 2) Configure

```bash
copy .env.example .env
```

Set required values:

- `ZAI_API_KEY`
- `ZAI_MODEL` (default `glm-5.1`)
- `ZAI_BASE_URL` (default `https://api.z.ai/api/paas/v4`)

Recommended paths:

- Linux/hosting: `DEEPDEBUG_WORK_ROOT=/tmp/dd_runs`
- Windows local: `DEEPDEBUG_WORK_ROOT=C:/dd_runs`

### 3) Run

```bash
uvicorn app.main:app --reload
```

Open: `http://127.0.0.1:8000`

---

## Deployment (Render)

DeepDebug requires a backend runtime (FastAPI + git + file system writes), so static-only hosting is not enough.

Recommended host: **Render** (free tier, easiest setup, public URL included).

### Option A: blueprint deploy (recommended)

1. Push this repo to GitHub.
2. In Render, create a new Blueprint and select this repo.
3. Render reads `render.yaml` and creates the web service automatically.
4. Set secret env vars in Render dashboard:
   - `ZAI_API_KEY`
   - `GITHUB_TOKEN` (optional unless you use PR mode)
5. Deploy.

### Option B: manual deploy

If not using blueprint:

- Environment: Python
- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Required env vars:
  - `ZAI_API_KEY`
  - `ZAI_MODEL=glm-5.1`
  - `ZAI_BASE_URL=https://api.z.ai/api/paas/v4`
  - `DEEPDEBUG_WORK_ROOT=/tmp/dd_runs`
  - `GITHUB_TOKEN` (optional unless PR mode)

No custom domain is required. Render gives you a default `*.onrender.com` URL.

---

## Environment variables

- `ZAI_API_KEY` - GLM API key
- `ZAI_MODEL` - model id (`glm-5.1`)
- `ZAI_BASE_URL` - API base URL
- `APP_HOST`, `APP_PORT` - server bind options
- `DEEPDEBUG_WORK_ROOT` - temp work root for cloned repos
- `MAX_SCAN_FILES` - scan file cap
- `MAX_SOURCE_FILE_SIZE_BYTES` - per-file size cap
- `GLM_TRIAGE_MAX_FINDINGS` - max findings for GLM triage
- `GLM_PROOF_MAX_FINDINGS` - max findings for exploitability GLM pass
- `GLM_PATCH_MAX_FINDINGS` - max findings for GLM patch drafting
- `MEDIUM_REPO_FILE_THRESHOLD` - budget profile threshold
- `LARGE_REPO_FILE_THRESHOLD` - budget profile threshold
- `GITHUB_TOKEN` - token for PR mode (or provide override in UI)

---

## API surface

- `POST /api/audits`  
  Body: `{ "repo_url": "https://github.com/owner/repo" }`

- `GET /api/audits/{audit_id}`

- `GET /api/audits/{audit_id}/report.md`

- `POST /api/audits/{audit_id}/create-fix-pr`  
  Body: `{ "github_token": "..." }` (optional override, falls back to env token)

- `GET /health`

---

## Known limits

- This is a triage accelerator, not a formal pentest replacement.
- Heuristics and pattern checks can still produce false positives/false negatives.
- Current storage is in-memory (good for local/hackathon use, not multi-node production).

---

