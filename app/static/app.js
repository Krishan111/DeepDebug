const repoUrlEl = document.getElementById("repoUrl");
const startBtn = document.getElementById("startBtn");
const statusCard = document.getElementById("statusCard");
const statusLine = document.getElementById("statusLine");
const progressBar = document.getElementById("progressBar");
const stepsEl = document.getElementById("steps");
const findingsEl = document.getElementById("findings");
const findingsSnapshotEl = document.getElementById("findingsSnapshot");
const summaryEl = document.getElementById("summary");
const auditIdEl = document.getElementById("auditId");
const reportBtn = document.getElementById("reportBtn");
const createPrBtn = document.getElementById("createPrBtn");
const githubTokenEl = document.getElementById("githubToken");
const prStatusLine = document.getElementById("prStatusLine");

let pollTimer = null;
let currentAuditId = null;
let consecutivePollErrors = 0;
let prSubmissionPending = false;
const CREATE_PR_DEFAULT_TEXT = "Create GitHub Fix PR";

function escapeHtml(value) {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("\"", "&quot;")
    .replaceAll("'", "&#39;");
}

function setCreatePrLoading(isLoading) {
  if (isLoading) {
    createPrBtn.classList.add("loading");
    createPrBtn.textContent = "Creating PR...";
    createPrBtn.disabled = true;
  } else {
    createPrBtn.classList.remove("loading");
    createPrBtn.textContent = CREATE_PR_DEFAULT_TEXT;
  }
}

function severityClass(severity) {
  return `sev-${severity || "low"}`;
}

function verdictClass(verdict) {
  return `verdict-${verdict || "needs_manual_validation"}`;
}

function renderSteps(steps) {
  stepsEl.innerHTML = "";
  for (const step of steps || []) {
    const li = document.createElement("li");
    li.textContent = `${step.status.toUpperCase()} - ${step.name}: ${step.details}`;
    stepsEl.appendChild(li);
  }
}

function renderSummary(summary, metrics) {
  if (!summary) {
    summaryEl.innerHTML = "<p>No summary yet.</p>";
    return;
  }
  const risks = (summary.key_risks || []).map((r) => `<li>${r}</li>`).join("");
  const notes = (summary.system_notes || []).map((r) => `<li>${r}</li>`).join("");
  const plan = (summary.remediation_plan || []).map((r) => `<li>${r}</li>`).join("");
  const totalCandidates = Number(metrics?.scan_total_candidate_files ?? 0);
  const filesScanned = Number(metrics?.files_scanned ?? 0);
  const coveragePct = Number(metrics?.scan_coverage_pct ?? 0).toFixed(2);
  const selectedPct = Number(metrics?.scan_selected_pct ?? 0).toFixed(2);
  const scanTruncated = Number(metrics?.scan_truncated ?? 0) === 1 ? "yes" : "no";
  const budgetProfile = metrics?.budget_profile || "balanced";
  summaryEl.innerHTML = `
    <p><strong>Risk level:</strong> ${summary.risk_level || "info"}</p>
    <p><strong>Files scanned:</strong> ${metrics?.files_scanned ?? 0} | <strong>GLM enabled:</strong> ${metrics?.glm_enabled ? "yes" : "no"}</p>
    <p><strong>Coverage:</strong> ${filesScanned}/${totalCandidates} files (${coveragePct}%) | <strong>Selected for scan:</strong> ${selectedPct}% | <strong>Truncated:</strong> ${scanTruncated}</p>
    <p><strong>Budget profile:</strong> ${escapeHtml(budgetProfile)} | triage=${metrics?.budget_triage_limit ?? 0}, proof=${metrics?.budget_proof_limit ?? 0}, patch=${metrics?.budget_patch_limit ?? 0}</p>
    <p><strong>Key risks</strong></p>
    <ul>${risks}</ul>
    <p><strong>System notes</strong></p>
    <ul>${notes}</ul>
    <p><strong>Remediation plan</strong></p>
    <ul>${plan}</ul>
  `;
}

function renderPrState(pr) {
  const status = pr?.status || "idle";
  const message = pr?.message || "No PR job started yet.";
  const safeStatus = escapeHtml(status);
  const safeMessage = escapeHtml(message);
  if (pr?.url) {
    const safeUrl = escapeHtml(pr.url);
    prStatusLine.innerHTML = `Fix PR status: ${safeStatus} - ${safeMessage} | PR: <a href="${safeUrl}" target="_blank" rel="noopener noreferrer">${safeUrl}</a>`;
  } else {
    prStatusLine.textContent = `Fix PR status: ${status} - ${message}`;
  }
}

function renderFindings(findings) {
  findingsEl.innerHTML = "";
  if (!findings || findings.length === 0) {
    if (findingsSnapshotEl) {
      findingsSnapshotEl.innerHTML = `
        <span class="snapshot-chip critical">Critical: 0</span>
        <span class="snapshot-chip high">High: 0</span>
        <span class="snapshot-chip medium">Medium: 0</span>
        <span class="snapshot-chip low">Low: 0</span>
      `;
    }
    findingsEl.innerHTML = "<p>No findings yet.</p>";
    return;
  }
  const severities = ["critical", "high", "medium", "low"];
  const grouped = {
    critical: [],
    high: [],
    medium: [],
    low: [],
  };

  for (const finding of findings) {
    const level = severities.includes(finding.severity) ? finding.severity : "low";
    grouped[level].push(finding);
  }

  if (findingsSnapshotEl) {
    findingsSnapshotEl.innerHTML = `
      <span class="snapshot-chip critical">Critical: ${grouped.critical.length}</span>
      <span class="snapshot-chip high">High: ${grouped.high.length}</span>
      <span class="snapshot-chip medium">Medium: ${grouped.medium.length}</span>
      <span class="snapshot-chip low">Low: ${grouped.low.length}</span>
    `;
  }

  for (const level of severities) {
    const items = grouped[level];
    if (!items.length) {
      continue;
    }
    const section = document.createElement("section");
    section.className = `severity-group sev-${level}`;

    const heading = document.createElement("h3");
    heading.className = "severity-heading";
    heading.textContent = `${level.toUpperCase()} (${items.length})`;
    section.appendChild(heading);

    for (const finding of items) {
      const ctx = finding.deep_context || {};
      const hasContext = ctx.enclosing_function_name || (ctx.callers && ctx.callers.length);

      let contextHtml = "";
      if (hasContext) {
        const funcName = ctx.enclosing_function_name
          ? `<span class="ctx-func-name">${escapeHtml(ctx.enclosing_function_name)}</span>`
          : "";
        const callersHtml = (ctx.callers || [])
          .map((c) => `<span class="ctx-caller">${escapeHtml(c.caller_file)}:${escapeHtml(c.caller_line)}</span>`)
          .join(", ");
        const bodyPreview = ctx.enclosing_function_body
          ? `<details class="ctx-body-toggle"><summary>Show function body</summary><code class="ctx-body">${escapeHtml(ctx.enclosing_function_body)}</code></details>`
          : "";
        contextHtml = `
          <div class="deep-context-card">
            <p class="ctx-title">Deep Code Context</p>
            ${funcName ? `<p><strong>Enclosing function:</strong> ${funcName}</p>` : ""}
            ${callersHtml ? `<p><strong>Called from:</strong> ${callersHtml}</p>` : ""}
            ${bodyPreview}
          </div>
        `;
      }

      const div = document.createElement("div");
      div.className = `finding ${severityClass(finding.severity)}`;
      div.innerHTML = `
        <h3>${finding.title} (${finding.severity.toUpperCase()})</h3>
        <p class="verdict-pill ${verdictClass(finding.exploitability_verdict)}">
          Exploitability: ${(finding.exploitability_verdict || "needs_manual_validation").replaceAll("_", " ")}
        </p>
        <p><strong>Category:</strong> ${finding.category}</p>
        <p><strong>File:</strong> ${finding.file_path}${finding.line ? `:${finding.line}` : ""}</p>
        ${contextHtml}
        <p><strong>Evidence:</strong> ${finding.evidence || "n/a"}</p>
        <p><strong>CWE:</strong> ${finding.cwe || "CWE-20"}</p>
        <p><strong>Attack vector:</strong> ${finding.attack_vector || "pending..."}</p>
        <p><strong>Reachability:</strong> ${finding.reachability_summary || "Evaluating runtime reachability..."}</p>
        <p><strong>Safe PoC simulation:</strong> ${finding.poc_summary || "PoC guidance pending..."}</p>
        ${
          (finding.proof_signals || []).length
            ? `<p><strong>Proof signals:</strong> ${(finding.proof_signals || []).map((s) => escapeHtml(s)).join(" | ")}</p>`
            : ""
        }
        <p><strong>Fix recommendation:</strong> ${finding.recommended_fix || "pending..."}</p>
        <p><strong>Patch idea:</strong> ${finding.fix_patch_idea || "pending..."}</p>
        <div class="diff-card">
          <p class="diff-title">Before/After Secure Diff Explanation</p>
          <p><strong>Before:</strong> ${finding.before_risk || "Potential exploit path remains open."}</p>
          <p><strong>After:</strong> ${finding.after_fix || "Unsafe behavior is replaced with safer handling."}</p>
          <p><strong>Impact:</strong> ${finding.security_impact || "Attack surface is reduced and security posture improves."}</p>
        </div>
        <code>${finding.code_snippet || ""}</code>
        <p><strong>Patch draft:</strong></p>
        <code>${finding.fix_patch_unified_diff || ""}</code>
      `;
      section.appendChild(div);
    }
    findingsEl.appendChild(section);
  }
}

async function fetchAudit(auditId) {
  const resp = await fetch(`/api/audits/${auditId}`);
  if (!resp.ok) {
    throw new Error("Unable to fetch audit");
  }
  return await resp.json();
}

async function pollAudit(auditId) {
  try {
    const run = await fetchAudit(auditId);
    consecutivePollErrors = 0;
    statusLine.textContent = `Status: ${run.status}`;
    progressBar.value = run.progress_pct || 0;
    renderSteps(run.steps);
    renderSummary(run.summary, run.metrics);
    renderFindings(run.findings);
    renderPrState(run.fix_pr);

    const auditTerminal = run.status === "completed" || run.status === "failed";
    const prRunning = run.fix_pr?.status === "running";
    const prTerminal = run.fix_pr?.status === "completed" || run.fix_pr?.status === "failed";
    const prBusy = prRunning || prSubmissionPending;

    if (prBusy) {
      setCreatePrLoading(true);
    }
    if (prTerminal) {
      prSubmissionPending = false;
      setCreatePrLoading(false);
    }

    if (auditTerminal && !prRunning) {
      clearInterval(pollTimer);
      pollTimer = null;
      reportBtn.disabled = run.status !== "completed";
      if (!prSubmissionPending && !prRunning) {
        createPrBtn.disabled = run.status !== "completed";
      }
    }
    if (prBusy) {
      createPrBtn.disabled = true;
    } else if (run.status === "completed") {
      createPrBtn.disabled = false;
    }
  } catch (err) {
    consecutivePollErrors += 1;
    statusLine.textContent = `Temporary fetch issue (${consecutivePollErrors}): ${err.message}`;
    if (consecutivePollErrors >= 5) {
      clearInterval(pollTimer);
      pollTimer = null;
      statusLine.textContent = `Error: ${err.message}. Stopped polling after repeated failures.`;
    }
  }
}

startBtn.addEventListener("click", async () => {
  const repoUrl = repoUrlEl.value.trim();
  if (!repoUrl) {
    alert("Please paste a public GitHub repository URL.");
    return;
  }
  startBtn.disabled = true;
  startBtn.textContent = "Starting...";
  try {
    const resp = await fetch("/api/audits", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repo_url: repoUrl }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      throw new Error(data?.detail || "Failed to start audit");
    }
    statusCard.hidden = false;
    auditIdEl.textContent = `Audit ID: ${data.audit_id}`;
    currentAuditId = data.audit_id;
    consecutivePollErrors = 0;
    prSubmissionPending = false;
    setCreatePrLoading(false);
    reportBtn.disabled = true;
    createPrBtn.disabled = true;
    prStatusLine.textContent = "Fix PR status: idle";
    await pollAudit(data.audit_id);
    pollTimer = setInterval(() => pollAudit(data.audit_id), 2000);
  } catch (err) {
    alert(`Unable to start audit: ${err.message}`);
  } finally {
    startBtn.disabled = false;
    startBtn.textContent = "Run Audit";
  }
});

reportBtn.addEventListener("click", async () => {
  if (!currentAuditId) {
    return;
  }
  const resp = await fetch(`/api/audits/${currentAuditId}/report.md`);
  if (!resp.ok) {
    alert("Report not ready yet.");
    return;
  }
  const text = await resp.text();
  const blob = new Blob([text], { type: "text/markdown" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `deepdebug-report-${currentAuditId}.md`;
  a.click();
  URL.revokeObjectURL(url);
});

createPrBtn.addEventListener("click", async () => {
  if (!currentAuditId) {
    return;
  }
  prSubmissionPending = true;
  setCreatePrLoading(true);
  prStatusLine.textContent = "Fix PR status: running - Submitting PR creation job...";
  try {
    const payload = { github_token: (githubTokenEl.value || "").trim() };
    const resp = await fetch(`/api/audits/${currentAuditId}/create-fix-pr`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok) {
      throw new Error(data?.detail || "Unable to start fix PR job");
    }
    if (!pollTimer) {
      pollTimer = setInterval(() => pollAudit(currentAuditId), 2000);
    }
    await pollAudit(currentAuditId);
  } catch (err) {
    prSubmissionPending = false;
    setCreatePrLoading(false);
    prStatusLine.textContent = `Fix PR status: failed - ${err.message}`;
    createPrBtn.disabled = false;
  }
});
