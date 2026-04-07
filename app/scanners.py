from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path

from app.config import settings
from app.models import Finding

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".json",
    ".yml",
    ".yaml",
    ".env",
    ".ini",
    ".cfg",
    ".toml",
    ".java",
    ".go",
    ".rb",
    ".php",
    ".cs",
}

IGNORE_DIR_NAMES = {
    ".git",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".idea",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("hardcoded_aws_key", re.compile(r"AKIA[0-9A-Z]{16}"), "high"),
    ("hardcoded_api_key", re.compile(r"(?i)(api[_-]?key|token|secret)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"), "high"),
    ("private_key", re.compile(r"-----BEGIN (RSA|EC|OPENSSH|DSA) PRIVATE KEY-----"), "critical"),
]

PYTHON_DANGEROUS_PATTERNS: list[tuple[str, re.Pattern[str], str, str]] = [
    ("sql_injection", re.compile(r"execute\(\s*f['\"].*\{.*\}"), "high", "Potential SQL query string interpolation."),
    ("command_injection", re.compile(r"subprocess\.(run|Popen|call)\(.+shell\s*=\s*True"), "high", "shell=True allows command injection."),
    ("ssrf", re.compile(r"requests\.(get|post)\(\s*user_input"), "medium", "Network call with raw user input."),
    ("unsafe_deserialization", re.compile(r"yaml\.load\("), "high", "yaml.load without SafeLoader may execute code."),
]

JS_DANGEROUS_PATTERNS: list[tuple[str, re.Pattern[str], str, str]] = [
    ("xss_innerhtml", re.compile(r"\.innerHTML\s*=\s*"), "high", "innerHTML may create XSS sinks."),
    ("eval_usage", re.compile(r"\beval\("), "high", "eval executes arbitrary code."),
    ("command_injection", re.compile(r"child_process\.(exec|execSync)\("), "high", "OS command execution call."),
]


def _line_for_index(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _mk_id(seed: str) -> str:
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()[:12]


def _safe_read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > settings.max_source_file_size_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return None


def iter_source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORE_DIR_NAMES for part in path.parts):
            continue
        if path.suffix.lower() in TEXT_EXTENSIONS or path.name in {"requirements.txt", "package.json"}:
            files.append(path)
            if len(files) >= settings.max_scan_files:
                break
    return files


def _iter_source_files_with_coverage(root: Path) -> tuple[list[Path], dict[str, int | float]]:
    files: list[Path] = []
    total_candidates = 0
    skipped_by_cap = 0
    max_scan_files = max(1, int(settings.max_scan_files))

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORE_DIR_NAMES for part in path.parts):
            continue
        if path.suffix.lower() in TEXT_EXTENSIONS or path.name in {"requirements.txt", "package.json"}:
            total_candidates += 1
            if len(files) < max_scan_files:
                files.append(path)
            else:
                skipped_by_cap += 1

    metrics: dict[str, int | float] = {
        "scan_total_candidate_files": total_candidates,
        "scan_selected_files": len(files),
        "scan_skipped_by_cap": skipped_by_cap,
        "scan_truncated": 1 if skipped_by_cap > 0 else 0,
    }
    return files, metrics


def detect_stack(root: Path) -> dict[str, bool]:
    return {
        "python": (root / "requirements.txt").exists() or any(p.suffix == ".py" for p in root.rglob("*.py")),
        "node": (root / "package.json").exists() or any(p.suffix in {".js", ".ts"} for p in root.rglob("*.js")),
    }


def scan_secrets(file_path: Path, text: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for category, pattern, severity in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            start = max(0, match.start() - 80)
            end = min(len(text), match.end() + 80)
            snippet = text[start:end].replace("\n", " ")
            findings.append(
                Finding(
                    finding_id=_mk_id(f"{rel_path}:{category}:{match.start()}"),
                    title=f"Possible {category.replace('_', ' ')}",
                    severity=severity,  # type: ignore[arg-type]
                    category=category,
                    file_path=rel_path,
                    line=_line_for_index(text, match.start()),
                    code_snippet=snippet[:240],
                    evidence="Pattern-based secret detection",
                    confidence=0.72,
                )
            )
    return findings


def scan_python_patterns(file_path: Path, text: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for category, pattern, severity, evidence in PYTHON_DANGEROUS_PATTERNS:
        for match in pattern.finditer(text):
            start = max(0, match.start() - 80)
            end = min(len(text), match.end() + 80)
            findings.append(
                Finding(
                    finding_id=_mk_id(f"{rel_path}:{category}:{match.start()}"),
                    title=f"Possible {category.replace('_', ' ')}",
                    severity=severity,  # type: ignore[arg-type]
                    category=category,
                    file_path=rel_path,
                    line=_line_for_index(text, match.start()),
                    code_snippet=text[start:end][:240],
                    evidence=evidence,
                    confidence=0.64,
                )
            )
    findings.extend(scan_python_ast(text, rel_path))
    return findings


def scan_python_ast(text: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(text)
    except Exception:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            findings.append(
                Finding(
                    finding_id=_mk_id(f"{rel_path}:ast_eval:{node.lineno}"),
                    title=f"Use of {node.func.id}()",
                    severity="high",
                    category="unsafe_eval",
                    file_path=rel_path,
                    line=node.lineno,
                    code_snippet=f"{node.func.id}(...)",
                    evidence="AST detected dynamic code execution.",
                    confidence=0.8,
                )
            )
    return findings


def scan_js_patterns(text: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for category, pattern, severity, evidence in JS_DANGEROUS_PATTERNS:
        for match in pattern.finditer(text):
            start = max(0, match.start() - 80)
            end = min(len(text), match.end() + 80)
            findings.append(
                Finding(
                    finding_id=_mk_id(f"{rel_path}:{category}:{match.start()}"),
                    title=f"Possible {category.replace('_', ' ')}",
                    severity=severity,  # type: ignore[arg-type]
                    category=category,
                    file_path=rel_path,
                    line=_line_for_index(text, match.start()),
                    code_snippet=text[start:end][:240],
                    evidence=evidence,
                    confidence=0.62,
                )
            )
    return findings


def scan_dependencies(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    req = root / "requirements.txt"
    if req.exists():
        text = _safe_read_text(req) or ""
        for idx, raw in enumerate(text.splitlines(), start=1):
            dep = raw.strip()
            if "==" not in dep or dep.startswith("#"):
                continue
            pkg = dep.split("==", 1)[0].lower()
            if pkg in {"django", "flask", "requests"}:
                findings.append(
                    Finding(
                        finding_id=_mk_id(f"dep:{pkg}:{idx}"),
                        title=f"Dependency review needed: {pkg}",
                        severity="low",
                        category="dependency_review",
                        file_path="requirements.txt",
                        line=idx,
                        code_snippet=dep,
                        evidence="Known high-usage package; check for latest security patches.",
                        confidence=0.4,
                    )
                )

    package_json = root / "package.json"
    if package_json.exists():
        text = _safe_read_text(package_json) or "{}"
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = {}
        for scope in ("dependencies", "devDependencies"):
            deps = data.get(scope, {})
            if not isinstance(deps, dict):
                continue
            for pkg, version in deps.items():
                if pkg in {"express", "lodash", "axios"}:
                    findings.append(
                        Finding(
                            finding_id=_mk_id(f"dep:{pkg}:{scope}"),
                            title=f"Dependency review needed: {pkg}",
                            severity="low",
                            category="dependency_review",
                            file_path="package.json",
                            line=None,
                            code_snippet=f"\"{pkg}\": \"{version}\"",
                            evidence="Popular package; verify current advisories.",
                            confidence=0.4,
                        )
                    )
    return findings


def run_static_scan(root: Path) -> tuple[list[Finding], dict[str, int | float]]:
    findings: list[Finding] = []
    files, coverage = _iter_source_files_with_coverage(root)
    metrics: dict[str, int | float] = {
        "files_scanned": 0,
        "python_files": 0,
        "js_ts_files": 0,
        "oversized_files_skipped": 0,
        **coverage,
    }

    for file_path in files:
        rel = str(file_path.relative_to(root)).replace("\\", "/")
        try:
            if file_path.stat().st_size > settings.max_source_file_size_bytes:
                metrics["oversized_files_skipped"] = int(metrics["oversized_files_skipped"]) + 1
                continue
        except Exception:
            continue
        text = _safe_read_text(file_path)
        if text is None:
            continue
        metrics["files_scanned"] = int(metrics["files_scanned"]) + 1
        findings.extend(scan_secrets(file_path, text, rel))
        suffix = file_path.suffix.lower()
        if suffix == ".py":
            metrics["python_files"] = int(metrics["python_files"]) + 1
            findings.extend(scan_python_patterns(file_path, text, rel))
        elif suffix in {".js", ".ts", ".tsx", ".jsx"}:
            metrics["js_ts_files"] = int(metrics["js_ts_files"]) + 1
            findings.extend(scan_js_patterns(text, rel))

    findings.extend(scan_dependencies(root))

    total_candidates = int(metrics.get("scan_total_candidate_files", 0))
    effective_selected = int(metrics.get("scan_selected_files", 0))
    scanned = int(metrics.get("files_scanned", 0))
    # Coverage transparency: scanned text files divided by total candidate text files.
    if total_candidates > 0:
        metrics["scan_coverage_pct"] = round((scanned / total_candidates) * 100.0, 2)
    else:
        metrics["scan_coverage_pct"] = 100.0
    metrics["scan_selected_pct"] = round((effective_selected / total_candidates) * 100.0, 2) if total_candidates else 100.0

    unique: dict[str, Finding] = {}
    for finding in findings:
        unique[finding.finding_id] = finding
    return list(unique.values()), metrics
