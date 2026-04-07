from __future__ import annotations

import os
import re
from pathlib import Path

from app.config import settings
from app.models import Finding
from app.scanners import IGNORE_DIR_NAMES, _safe_read_text

MAX_CONTEXT_CHARS = 2400
MAX_CALLERS = 6
MAX_CALLER_SNIPPET_CHARS = 300

_PY_DEF_RE = re.compile(r"^([ \t]*)(def|class)\s+(\w+)", re.MULTILINE)
_JS_FUNC_RE = re.compile(
    r"^([ \t]*)(?:export\s+)?(?:async\s+)?(?:function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=)",
    re.MULTILINE,
)


def extract_deep_context(finding: Finding, repo_dir: Path) -> dict[str, str]:
    file_path = repo_dir / finding.file_path
    text = _safe_read_text(file_path)
    if text is None:
        return _empty_context()

    line = finding.line or 1
    lines = text.splitlines(keepends=True)

    imports = _extract_imports(lines, file_path.suffix.lower())
    enclosing_name, enclosing_body = _extract_enclosing_block(lines, line, file_path.suffix.lower())
    callers = _find_callers(enclosing_name, repo_dir, finding.file_path) if enclosing_name else []

    return {
        "imports": imports[:MAX_CONTEXT_CHARS],
        "enclosing_function_name": enclosing_name or "",
        "enclosing_function_body": enclosing_body[:MAX_CONTEXT_CHARS],
        "callers": callers,
    }


def format_deep_context_for_prompt(ctx: dict) -> str:
    parts: list[str] = []
    if ctx.get("imports"):
        parts.append(f"[File imports]\n{ctx['imports']}")
    if ctx.get("enclosing_function_name"):
        parts.append(f"[Enclosing function: {ctx['enclosing_function_name']}]")
    if ctx.get("enclosing_function_body"):
        parts.append(f"[Function body]\n{ctx['enclosing_function_body']}")
    callers = ctx.get("callers", [])
    if callers:
        caller_lines = "\n".join(
            f"  - {c['caller_file']}:{c['caller_line']} | {c['snippet']}" for c in callers
        )
        parts.append(f"[Callers ({len(callers)})]\n{caller_lines}")
    return "\n\n".join(parts) if parts else "(no deep context available)"


def _empty_context() -> dict:
    return {
        "imports": "",
        "enclosing_function_name": "",
        "enclosing_function_body": "",
        "callers": [],
    }


def _extract_imports(lines: list[str], suffix: str) -> str:
    collected: list[str] = []
    for raw in lines:
        stripped = raw.strip()
        if suffix == ".py":
            if stripped.startswith(("import ", "from ")):
                collected.append(stripped)
        elif suffix in {".js", ".ts", ".tsx", ".jsx"}:
            if stripped.startswith(("import ", "const ", "require(")) or "require(" in stripped:
                if "require(" in stripped or stripped.startswith("import "):
                    collected.append(stripped)
        if len(collected) >= 40:
            break
    return "\n".join(collected)


def _extract_enclosing_block(lines: list[str], target_line: int, suffix: str) -> tuple[str, str]:
    if suffix == ".py":
        return _extract_python_block(lines, target_line)
    if suffix in {".js", ".ts", ".tsx", ".jsx"}:
        return _extract_js_block(lines, target_line)
    return _extract_generic_block(lines, target_line)


def _extract_python_block(lines: list[str], target_line: int) -> tuple[str, str]:
    best_start = -1
    best_name = ""
    best_indent = 999

    for match in _PY_DEF_RE.finditer("".join(lines)):
        match_line = "".join(lines).count("\n", 0, match.start()) + 1
        indent_len = len(match.group(1).expandtabs(4))
        name = match.group(3)
        if match_line <= target_line and indent_len < best_indent:
            best_start = match_line
            best_name = name
            best_indent = indent_len

    if best_start < 0:
        return _extract_generic_block(lines, target_line)

    block_lines: list[str] = []
    started = False
    for i, raw in enumerate(lines, start=1):
        if i < best_start:
            continue
        if i == best_start:
            started = True
        if started:
            if i > best_start and raw.strip() and not raw[0].isspace() and not raw.strip().startswith(("#", "@")):
                break
            block_lines.append(raw)
            if len(block_lines) >= 60:
                break

    return best_name, "".join(block_lines).rstrip()


def _extract_js_block(lines: list[str], target_line: int) -> tuple[str, str]:
    full = "".join(lines)
    best_start = -1
    best_name = ""

    for match in _JS_FUNC_RE.finditer(full):
        match_line = full.count("\n", 0, match.start()) + 1
        name = match.group(2) or match.group(3) or ""
        if match_line <= target_line:
            best_start = match_line
            best_name = name

    if best_start < 0:
        return _extract_generic_block(lines, target_line)

    block_lines: list[str] = []
    brace_depth = 0
    started = False
    for i, raw in enumerate(lines, start=1):
        if i < best_start:
            continue
        started = True
        block_lines.append(raw)
        brace_depth += raw.count("{") - raw.count("}")
        if started and brace_depth <= 0 and len(block_lines) > 1:
            break
        if len(block_lines) >= 80:
            break

    return best_name, "".join(block_lines).rstrip()


def _extract_generic_block(lines: list[str], target_line: int) -> tuple[str, str]:
    start = max(0, target_line - 8)
    end = min(len(lines), target_line + 12)
    return "", "".join(lines[start:end]).rstrip()


def _find_callers(func_name: str, repo_dir: Path, source_rel: str) -> list[dict[str, str]]:
    if not func_name or len(func_name) < 3:
        return []

    pattern = re.compile(re.escape(func_name) + r"\s*\(")
    callers: list[dict[str, str]] = []
    scanned = 0

    for path in repo_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORE_DIR_NAMES for part in path.parts):
            continue
        if path.suffix.lower() not in {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rb", ".php"}:
            continue
        rel = str(path.relative_to(repo_dir)).replace("\\", "/")
        if rel == source_rel:
            continue

        text = _safe_read_text(path)
        if text is None:
            continue

        for match in pattern.finditer(text):
            match_line = text.count("\n", 0, match.start()) + 1
            start = max(0, match.start() - 100)
            end = min(len(text), match.end() + 100)
            snippet = text[start:end].replace("\n", " ").strip()[:MAX_CALLER_SNIPPET_CHARS]
            callers.append({
                "caller_file": rel,
                "caller_line": str(match_line),
                "snippet": snippet,
            })
            if len(callers) >= MAX_CALLERS:
                return callers

        scanned += 1
        if scanned >= 800:
            break

    return callers
