from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    zai_api_key: str = os.getenv("ZAI_API_KEY", "").strip()
    zai_model: str = os.getenv("ZAI_MODEL", "glm-5.1").strip()
    zai_base_url: str = os.getenv("ZAI_BASE_URL", "https://api.z.ai/api/paas/v4").strip().rstrip("/")
    app_host: str = os.getenv("APP_HOST", "127.0.0.1").strip()
    app_port: int = int(os.getenv("APP_PORT", "8000"))
    work_root: str = os.getenv(
        "DEEPDEBUG_WORK_ROOT",
        str(Path(tempfile.gettempdir()) / "dd_runs"),
    ).strip()
    max_source_file_size_bytes: int = int(os.getenv("MAX_SOURCE_FILE_SIZE_BYTES", str(350_000)))
    max_scan_files: int = int(os.getenv("MAX_SCAN_FILES", "1800"))
    glm_triage_max_findings: int = int(os.getenv("GLM_TRIAGE_MAX_FINDINGS", "24"))
    glm_proof_max_findings: int = int(os.getenv("GLM_PROOF_MAX_FINDINGS", "20"))
    glm_patch_max_findings: int = int(os.getenv("GLM_PATCH_MAX_FINDINGS", "12"))
    large_repo_file_threshold: int = int(os.getenv("LARGE_REPO_FILE_THRESHOLD", "2500"))
    medium_repo_file_threshold: int = int(os.getenv("MEDIUM_REPO_FILE_THRESHOLD", "900"))
    github_token: str = os.getenv("GITHUB_TOKEN", "").strip()


settings = Settings()
