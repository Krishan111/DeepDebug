from __future__ import annotations

import threading
from datetime import datetime, timezone

from app.models import AuditRun, StepEvent


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditStore:
    def __init__(self) -> None:
        self._audits: dict[str, AuditRun] = {}
        self._lock = threading.Lock()

    def create(self, audit: AuditRun) -> None:
        with self._lock:
            self._audits[audit.audit_id] = audit

    def get(self, audit_id: str) -> AuditRun | None:
        with self._lock:
            audit = self._audits.get(audit_id)
            return audit.model_copy(deep=True) if audit else None

    def update(self, audit_id: str, **kwargs) -> None:
        with self._lock:
            audit = self._audits[audit_id]
            for key, value in kwargs.items():
                setattr(audit, key, value)
            audit.updated_at = _utc_now_iso()

    def append_step(self, audit_id: str, event: StepEvent) -> None:
        with self._lock:
            audit = self._audits[audit_id]
            audit.steps.append(event)
            audit.updated_at = _utc_now_iso()

    def append_error(self, audit_id: str, error: str) -> None:
        with self._lock:
            audit = self._audits[audit_id]
            audit.errors.append(error)
            audit.updated_at = _utc_now_iso()

    def set_progress(self, audit_id: str, progress_pct: int) -> None:
        with self._lock:
            audit = self._audits[audit_id]
            audit.progress_pct = max(0, min(100, progress_pct))
            audit.updated_at = _utc_now_iso()


audit_store = AuditStore()
