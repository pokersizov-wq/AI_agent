from __future__ import annotations

import json
import re
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import AnalysisResult, CodeReference, InfoRequest, IncidentContext, LogArtifact, LogEvent


class IncidentWorkspace:
    def __init__(self, incident_dir: Path) -> None:
        self.path = incident_dir.resolve()
        self.inputs_dir = self.path / "inputs"
        self.logs_dir = self.inputs_dir / "logs"
        self.intermediate_dir = self.path / "intermediate"

    @classmethod
    def create(cls, incident_root: Path, source_path: Path, incident_id: str | None = None) -> "IncidentWorkspace":
        incident_root.mkdir(parents=True, exist_ok=True)
        if incident_id is None:
            timestamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
            incident_id = f"{timestamp}-{_slugify(source_path.stem)}"
        workspace = cls(incident_root / incident_id)
        workspace.logs_dir.mkdir(parents=True, exist_ok=True)
        workspace.intermediate_dir.mkdir(parents=True, exist_ok=True)
        return workspace

    def write_context(self, context: IncidentContext) -> Path:
        lines = [
            "# Incident context",
            "",
            f"- Source: `{context.source_path or 'unknown'}`",
            "",
            "## Описание проблемы",
            "",
            context.description or "_Пока не указано._",
            "",
            "## Ожидаемое поведение",
            "",
            context.expected_behavior or "_Пока не указано._",
            "",
        ]
        return self._write_text("context.md", "\n".join(lines))

    def write_requests(self, requests: tuple[InfoRequest, ...]) -> Path:
        lines = ["# Additional information requests", ""]
        if not requests:
            lines.extend(["Открытых запросов нет.", ""])
        for index, request in enumerate(requests, start=1):
            lines.append(f"## Запрос {index}")
            lines.append("")
            lines.append(f"- Status: `{request.status}`")
            lines.append(f"- Question: {request.question}")
            lines.append(f"- Reason: {request.reason}")
            lines.append("")
        return self._write_text("requests.md", "\n".join(lines))

    def write_report(self, report: str) -> Path:
        return self._write_text("report.md", report)

    def write_analysis(self, result: AnalysisResult) -> None:
        self.write_json(
            "manifest.json",
            {
                "incident_dir": str(self.path),
                "created_at": datetime.now().astimezone().isoformat(),
                "source_path": str(result.context.source_path) if result.context and result.context.source_path else None,
                "repo_path": str(result.repo_path),
                "log_count": len(result.log_paths),
                "event_count": len(result.events),
                "code_reference_count": len(result.references),
                "hypothesis_count": len(result.hypotheses),
                "info_request_count": len(result.info_requests),
            },
        )
        self.write_json("intermediate/log_inventory.json", [self._artifact_to_dict(item) for item in result.artifacts])
        self.write_json("intermediate/events.json", [self._event_to_dict(item) for item in result.events])
        self.write_json(
            "intermediate/code_references.json",
            [self._reference_to_dict(item, result.repo_path) for item in result.references],
        )
        self.write_json("intermediate/hypotheses.json", [asdict(item) for item in result.hypotheses])
        self.write_json("intermediate/info_requests.json", [asdict(item) for item in result.info_requests])

    def write_json(self, relative_path: str, payload: Any) -> Path:
        path = self.path / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return path

    def _write_text(self, relative_path: str, content: str) -> Path:
        path = self.path / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content.rstrip() + "\n", encoding="utf-8")
        return path

    def _artifact_to_dict(self, artifact: LogArtifact) -> dict[str, Any]:
        return {
            "original_path": artifact.original_path,
            "extracted_path": str(artifact.extracted_path),
            "size_bytes": artifact.size_bytes,
            "error_hits": artifact.error_hits,
            "source_kind": artifact.source_kind,
        }

    def _event_to_dict(self, event: LogEvent) -> dict[str, Any]:
        return {
            "source": event.source,
            "severity": event.severity,
            "timestamp": event.timestamp,
            "exception_type": event.exception_type,
            "message": event.message,
            "frames": [asdict(frame) for frame in event.frames],
            "raw_lines": list(event.raw_lines),
        }

    def _reference_to_dict(self, reference: CodeReference, repo_path: Path) -> dict[str, Any]:
        try:
            relative_path = reference.path.resolve().relative_to(repo_path.resolve()).as_posix()
        except ValueError:
            relative_path = reference.path.as_posix()
        return {
            "path": str(reference.path),
            "relative_path": relative_path,
            "line": reference.line,
            "score": reference.score,
            "reason": reference.reason,
            "snippet": reference.snippet,
        }


def _slugify(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-._").lower()
    return slug[:80] or "incident"
