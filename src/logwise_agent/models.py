from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class StackFrame:
    raw: str
    symbol: str | None = None
    file_path: str | None = None
    line: int | None = None
    language: str | None = None


@dataclass(frozen=True)
class LogEvent:
    raw_lines: tuple[str, ...]
    severity: str | None = None
    timestamp: str | None = None
    exception_type: str | None = None
    message: str | None = None
    source: str | None = None
    frames: tuple[StackFrame, ...] = field(default_factory=tuple)

    @property
    def raw_text(self) -> str:
        return "\n".join(self.raw_lines)


@dataclass(frozen=True)
class CodeReference:
    path: Path
    line: int | None
    score: float
    reason: str
    snippet: str


@dataclass(frozen=True)
class Hypothesis:
    title: str
    confidence: str
    rationale: str
    next_step: str


@dataclass(frozen=True)
class IncidentContext:
    description: str | None = None
    expected_behavior: str | None = None
    source_path: Path | None = None


@dataclass(frozen=True)
class LogArtifact:
    original_path: str
    extracted_path: Path
    size_bytes: int
    error_hits: int
    source_kind: str


@dataclass(frozen=True)
class InfoRequest:
    question: str
    reason: str
    status: str = "open"


@dataclass(frozen=True)
class AnalysisResult:
    log_path: Path
    repo_path: Path
    events: tuple[LogEvent, ...]
    references: tuple[CodeReference, ...]
    hypotheses: tuple[Hypothesis, ...]
    log_paths: tuple[Path, ...] = field(default_factory=tuple)
    context: IncidentContext | None = None
    artifacts: tuple[LogArtifact, ...] = field(default_factory=tuple)
    info_requests: tuple[InfoRequest, ...] = field(default_factory=tuple)
    incident_dir: Path | None = None
