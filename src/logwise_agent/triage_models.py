from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


@dataclass(frozen=True)
class ScannedLogLine:
    source: Path
    line_number: int
    text: str
    timestamp: datetime | None = None
    severity: str | None = None

    def render(self, base_dir: Path | None = None) -> str:
        try:
            source = self.source.resolve().relative_to(base_dir.resolve()).as_posix() if base_dir else str(self.source)
        except ValueError:
            source = str(self.source)
        return f"{source}:{self.line_number}: {self.text}"


@dataclass(frozen=True)
class IdentifierFinding:
    kind: str
    value: str
    count: int


@dataclass(frozen=True)
class CodeHit:
    repo_path: Path
    file_path: Path
    line_number: int
    term: str
    score: float
    snippet: str


@dataclass(frozen=True)
class GitFinding:
    repo_path: Path
    file_path: Path
    available: bool
    log_output: str = ""
    blame_output: str = ""
    pickaxe_output: str = ""
    note: str = ""


@dataclass(frozen=True)
class CodeInvestigationFinding:
    repo_path: Path
    file_path: Path
    line_number: int
    matched_terms: tuple[str, ...]
    score: float
    reason: str
    excerpt: str


@dataclass(frozen=True)
class TriageEvidence:
    incident_dir: Path
    evidence_pack_path: Path
    errors_path: Path
    correlated_path: Path
    log_paths: tuple[Path, ...]
    time_window_lines: tuple[ScannedLogLine, ...]
    error_lines: tuple[ScannedLogLine, ...]
    correlated_lines: tuple[ScannedLogLine, ...]
    identifiers: tuple[IdentifierFinding, ...]
    domain_terms: tuple[str, ...]
    code_hits: tuple[CodeHit, ...]
    code_investigations: tuple[CodeInvestigationFinding, ...]
    git_findings: tuple[GitFinding, ...]
    gaps: tuple[str, ...] = field(default_factory=tuple)
