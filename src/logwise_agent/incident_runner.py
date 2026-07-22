from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .analyzer import IncidentAnalyzer
from .archive_reader import LogArchiveExtractor
from .incident_workspace import IncidentWorkspace
from .models import AnalysisResult, IncidentContext
from .reporting import MarkdownReporter


@dataclass(frozen=True)
class IncidentRun:
    result: AnalysisResult
    incident_dir: Path
    report_path: Path


class IncidentRunner:
    def __init__(self, max_results: int = 12) -> None:
        self.max_results = max_results

    def run(
        self,
        source_path: Path,
        repo_path: Path,
        incident_root: Path,
        description: str | None = None,
        expected_behavior: str | None = None,
        incident_id: str | None = None,
    ) -> IncidentRun:
        workspace = IncidentWorkspace.create(incident_root, source_path, incident_id)
        context = IncidentContext(
            description=description,
            expected_behavior=expected_behavior,
            source_path=source_path.resolve(),
        )
        artifacts = LogArchiveExtractor().collect(source_path, workspace.logs_dir)
        log_paths = tuple(artifact.extracted_path for artifact in artifacts)
        result = IncidentAnalyzer(max_results=self.max_results).analyze_many(
            log_paths=log_paths,
            repo_path=repo_path,
            context=context,
            artifacts=artifacts,
            incident_dir=workspace.path,
        )

        workspace.write_context(context)
        workspace.write_analysis(result)
        workspace.write_requests(result.info_requests)
        report_path = workspace.write_report(MarkdownReporter().render(result))
        return IncidentRun(result=result, incident_dir=workspace.path, report_path=report_path)
