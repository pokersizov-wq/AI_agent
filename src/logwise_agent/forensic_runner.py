from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from .archive_reader import LogArchiveExtractor
from .code_investigator import CodeInvestigator
from .domain_terms import extract_domain_terms
from .evidence_pack import EvidencePackBuilder
from .git_forensics import GitForensics
from .incident_workspace import IncidentWorkspace
from .log_forensics import LogForensics
from .models import IncidentContext
from .repo_forensics import RepoForensics
from .timestamping import parse_timestamp
from .triage_models import ScannedLogLine, TriageEvidence


class ForensicTriageRunner:
    def __init__(self, max_code_hits: int = 80) -> None:
        self.max_code_hits = max_code_hits

    def run(
        self,
        logs_path: Path,
        repo_paths: tuple[Path, ...],
        out_root: Path,
        timestamp: str | None = None,
        window_minutes: int = 5,
        description: str | None = None,
        expected_behavior: str | None = None,
        incident_id: str | None = None,
        keywords: tuple[str, ...] = (),
    ) -> TriageEvidence:
        target_timestamp = parse_timestamp(timestamp) if timestamp else None
        default_year = target_timestamp.year if target_timestamp else None
        workspace = IncidentWorkspace.create(out_root, logs_path, incident_id)
        context = IncidentContext(
            description=description,
            expected_behavior=expected_behavior,
            source_path=logs_path.resolve(),
        )
        artifacts = LogArchiveExtractor().collect(logs_path, workspace.logs_dir)
        log_paths = tuple(artifact.extracted_path for artifact in artifacts)
        scanner = LogForensics(default_year=default_year)
        scanned_lines = scanner.scan(log_paths)
        time_window_lines = scanner.extract_time_window(scanned_lines, target_timestamp, window_minutes)
        seed_for_errors = time_window_lines or scanned_lines
        error_lines = scanner.extract_error_lines(seed_for_errors)
        seed_lines = tuple(dict.fromkeys([*time_window_lines[:400], *error_lines[:600]]))
        identifiers = scanner.extract_identifiers(seed_lines)
        correlated_lines = scanner.correlate_by_identifiers(scanned_lines, identifiers)
        domain_terms = extract_domain_terms(description, expected_behavior, extra_terms=keywords)
        search_terms = scanner.extract_search_terms(
            tuple(dict.fromkeys([*seed_lines, *correlated_lines[:300]])),
            identifiers,
            extra_keywords=tuple(dict.fromkeys([*keywords, *domain_terms])),
        )
        code_hits = RepoForensics(max_hits=self.max_code_hits).search(repo_paths, search_terms)
        code_investigations = CodeInvestigator(max_findings=min(self.max_code_hits, 24)).investigate(
            repo_paths,
            tuple(dict.fromkeys([*domain_terms, *search_terms])),
        )
        git_findings = GitForensics().collect(code_hits, search_terms)
        gaps = self._gaps(
            timestamp=timestamp,
            time_window_lines=time_window_lines,
            identifiers=identifiers,
            code_hits=code_hits,
            git_findings=git_findings,
            context=context,
        )

        errors_path = self._write_lines(workspace.path / "errors_near_timestamp.log", error_lines, workspace.logs_dir)
        correlated_path = self._write_lines(workspace.path / "correlated_events.log", correlated_lines, workspace.logs_dir)
        evidence_pack = EvidencePackBuilder().render(
            incident_dir=workspace.path,
            context=context,
            log_paths=log_paths,
            time_window_lines=time_window_lines,
            error_lines=error_lines,
            correlated_lines=correlated_lines,
            identifiers=identifiers,
            domain_terms=domain_terms,
            search_terms=search_terms,
            code_hits=code_hits,
            code_investigations=code_investigations,
            git_findings=git_findings,
            gaps=gaps,
        )
        evidence_pack_path = workspace.path / "evidence_pack.md"
        evidence_pack_path.write_text(evidence_pack, encoding="utf-8")

        self._write_json(workspace.path / "manifest.json", self._manifest(context, log_paths, artifacts, target_timestamp))
        self._write_json(workspace.intermediate_dir / "log_inventory.json", [asdict(item) for item in artifacts])
        self._write_json(workspace.intermediate_dir / "time_window_lines.json", [self._line_to_dict(item) for item in time_window_lines])
        self._write_json(workspace.intermediate_dir / "error_lines.json", [self._line_to_dict(item) for item in error_lines])
        self._write_json(workspace.intermediate_dir / "correlated_lines.json", [self._line_to_dict(item) for item in correlated_lines])
        self._write_json(workspace.intermediate_dir / "identifiers.json", [asdict(item) for item in identifiers])
        self._write_json(workspace.intermediate_dir / "domain_terms.json", list(domain_terms))
        self._write_json(workspace.intermediate_dir / "search_terms.json", list(search_terms))
        self._write_json(workspace.intermediate_dir / "code_hits.json", [self._code_hit_to_dict(item) for item in code_hits])
        self._write_json(
            workspace.intermediate_dir / "code_investigations.json",
            [self._code_investigation_to_dict(item) for item in code_investigations],
        )
        self._write_json(workspace.intermediate_dir / "git_findings.json", [self._git_finding_to_dict(item) for item in git_findings])
        self._write_json(workspace.intermediate_dir / "gaps.json", list(gaps))

        return TriageEvidence(
            incident_dir=workspace.path,
            evidence_pack_path=evidence_pack_path,
            errors_path=errors_path,
            correlated_path=correlated_path,
            log_paths=log_paths,
            time_window_lines=time_window_lines,
            error_lines=error_lines,
            correlated_lines=correlated_lines,
            identifiers=identifiers,
            domain_terms=domain_terms,
            code_hits=code_hits,
            code_investigations=code_investigations,
            git_findings=git_findings,
            gaps=gaps,
        )

    def _gaps(
        self,
        timestamp: str | None,
        time_window_lines: tuple[ScannedLogLine, ...],
        identifiers,
        code_hits,
        git_findings,
        context: IncidentContext,
    ) -> tuple[str, ...]:
        gaps: list[str] = []
        if not context.description:
            gaps.append("Нет описания фактического поведения от заказчика.")
        if not context.expected_behavior:
            gaps.append("Нет описания ожидаемого поведения, поэтому нельзя честно отличить дефект от штатной логики.")
        if timestamp and not time_window_lines:
            gaps.append("По заданному timestamp не найдено строк в окне; нужно проверить часовой пояс, формат времени и период логов.")
        if not timestamp:
            gaps.append("Timestamp не задан, поэтому evidence pack собран по ошибкам во всем наборе логов, без привязки к конкретному моменту.")
        if not identifiers:
            gaps.append("Не найден requestId/traceId/checkId/mark/cis; корреляция между логами ограничена.")
        if not code_hits:
            gaps.append("Код по найденным терминам не найден; возможно, указан не тот репозиторий или нужна ветка релиза.")
        if not context.description and not context.expected_behavior:
            gaps.append("Нет бизнес-контекста, поэтому доменный поиск по коду ограничен логовыми терминами.")
        if git_findings and not any(item.available for item in git_findings):
            gaps.append("Git недоступен, поэтому commit/blame/regression evidence не собраны.")
        return tuple(gaps)

    def _write_lines(self, path: Path, lines: tuple[ScannedLogLine, ...], base_dir: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(line.render(base_dir) for line in lines).rstrip() + "\n", encoding="utf-8")
        return path

    def _write_json(self, path: Path, payload) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

    def _manifest(self, context, log_paths, artifacts, target_timestamp: datetime | None) -> dict:
        return {
            "created_at": datetime.now().astimezone().isoformat(),
            "source_path": str(context.source_path) if context.source_path else None,
            "description": context.description,
            "expected_behavior": context.expected_behavior,
            "target_timestamp": target_timestamp.isoformat() if target_timestamp else None,
            "log_count": len(log_paths),
            "artifact_count": len(artifacts),
        }

    def _line_to_dict(self, line: ScannedLogLine) -> dict:
        return {
            "source": str(line.source),
            "line_number": line.line_number,
            "timestamp": line.timestamp.isoformat() if line.timestamp else None,
            "severity": line.severity,
            "text": line.text,
        }

    def _code_hit_to_dict(self, hit) -> dict:
        return {
            "repo_path": str(hit.repo_path),
            "file_path": str(hit.file_path),
            "line_number": hit.line_number,
            "term": hit.term,
            "score": hit.score,
            "snippet": hit.snippet,
        }

    def _code_investigation_to_dict(self, finding) -> dict:
        return {
            "repo_path": str(finding.repo_path),
            "file_path": str(finding.file_path),
            "line_number": finding.line_number,
            "matched_terms": list(finding.matched_terms),
            "score": finding.score,
            "reason": finding.reason,
            "excerpt": finding.excerpt,
        }

    def _git_finding_to_dict(self, finding) -> dict:
        return {
            "repo_path": str(finding.repo_path),
            "file_path": str(finding.file_path),
            "available": finding.available,
            "log_output": finding.log_output,
            "blame_output": finding.blame_output,
            "pickaxe_output": finding.pickaxe_output,
            "note": finding.note,
        }
