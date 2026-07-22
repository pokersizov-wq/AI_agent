from __future__ import annotations

from pathlib import Path
import re

from .log_parser import LogParser
from .event_ranking import rank_events
from .models import IncidentContext
from .triage_models import CodeHit, GitFinding, IdentifierFinding, ScannedLogLine, TriageEvidence


SIGNAL_RE = re.compile(r"\b(ERROR|FATAL|CRITICAL|WARN|WARNING|Exception|Caused by|Traceback|SQLException|SQLSTATE)\b")


class EvidencePackBuilder:
    def render(
        self,
        incident_dir: Path,
        context: IncidentContext,
        log_paths: tuple[Path, ...],
        time_window_lines: tuple[ScannedLogLine, ...],
        error_lines: tuple[ScannedLogLine, ...],
        correlated_lines: tuple[ScannedLogLine, ...],
        identifiers: tuple[IdentifierFinding, ...],
        search_terms: tuple[str, ...],
        code_hits: tuple[CodeHit, ...],
        git_findings: tuple[GitFinding, ...],
        gaps: tuple[str, ...],
    ) -> str:
        lines: list[str] = [
            "# Evidence pack",
            "",
            "Этот файл предназначен для локальной LLM. Он содержит не весь архив логов, а короткий набор фактов, которые уже добыли инструменты.",
            "",
            "## Incident context",
            "",
            f"- Source: `{context.source_path or 'unknown'}`",
            f"- Description: {context.description or 'не указано'}",
            f"- Expected behavior: {context.expected_behavior or 'не указано'}",
            f"- Incident directory: `{incident_dir}`",
            f"- Logs considered: `{len(log_paths)}`",
            "",
        ]
        lines.extend(self._log_summary(time_window_lines, error_lines, correlated_lines))
        lines.extend(self._top_stack_traces(error_lines))
        lines.extend(self._identifiers(identifiers))
        lines.extend(self._search_terms(search_terms))
        lines.extend(self._code_hits(code_hits))
        lines.extend(self._git_findings(git_findings))
        lines.extend(self._gaps(gaps))
        lines.extend(self._llm_prompt())
        return "\n".join(lines).rstrip() + "\n"

    def _log_summary(
        self,
        time_window_lines: tuple[ScannedLogLine, ...],
        error_lines: tuple[ScannedLogLine, ...],
        correlated_lines: tuple[ScannedLogLine, ...],
    ) -> list[str]:
        lines = [
            "## Log facts",
            "",
            f"- Lines in requested time window: `{len(time_window_lines)}`",
            f"- Error/WARN/stacktrace lines collected: `{len(error_lines)}`",
            f"- Correlated lines by ids: `{len(correlated_lines)}`",
            "",
        ]
        window_excerpt = self._window_excerpt_lines(time_window_lines)
        if window_excerpt:
            lines.append("### Time window excerpt")
            lines.append("")
            lines.append("```text")
            lines.extend(line.render() for line in window_excerpt[:200])
            if len(window_excerpt) > 200:
                lines.append(f"... truncated {len(window_excerpt) - 200} diagnostic lines")
            elif len(time_window_lines) > len(window_excerpt):
                lines.append(f"... skipped {len(time_window_lines) - len(window_excerpt)} low-signal lines from the time window")
            lines.append("```")
            lines.append("")

        if error_lines:
            lines.append("### Error excerpt")
            lines.append("")
            lines.append("```text")
            lines.extend(line.render() for line in error_lines[:300])
            if len(error_lines) > 300:
                lines.append(f"... truncated {len(error_lines) - 300} lines")
            lines.append("```")
            lines.append("")

        if correlated_lines:
            lines.append("### Correlated events excerpt")
            lines.append("")
            lines.append("```text")
            lines.extend(line.render() for line in correlated_lines[:250])
            if len(correlated_lines) > 250:
                lines.append(f"... truncated {len(correlated_lines) - 250} lines")
            lines.append("```")
            lines.append("")
        return lines

    def _window_excerpt_lines(self, lines: tuple[ScannedLogLine, ...]) -> tuple[ScannedLogLine, ...]:
        if len(lines) <= 300:
            return lines
        selected = tuple(line for line in lines if self._is_diagnostic_line(line.text))
        return selected or lines[:200]

    def _is_diagnostic_line(self, text: str) -> bool:
        lowered = text.lower()
        if "info >>> bean with name" in lowered and " initialized " in lowered:
            return False
        return bool(SIGNAL_RE.search(text))

    def _top_stack_traces(self, error_lines: tuple[ScannedLogLine, ...]) -> list[str]:
        parser = LogParser()
        text = "\n".join(line.text for line in error_lines[:2000])
        events = rank_events(parser.parse_text(text))[:10]
        lines = ["## Top stack traces and exceptions", ""]
        if not events:
            lines.extend(["No parsed stack traces were found in the evidence excerpts.", ""])
            return lines

        for index, event in enumerate(events, start=1):
            lines.append(f"### Event {index}")
            lines.append("")
            lines.append(f"- Severity: `{event.severity or 'unknown'}`")
            lines.append(f"- Timestamp: `{event.timestamp or 'unknown'}`")
            lines.append(f"- Exception: `{event.exception_type or 'unknown'}`")
            lines.append(f"- Message: {event.message or 'unknown'}")
            if event.frames:
                lines.append("- Top frames:")
                for frame in event.frames[:8]:
                    location = frame.file_path or "unknown"
                    if frame.line:
                        location = f"{location}:{frame.line}"
                    lines.append(f"  - `{frame.symbol or 'unknown'}` in `{location}`")
            lines.append("")
        return lines

    def _identifiers(self, identifiers: tuple[IdentifierFinding, ...]) -> list[str]:
        lines = ["## Correlation identifiers", ""]
        if not identifiers:
            lines.extend(["No request/trace/check/mark identifiers were found in selected evidence.", ""])
            return lines
        for item in identifiers[:30]:
            lines.append(f"- `{item.kind}` = `{item.value}` ({item.count} hit(s) in seed evidence)")
        lines.append("")
        return lines

    def _search_terms(self, terms: tuple[str, ...]) -> list[str]:
        lines = ["## Repository search terms", ""]
        if not terms:
            lines.extend(["No reliable search terms were extracted.", ""])
            return lines
        for term in terms[:40]:
            lines.append(f"- `{term}`")
        lines.append("")
        return lines

    def _code_hits(self, hits: tuple[CodeHit, ...]) -> list[str]:
        lines = ["## Code facts", ""]
        if not hits:
            lines.extend(["No code matches were found in the configured repositories.", ""])
            return lines
        for hit in hits[:30]:
            lines.append(f"### `{self._relative(hit.file_path, hit.repo_path)}:{hit.line_number}`")
            lines.append("")
            lines.append(f"- Repo: `{hit.repo_path}`")
            lines.append(f"- Term: `{hit.term}`")
            lines.append(f"- Score: `{hit.score:.2f}`")
            if hit.snippet:
                lines.append("")
                lines.append("```text")
                lines.append(hit.snippet)
                lines.append("```")
            lines.append("")
        return lines

    def _git_findings(self, findings: tuple[GitFinding, ...]) -> list[str]:
        lines = ["## Git archaeology", ""]
        if not findings:
            lines.extend(["No code hit was available for git history collection.", ""])
            return lines
        for finding in findings:
            lines.append(f"### `{self._relative(finding.file_path, finding.repo_path)}`")
            lines.append("")
            if not finding.available:
                lines.append(f"- Git unavailable: {finding.note}")
                lines.append("")
                continue
            lines.append("#### Recent file history")
            lines.append("")
            lines.append("```text")
            lines.append(finding.log_output[:5000])
            lines.append("```")
            lines.append("")
            lines.append("#### Blame near matched line")
            lines.append("")
            lines.append("```text")
            lines.append(finding.blame_output[:5000])
            lines.append("```")
            if finding.pickaxe_output:
                lines.append("")
                lines.append("#### Pickaxe search")
                lines.append("")
                lines.append("```text")
                lines.append(finding.pickaxe_output[:6000])
                lines.append("```")
            lines.append("")
        return lines

    def _gaps(self, gaps: tuple[str, ...]) -> list[str]:
        lines = ["## Missing information and caveats", ""]
        if not gaps:
            lines.extend(["No obvious evidence gaps were detected by the tooling.", ""])
            return lines
        for gap in gaps:
            lines.append(f"- {gap}")
        lines.append("")
        return lines

    def _llm_prompt(self) -> list[str]:
        return [
            "## Prompt for local LLM",
            "",
            "```text",
            "Проанализируй evidence pack как технический эксперт.",
            "",
            "Цели:",
            "1. Найти наиболее вероятное место ошибки.",
            "2. Найти код, который формирует сообщение ошибки или запускает проблемную ветку.",
            "3. Объяснить, почему система пришла к такому состоянию.",
            "4. Найти commit/номер задачи, если это подтверждается git history.",
            "5. Определить, похоже ли это на регрессию.",
            "6. Предложить минимальный фикс или диагностическую проверку.",
            "",
            "Ограничения:",
            "- Не выдумывай номер задачи, commit или причину.",
            "- Разделяй факты из логов, факты из кода, git-факты и гипотезы.",
            "- Если данных недостаточно, явно напиши, каких данных не хватает.",
            "- Не делай вывод о регрессии без точки сравнения: версии, даты деплоя, commit, changelog или воспроизводимого отличия.",
            "```",
            "",
        ]

    def _relative(self, path: Path, root: Path) -> str:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()
