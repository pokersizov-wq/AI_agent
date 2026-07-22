from __future__ import annotations

from pathlib import Path

from .event_ranking import rank_events
from .models import AnalysisResult, CodeReference, LogEvent


class MarkdownReporter:
    def render(self, result: AnalysisResult) -> str:
        lines: list[str] = [
            "# Incident analysis report",
            "",
            f"- Incident directory: `{result.incident_dir or 'not created'}`",
            f"- Logs analyzed: `{len(result.log_paths) or 1}`",
            f"- Repository: `{result.repo_path}`",
            f"- Error events found: `{len(result.events)}`",
            f"- Code references found: `{len(result.references)}`",
            "",
        ]

        lines.extend(self._context(result))
        lines.extend(self._artifacts(result))
        lines.extend(self._summary(result))
        lines.extend(self._events(result.events))
        lines.extend(self._references(result.references, result.repo_path))
        lines.extend(self._hypotheses(result))
        lines.extend(self._info_requests(result))
        lines.extend(self._next_checks(result))
        return "\n".join(lines).rstrip() + "\n"

    def _context(self, result: AnalysisResult) -> list[str]:
        if result.context is None:
            return []
        return [
            "## Контекст",
            "",
            f"- Source: `{result.context.source_path or 'unknown'}`",
            f"- Описание: {result.context.description or 'не указано'}",
            f"- Ожидаемое поведение: {result.context.expected_behavior or 'не указано'}",
            "",
        ]

    def _artifacts(self, result: AnalysisResult) -> list[str]:
        if not result.artifacts:
            return []
        lines = ["## Артефакты логов", ""]
        for artifact in result.artifacts[:20]:
            lines.append(
                f"- `{artifact.original_path}` -> `{artifact.extracted_path}` "
                f"({artifact.size_bytes} bytes, error hits: `{artifact.error_hits}`)"
            )
        if len(result.artifacts) > 20:
            lines.append(f"- ...и еще `{len(result.artifacts) - 20}` файлов в инвентаре инцидента.")
        lines.append("")
        return lines

    def _summary(self, result: AnalysisResult) -> list[str]:
        if not result.events:
            return [
                "## Краткий вывод",
                "",
                "Явных ошибок или stack trace в логе не найдено. Нужен более полный фрагмент лога или идентификатор запроса.",
                "",
            ]

        primary = rank_events(result.events)[0]
        message = primary.message or "сообщение не выделено"
        exception = primary.exception_type or "тип ошибки не выделен"
        return [
            "## Краткий вывод",
            "",
            f"Главное событие: `{exception}` - {message}",
            "",
        ]

    def _events(self, events: tuple[LogEvent, ...]) -> list[str]:
        lines = ["## Найденные события", ""]
        if not events:
            lines.extend(["События не найдены.", ""])
            return lines

        ranked_events = rank_events(events)
        shown_events = ranked_events[:20]
        for index, event in enumerate(shown_events, start=1):
            lines.append(f"### Событие {index}")
            lines.append("")
            lines.append(f"- Source: `{event.source or 'unknown'}`")
            lines.append(f"- Severity: `{event.severity or 'unknown'}`")
            lines.append(f"- Timestamp: `{event.timestamp or 'unknown'}`")
            lines.append(f"- Exception: `{event.exception_type or 'unknown'}`")
            lines.append(f"- Message: {event.message or 'unknown'}")
            lines.append(f"- Stack frames: `{len(event.frames)}`")
            if event.frames:
                lines.append("")
                lines.append("Top frames:")
                for frame in event.frames[:5]:
                    location = frame.file_path or "unknown file"
                    if frame.line:
                        location = f"{location}:{frame.line}"
                    symbol = frame.symbol or "unknown symbol"
                    lines.append(f"- `{symbol}` in `{location}`")
            lines.append("")
        if len(events) > len(shown_events):
            lines.append(f"В отчете показаны первые `{len(shown_events)}` событий из `{len(events)}`.")
            lines.append("Полный список сохранен в `intermediate/events.json` внутри папки инцидента.")
            lines.append("")
        return lines

    def _references(self, references: tuple[CodeReference, ...], repo_path: Path) -> list[str]:
        lines = ["## Связанный код", ""]
        if not references:
            lines.extend(["Связанные участки кода не найдены.", ""])
            return lines

        for reference in references:
            display_path = self._display_path(reference.path, repo_path)
            location = f"{display_path}:{reference.line}" if reference.line else display_path
            lines.append(f"### `{location}`")
            lines.append("")
            lines.append(f"- Confidence score: `{reference.score:.2f}`")
            lines.append(f"- Reason: {reference.reason}")
            if reference.snippet:
                lines.append("")
                lines.append("```text")
                lines.append(reference.snippet)
                lines.append("```")
            lines.append("")
        return lines

    def _hypotheses(self, result: AnalysisResult) -> list[str]:
        lines = ["## Гипотезы", ""]
        for hypothesis in result.hypotheses:
            lines.append(f"### {hypothesis.title}")
            lines.append("")
            lines.append(f"- Confidence: `{hypothesis.confidence}`")
            lines.append(f"- Почему: {hypothesis.rationale}")
            lines.append(f"- Следующий шаг: {hypothesis.next_step}")
            lines.append("")
        return lines

    def _info_requests(self, result: AnalysisResult) -> list[str]:
        lines = ["## Запросы дополнительной информации", ""]
        if not result.info_requests:
            lines.extend(["Открытых запросов нет.", ""])
            return lines
        for request in result.info_requests:
            lines.append(f"- `{request.status}`: {request.question}")
            lines.append(f"  Причина: {request.reason}")
        lines.append("")
        return lines

    def _next_checks(self, result: AnalysisResult) -> list[str]:
        if not result.events:
            return []

        checks = [
            "## Что проверить дальше",
            "",
            "- Совпадает ли версия сервиса в логе с анализируемым кодом.",
            "- Есть ли request id/trace id, чтобы восстановить полный путь запроса.",
            "- Повторяется ли ошибка на нескольких пользователях или зависит от конкретных данных.",
            "- Можно ли воспроизвести сценарий на тестовом окружении с тем же payload.",
            "",
        ]
        if result.references:
            checks.insert(2, "- Начать ревью с найденных файлов в разделе `Связанный код`.")
        return checks

    def _display_path(self, path: Path, repo_path: Path) -> str:
        try:
            return path.resolve().relative_to(repo_path.resolve()).as_posix()
        except ValueError:
            return path.as_posix()
