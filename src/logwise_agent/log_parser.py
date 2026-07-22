from __future__ import annotations

import re
from collections.abc import Iterable

from .models import LogEvent, StackFrame


SEVERITY_RE = re.compile(r"\b(?P<severity>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b")
TIMESTAMP_RE = re.compile(
    r"(?P<timestamp>(?:\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)|(?:\d{2}\.\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?))"
)
JAVA_FRAME_RE = re.compile(
    r"^\s*at\s+(?P<symbol>[\w.$_<>]+)\((?P<file>[^:()]+)(?::(?P<line>\d+))?\)"
)
PYTHON_FRAME_RE = re.compile(
    r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+), in (?P<symbol>[\w_<>]+)'
)
JS_FRAME_RE = re.compile(
    r"^\s*at\s+(?:(?P<symbol>[\w.$_<>]+)\s+\()?(?P<file>[^():]+?\.(?:js|ts|jsx|tsx)):(?P<line>\d+):(?P<column>\d+)\)?"
)
DOTNET_FRAME_RE = re.compile(
    r"^\s*at\s+(?P<symbol>[\w.`+<>]+(?:\.[\w.`+<>]+)+)\(.*\)\s+in\s+(?P<file>.+?):line\s+(?P<line>\d+)"
)
EXCEPTION_RE = re.compile(
    r"(?:Caused by:\s*)?(?P<exception>(?:[\w.$]+[.$])?(?:[\w$]+(?:Exception|Error|Failure)|AssertionError|TypeError|ValueError|KeyError|IndexError|AttributeError|RuntimeError))(?::\s*(?P<message>.*))?"
)

STACK_PREFIXES = ("at ", "File ", "Traceback", "Caused by:", "... ")


class LogParser:
    """Extracts likely error events and stack frames from plain-text logs."""

    def parse_text(self, text: str) -> tuple[LogEvent, ...]:
        return self.parse_lines(text.splitlines())

    def parse_lines(self, lines: Iterable[str]) -> tuple[LogEvent, ...]:
        events: list[LogEvent] = []
        current: list[str] = []

        for line in lines:
            stripped = line.strip()
            is_start = self._is_event_start(line)
            is_new_record = self._looks_like_new_log_record(line)
            is_continuation = self._is_stack_continuation(line)

            if current and is_start and is_new_record and not is_continuation:
                events.append(self._build_event(current))
                current = [line]
                continue

            if current:
                current.append(line)
                if stripped == "":
                    events.append(self._build_event(current))
                    current = []
                continue

            if is_start:
                current.append(line)

        if current:
            events.append(self._build_event(current))

        return tuple(event for event in events if self._is_interesting(event))

    def _build_event(self, lines: list[str]) -> LogEvent:
        severity = self._first_match(SEVERITY_RE, lines, "severity")
        timestamp = self._first_match(TIMESTAMP_RE, lines, "timestamp")
        exception_type, message = self._extract_exception(lines)
        frames = tuple(frame for line in lines if (frame := self._parse_frame(line)))
        if message is None:
            message = self._extract_message(lines)
        return LogEvent(
            raw_lines=tuple(lines),
            severity=severity,
            timestamp=timestamp,
            exception_type=exception_type,
            message=message,
            frames=frames,
        )

    def _parse_frame(self, line: str) -> StackFrame | None:
        for pattern, language in (
            (PYTHON_FRAME_RE, "python"),
            (JAVA_FRAME_RE, "jvm"),
            (JS_FRAME_RE, "javascript"),
            (DOTNET_FRAME_RE, "dotnet"),
        ):
            match = pattern.search(line)
            if not match:
                continue
            line_number = match.groupdict().get("line")
            return StackFrame(
                raw=line.strip(),
                symbol=match.groupdict().get("symbol"),
                file_path=match.groupdict().get("file"),
                line=int(line_number) if line_number else None,
                language=language,
            )
        return None

    def _extract_exception(self, lines: list[str]) -> tuple[str | None, str | None]:
        for line in lines:
            match = EXCEPTION_RE.search(line)
            if match:
                message = match.groupdict().get("message")
                return match.group("exception"), message.strip() if message else None
        return None, None

    def _extract_message(self, lines: list[str]) -> str | None:
        for line in lines:
            if SEVERITY_RE.search(line) or EXCEPTION_RE.search(line):
                return line.strip()
        return lines[0].strip() if lines else None

    def _first_match(self, pattern: re.Pattern[str], lines: list[str], group: str) -> str | None:
        for line in lines:
            match = pattern.search(line)
            if match:
                return match.group(group)
        return None

    def _is_event_start(self, line: str) -> bool:
        return bool(SEVERITY_RE.search(line) or EXCEPTION_RE.search(line) or "Traceback" in line)

    def _looks_like_new_log_record(self, line: str) -> bool:
        return bool(TIMESTAMP_RE.search(line) or SEVERITY_RE.search(line))

    def _is_stack_continuation(self, line: str) -> bool:
        return line.strip().startswith(STACK_PREFIXES)

    def _is_interesting(self, event: LogEvent) -> bool:
        if event.frames or event.severity in {"ERROR", "FATAL", "CRITICAL"}:
            return True
        if event.exception_type and event.severity in {"WARN", "WARNING"}:
            return True
        return bool(event.exception_type and self._looks_like_exception_payload(event.raw_text))

    def _looks_like_exception_payload(self, text: str) -> bool:
        return bool(re.search(r"(?:Exception|Error|Failure):|Caused by:|Traceback", text))
