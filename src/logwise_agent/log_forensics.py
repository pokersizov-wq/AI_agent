from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from .timestamping import extract_timestamp
from .triage_models import IdentifierFinding, ScannedLogLine


SEVERITY_RE = re.compile(r"\b(?P<severity>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b")
ERROR_SIGNAL_RE = re.compile(
    r"\b(ERROR|FATAL|CRITICAL|WARN|WARNING|Exception|Caused by|Traceback|SQLException|SQLSTATE)\b"
)
STACK_CONTINUATION_RE = re.compile(r"^\s*(at\s+[\w.$_<>]+|Caused by:|Suppressed:|\.\.\. \d+ more)")
EXCEPTION_LINE_RE = re.compile(r"^\s*(?:[\w.$]+(?:Exception|Error|Failure)|AssertionError):")
JAVA_CLASS_RE = re.compile(r"\b(?:[a-z_]\w*\.){2,}[A-Z]\w+(?:\$\w+)?\b")
LOGGER_RE = re.compile(r"\[(?P<logger>[A-Za-z0-9_.$-]{3,})\]")
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
KEY_VALUE_ID_RE = re.compile(
    r"\b(?P<kind>traceId|trace_id|requestId|request_id|correlationId|correlation_id|checkId|check_id|operationId|operation_id|mark|cis|thread|sessionId|userId|cashId|shopId)\s*[=:]\s*(?P<value>[A-Za-zА-Яа-я0-9_.:/@-]{3,})",
    re.IGNORECASE,
)


class LogForensics:
    def __init__(self, default_year: int | None = None) -> None:
        self.default_year = default_year

    def scan(self, log_paths: tuple[Path, ...]) -> tuple[ScannedLogLine, ...]:
        lines: list[ScannedLogLine] = []
        for path in log_paths:
            lines.extend(self._scan_file(path))
        return tuple(lines)

    def extract_time_window(
        self,
        lines: tuple[ScannedLogLine, ...],
        target: datetime | None,
        window_minutes: int,
    ) -> tuple[ScannedLogLine, ...]:
        if target is None:
            return ()
        start = target - timedelta(minutes=window_minutes)
        end = target + timedelta(minutes=window_minutes)
        selected: list[ScannedLogLine] = []
        by_source: dict[Path, list[ScannedLogLine]] = {}
        for line in lines:
            by_source.setdefault(line.source, []).append(line)

        for source_lines in by_source.values():
            current_record_is_inside = False
            for line in source_lines:
                if line.timestamp:
                    current_record_is_inside = start <= line.timestamp <= end
                if current_record_is_inside:
                    selected.append(line)
        return tuple(selected)

    def extract_error_lines(
        self,
        lines: tuple[ScannedLogLine, ...],
        max_lines: int = 500,
        context_lines: int = 20,
    ) -> tuple[ScannedLogLine, ...]:
        selected: dict[tuple[Path, int], ScannedLogLine] = {}
        by_source: dict[Path, list[ScannedLogLine]] = {}
        for line in lines:
            by_source.setdefault(line.source, []).append(line)

        for source_lines in by_source.values():
            for index, line in enumerate(source_lines):
                if self._is_low_value_noise(line.text) or not ERROR_SIGNAL_RE.search(line.text):
                    continue
                start = max(0, index - 1)
                end = min(len(source_lines), index + context_lines + 1)
                for candidate in source_lines[start:end]:
                    if (
                        candidate.line_number == line.line_number
                        or STACK_CONTINUATION_RE.search(candidate.text)
                        or EXCEPTION_LINE_RE.search(candidate.text)
                    ):
                        selected[(candidate.source, candidate.line_number)] = candidate
                selected[(line.source, line.line_number)] = line
                if len(selected) >= max_lines:
                    return tuple(sorted(selected.values(), key=lambda item: (str(item.source), item.line_number)))
        return tuple(sorted(selected.values(), key=lambda item: (str(item.source), item.line_number)))

    def extract_identifiers(
        self,
        seed_lines: tuple[ScannedLogLine, ...],
        max_identifiers: int = 40,
    ) -> tuple[IdentifierFinding, ...]:
        counter: Counter[tuple[str, str]] = Counter()
        for line in seed_lines:
            for match in KEY_VALUE_ID_RE.finditer(line.text):
                kind = normalize_identifier_kind(match.group("kind"))
                value = match.group("value").strip(" ,;]")
                if self._is_useful_identifier(value):
                    counter[(kind, value)] += 1
            for value in UUID_RE.findall(line.text):
                counter[("uuid", value)] += 1
            for logger in LOGGER_RE.findall(line.text):
                counter[("logger", logger)] += 1

        findings = [
            IdentifierFinding(kind=kind, value=value, count=count)
            for (kind, value), count in counter.most_common(max_identifiers)
        ]
        return tuple(findings)

    def correlate_by_identifiers(
        self,
        lines: tuple[ScannedLogLine, ...],
        identifiers: tuple[IdentifierFinding, ...],
        max_lines: int = 800,
    ) -> tuple[ScannedLogLine, ...]:
        values = [item.value for item in identifiers if item.kind not in {"logger"}]
        if not values:
            return ()
        selected: list[ScannedLogLine] = []
        for line in lines:
            if any(value in line.text for value in values):
                selected.append(line)
                if len(selected) >= max_lines:
                    break
        return tuple(selected)

    def extract_search_terms(
        self,
        seed_lines: tuple[ScannedLogLine, ...],
        identifiers: tuple[IdentifierFinding, ...],
        extra_keywords: tuple[str, ...] = (),
        max_terms: int = 40,
    ) -> tuple[str, ...]:
        terms: list[str] = []
        for keyword in extra_keywords:
            if keyword.strip():
                terms.append(keyword.strip())

        for line in seed_lines:
            text = line.text
            terms.extend(JAVA_CLASS_RE.findall(text))
            terms.extend(LOGGER_RE.findall(text))
            quoted = re.findall(r'"([^"\n]{8,160})"|\'([^\'\n]{8,160})\'', text)
            for left, right in quoted:
                value = (left or right).strip()
                if value and not value.startswith(("http://", "https://")):
                    terms.append(value)
            for marker in ("Duplicate key", "SQLSTATE", "Failed to init class", "No qualifying bean"):
                if marker in text:
                    terms.append(marker)

        for identifier in identifiers:
            if identifier.kind in {"logger"}:
                terms.append(identifier.value)

        return tuple(dict.fromkeys(term for term in terms if self._is_useful_term(term)))[0:max_terms]

    def _scan_file(self, path: Path) -> list[ScannedLogLine]:
        scanned: list[ScannedLogLine] = []
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_number, text in enumerate(handle, start=1):
                    stripped = text.rstrip("\n\r")
                    severity_match = SEVERITY_RE.search(stripped)
                    scanned.append(
                        ScannedLogLine(
                            source=path,
                            line_number=line_number,
                            text=stripped,
                            timestamp=extract_timestamp(stripped, default_year=self.default_year),
                            severity=severity_match.group("severity") if severity_match else None,
                        )
                    )
        except OSError:
            return []
        return scanned

    def _is_useful_identifier(self, value: str) -> bool:
        lowered = value.lower()
        if lowered in {"null", "none", "true", "false", "main", "error", "warn", "info"}:
            return False
        return len(value) >= 3

    def _is_useful_term(self, value: str) -> bool:
        stripped = value.strip()
        if len(stripped) < 4:
            return False
        if stripped.lower() in {"error", "exception", "warning", "failed"}:
            return False
        return True

    def _is_low_value_noise(self, text: str) -> bool:
        lowered = text.lower()
        return "info >>> bean with name" in lowered and " initialized " in lowered


def normalize_identifier_kind(value: str) -> str:
    lowered = value.lower().replace("_", "")
    mapping = {
        "traceid": "traceId",
        "requestid": "requestId",
        "correlationid": "correlationId",
        "checkid": "checkId",
        "operationid": "operationId",
        "sessionid": "sessionId",
        "userid": "userId",
        "cashid": "cashId",
        "shopid": "shopId",
    }
    return mapping.get(lowered, lowered)
