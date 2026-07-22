from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from .models import CodeReference, LogEvent, StackFrame


SOURCE_EXTENSIONS = {
    ".cs",
    ".go",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".php",
    ".properties",
    ".py",
    ".rb",
    ".scala",
    ".sql",
    ".ts",
    ".tsx",
    ".xml",
    ".yaml",
    ".yml",
}

IGNORED_DIRS = {
    ".git",
    ".idea",
    ".mypy_cache",
    ".pytest_cache",
    ".venv",
    ".vscode",
    "__pycache__",
    "bin",
    "build",
    "coverage",
    "dist",
    "node_modules",
    "obj",
    "target",
    "venv",
}

MAX_FILE_BYTES = 1_000_000
WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")


class CodeSearcher:
    def __init__(self, repo_path: Path, max_results: int = 12) -> None:
        self.repo_path = repo_path.resolve()
        self.max_results = max_results

    def find_references(self, events: Iterable[LogEvent]) -> tuple[CodeReference, ...]:
        source_files = tuple(self._iter_source_files())
        references: dict[tuple[Path, int | None], CodeReference] = {}

        for event in events:
            for frame in event.frames:
                for reference in self._match_frame(frame, source_files):
                    self._keep_best(references, reference)

            for reference in self._match_event_terms(event, source_files):
                self._keep_best(references, reference)

        return tuple(
            sorted(references.values(), key=lambda item: (-item.score, str(item.path), item.line or 0))[
                : self.max_results
            ]
        )

    def _match_frame(self, frame: StackFrame, source_files: tuple[Path, ...]) -> Iterable[CodeReference]:
        file_name = self._basename(frame.file_path)
        if file_name:
            for path in source_files:
                if path.name != file_name:
                    continue
                line = frame.line if frame.line and frame.line > 0 else self._first_symbol_line(path, frame)
                score = 1.0 if frame.line else 0.82
                yield self._reference(path, line, score, f"stack frame references {file_name}")

        for term in self._symbol_terms(frame):
            for path in source_files:
                match_line = self._first_line_containing(path, term)
                if match_line is not None:
                    yield self._reference(path, match_line, 0.58, f"symbol match: {term}")

    def _match_event_terms(self, event: LogEvent, source_files: tuple[Path, ...]) -> Iterable[CodeReference]:
        for term in self._event_terms(event):
            for path in source_files:
                match_line = self._first_line_containing(path, term)
                if match_line is not None:
                    yield self._reference(path, match_line, 0.35, f"log term match: {term}")

    def _iter_source_files(self) -> Iterable[Path]:
        if not self.repo_path.exists():
            return
        for path in self.repo_path.rglob("*"):
            if not path.is_file():
                continue
            if any(part in IGNORED_DIRS for part in path.parts):
                continue
            if path.suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path

    def _reference(self, path: Path, line: int | None, score: float, reason: str) -> CodeReference:
        return CodeReference(
            path=path,
            line=line,
            score=score,
            reason=reason,
            snippet=self._snippet(path, line),
        )

    def _keep_best(
        self,
        references: dict[tuple[Path, int | None], CodeReference],
        reference: CodeReference,
    ) -> None:
        for key, existing in list(references.items()):
            if existing.path != reference.path:
                continue
            if self._is_near_duplicate(existing.line, reference.line):
                if reference.score > existing.score:
                    del references[key]
                    references[(reference.path, reference.line)] = reference
                return

        references[(reference.path, reference.line)] = reference

    def _is_near_duplicate(self, left: int | None, right: int | None) -> bool:
        if left is None or right is None:
            return left == right
        return abs(left - right) <= 3

    def _first_symbol_line(self, path: Path, frame: StackFrame) -> int | None:
        for term in self._symbol_terms(frame):
            match = self._first_line_containing(path, term)
            if match is not None:
                return match
        return None

    def _first_line_containing(self, path: Path, term: str) -> int | None:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for number, line in enumerate(handle, start=1):
                    if term in line:
                        return number
        except OSError:
            return None
        return None

    def _snippet(self, path: Path, line: int | None, context: int = 3) -> str:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return ""

        if not lines:
            return ""

        if line is None or line < 1 or line > len(lines):
            start = 0
            end = min(len(lines), context * 2 + 1)
        else:
            start = max(0, line - context - 1)
            end = min(len(lines), line + context)

        return "\n".join(f"{idx + 1}: {lines[idx]}" for idx in range(start, end))

    def _event_terms(self, event: LogEvent) -> tuple[str, ...]:
        terms: list[str] = []
        if event.exception_type:
            terms.append(event.exception_type.split(".")[-1])
        if event.message:
            for word in WORD_RE.findall(event.message):
                if len(word) >= 5 and word.lower() not in {"error", "exception", "failed"}:
                    terms.append(word)
        return tuple(dict.fromkeys(terms[:5]))

    def _symbol_terms(self, frame: StackFrame) -> tuple[str, ...]:
        if not frame.symbol:
            return ()
        parts = re.split(r"[\W.$_<>]+", frame.symbol)
        useful = [part for part in parts if len(part) >= 3 and not part.isdigit()]
        return tuple(dict.fromkeys(reversed(useful[-3:])))

    def _basename(self, value: str | None) -> str | None:
        if not value:
            return None
        normalized = value.replace("\\", "/")
        name = normalized.rsplit("/", maxsplit=1)[-1]
        return name if "." in name else None
