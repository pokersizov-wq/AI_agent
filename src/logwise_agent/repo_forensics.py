from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from .code_search import IGNORED_DIRS, SOURCE_EXTENSIONS
from .triage_models import CodeHit


MAX_FILE_BYTES = 1_500_000


class RepoForensics:
    def __init__(self, max_hits: int = 80) -> None:
        self.max_hits = max_hits

    def search(self, repo_paths: tuple[Path, ...], terms: tuple[str, ...]) -> tuple[CodeHit, ...]:
        normalized_terms = tuple(dict.fromkeys(term.strip() for term in terms if term.strip()))
        if not normalized_terms:
            return ()

        hits: list[CodeHit] = []
        for repo_path in repo_paths:
            source_files = tuple(self._iter_source_files(repo_path.resolve()))
            for term in normalized_terms:
                for path in source_files:
                    line_number = self._first_match_line(path, term)
                    if line_number is None:
                        continue
                    hits.append(
                        CodeHit(
                            repo_path=repo_path.resolve(),
                            file_path=path,
                            line_number=line_number,
                            term=term,
                            score=self._score(term, path),
                            snippet=self._snippet(path, line_number),
                        )
                    )
                    if len(hits) >= self.max_hits:
                        return tuple(sorted(hits, key=lambda item: (-item.score, str(item.file_path))))
        return tuple(sorted(hits, key=lambda item: (-item.score, str(item.file_path))))

    def _iter_source_files(self, repo_path: Path) -> Iterable[Path]:
        if not repo_path.exists():
            return
        for path in repo_path.rglob("*"):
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

    def _first_match_line(self, path: Path, term: str) -> int | None:
        regex = self._compile_term(term)
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_number, line in enumerate(handle, start=1):
                    if regex.search(line):
                        return line_number
        except OSError:
            return None
        return None

    def _compile_term(self, term: str) -> re.Pattern[str]:
        if len(term) > 2 and term.startswith("/") and term.endswith("/"):
            return re.compile(term[1:-1])
        return re.compile(re.escape(term), re.IGNORECASE)

    def _score(self, term: str, path: Path) -> float:
        score = min(len(term) / 80, 1.0)
        if "." in term and path.suffix.lower() in {".java", ".kt"}:
            score += 0.4
        if term.endswith(("Exception", "Error")):
            score += 0.2
        return min(score, 1.0)

    def _snippet(self, path: Path, line_number: int, context: int = 3) -> str:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return ""
        start = max(0, line_number - context - 1)
        end = min(len(lines), line_number + context)
        return "\n".join(f"{index + 1}: {lines[index]}" for index in range(start, end))
