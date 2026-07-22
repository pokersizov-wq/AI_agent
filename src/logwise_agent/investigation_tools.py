from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .code_search import IGNORED_DIRS, SOURCE_EXTENSIONS


MAX_FILE_BYTES = 1_500_000
DEFAULT_MAX_RESULTS = 12
DEFAULT_CONTEXT_LINES = 5


@dataclass(frozen=True)
class ToolResult:
    tool: str
    args: dict[str, Any]
    ok: bool
    items: tuple[dict[str, Any], ...] = ()
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "args": self.args,
            "ok": self.ok,
            "message": self.message,
            "items": list(self.items),
        }


class InvestigationToolbox:
    def __init__(self, repo_paths: tuple[Path, ...], log_paths: tuple[Path, ...]) -> None:
        self.repo_paths = tuple(path.resolve() for path in repo_paths)
        self.log_paths = tuple(path.resolve() for path in log_paths)
        self.log_roots = tuple(dict.fromkeys(path.parent.resolve() for path in self.log_paths))
        self.source_files = tuple(self._iter_source_files())

    def execute(self, call: dict[str, Any]) -> ToolResult:
        tool = str(call.get("tool", "")).strip()
        args = call.get("args") if isinstance(call.get("args"), dict) else {}
        try:
            if tool == "search_code":
                return self.search_code(args)
            if tool == "open_code":
                return self.open_code(args)
            if tool == "find_callers":
                return self.find_callers(args)
            if tool == "search_logs":
                return self.search_logs(args)
            if tool == "open_log":
                return self.open_log(args)
            return ToolResult(tool=tool or "unknown", args=args, ok=False, message="Unknown tool.")
        except Exception as exc:
            return ToolResult(tool=tool or "unknown", args=args, ok=False, message=str(exc))

    def search_code(self, args: dict[str, Any]) -> ToolResult:
        query = clean_query(args.get("query"))
        if not query:
            return ToolResult("search_code", args, False, message="query is required")
        max_results = bounded_int(args.get("max_results"), 1, 50, DEFAULT_MAX_RESULTS)
        context_lines = bounded_int(args.get("context_lines"), 0, 20, DEFAULT_CONTEXT_LINES)
        path_contains = str(args.get("path_contains", "") or "").strip().lower()
        regex = compile_query(query)

        items: list[dict[str, Any]] = []
        for path in self.source_files:
            if path_contains and path_contains not in path.as_posix().lower():
                continue
            for line_number, line in self._matching_lines(path, regex):
                items.append(self._code_item(path, line_number, line, context_lines))
                if len(items) >= max_results:
                    return ToolResult("search_code", args, True, tuple(items))
        return ToolResult("search_code", args, True, tuple(items), message=f"{len(items)} match(es)")

    def find_callers(self, args: dict[str, Any]) -> ToolResult:
        symbol = clean_query(args.get("symbol") or args.get("query"))
        if not symbol:
            return ToolResult("find_callers", args, False, message="symbol is required")
        safe_symbol = re.escape(symbol)
        rewritten = {
            "query": f"/\\b{safe_symbol}\\s*\\(/",
            "max_results": bounded_int(args.get("max_results"), 1, 50, DEFAULT_MAX_RESULTS),
            "context_lines": bounded_int(args.get("context_lines"), 0, 20, DEFAULT_CONTEXT_LINES),
            "path_contains": args.get("path_contains", ""),
        }
        result = self.search_code(rewritten)
        return ToolResult("find_callers", args, result.ok, result.items, result.message)

    def open_code(self, args: dict[str, Any]) -> ToolResult:
        path = self._resolve_allowed_path(args.get("path"), self.repo_paths)
        if path is None:
            return ToolResult("open_code", args, False, message="path is outside configured repositories or missing")
        line_number = bounded_int(args.get("line"), 1, 10_000_000, 1)
        context_lines = bounded_int(args.get("context_lines"), 1, 120, 30)
        return ToolResult("open_code", args, True, (self._file_excerpt_item(path, line_number, context_lines),))

    def search_logs(self, args: dict[str, Any]) -> ToolResult:
        query = clean_query(args.get("query"))
        if not query:
            return ToolResult("search_logs", args, False, message="query is required")
        max_results = bounded_int(args.get("max_results"), 1, 80, DEFAULT_MAX_RESULTS)
        context_lines = bounded_int(args.get("context_lines"), 0, 20, DEFAULT_CONTEXT_LINES)
        regex = compile_query(query)
        items: list[dict[str, Any]] = []
        for path in self.log_paths:
            for line_number, line in self._matching_lines(path, regex):
                items.append(self._log_item(path, line_number, line, context_lines))
                if len(items) >= max_results:
                    return ToolResult("search_logs", args, True, tuple(items))
        return ToolResult("search_logs", args, True, tuple(items), message=f"{len(items)} match(es)")

    def open_log(self, args: dict[str, Any]) -> ToolResult:
        path = self._resolve_allowed_path(args.get("path"), self.log_roots)
        if path is None:
            return ToolResult("open_log", args, False, message="path is outside extracted logs or missing")
        line_number = bounded_int(args.get("line"), 1, 10_000_000, 1)
        context_lines = bounded_int(args.get("context_lines"), 1, 120, 30)
        return ToolResult("open_log", args, True, (self._file_excerpt_item(path, line_number, context_lines),))

    def _iter_source_files(self):
        for repo_path in self.repo_paths:
            if not repo_path.exists():
                continue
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
                yield path.resolve()

    def _matching_lines(self, path: Path, regex: re.Pattern[str]):
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_number, line in enumerate(handle, start=1):
                    text = line.rstrip("\n\r")
                    if regex.search(text):
                        yield line_number, text
        except OSError:
            return

    def _code_item(self, path: Path, line_number: int, line: str, context_lines: int) -> dict[str, Any]:
        item = self._file_excerpt_item(path, line_number, context_lines)
        item["match"] = line
        item["kind"] = "code"
        item["repo"] = str(first_parent(path, self.repo_paths) or "")
        return item

    def _log_item(self, path: Path, line_number: int, line: str, context_lines: int) -> dict[str, Any]:
        item = self._file_excerpt_item(path, line_number, context_lines)
        item["match"] = line
        item["kind"] = "log"
        return item

    def _file_excerpt_item(self, path: Path, line_number: int, context_lines: int) -> dict[str, Any]:
        start = max(1, line_number - context_lines)
        end = line_number + context_lines
        excerpt_lines: list[str] = []
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for current_line, line in enumerate(handle, start=1):
                    if current_line < start:
                        continue
                    if current_line > end:
                        break
                    excerpt_lines.append(f"{current_line}: {line.rstrip('\n\r')}")
        except OSError:
            excerpt_lines = []
        excerpt = "\n".join(excerpt_lines)
        return {
            "path": str(path),
            "line": line_number,
            "location": f"{path}:{line_number}",
            "excerpt": excerpt,
        }

    def _resolve_allowed_path(self, raw_path: Any, roots: tuple[Path, ...]) -> Path | None:
        if not raw_path:
            return None
        raw_text = str(raw_path).strip()
        try:
            candidates = [Path(raw_text)]
        except OSError:
            return None
        if not candidates[0].is_absolute():
            candidates.extend(root / raw_text for root in roots)
        for candidate in candidates:
            try:
                path = candidate.resolve()
            except OSError:
                continue
            if path.is_file() and any(is_inside(path, root) for root in roots):
                return path
        return None


def compile_query(query: str) -> re.Pattern[str]:
    if len(query) > 2 and query.startswith("/") and query.endswith("/"):
        return re.compile(query[1:-1], re.IGNORECASE)
    return re.compile(re.escape(query), re.IGNORECASE)


def clean_query(value: Any) -> str:
    return str(value or "").strip()


def bounded_int(value: Any, minimum: int, maximum: int, default: int) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return min(max(parsed, minimum), maximum)


def is_inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def first_parent(path: Path, roots: tuple[Path, ...]) -> Path | None:
    for root in roots:
        if is_inside(path, root):
            return root
    return None
