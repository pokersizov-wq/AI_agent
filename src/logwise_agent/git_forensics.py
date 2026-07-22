from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .triage_models import CodeHit, GitFinding


class GitForensics:
    def __init__(self, timeout_seconds: int = 12) -> None:
        self.timeout_seconds = timeout_seconds
        self.git_path = shutil.which("git")

    def collect(self, hits: tuple[CodeHit, ...], terms: tuple[str, ...], max_files: int = 8) -> tuple[GitFinding, ...]:
        if not hits:
            return ()
        unique_hits: list[CodeHit] = []
        seen: set[Path] = set()
        for hit in hits:
            key = hit.file_path.resolve()
            if key in seen:
                continue
            seen.add(key)
            unique_hits.append(hit)
            if len(unique_hits) >= max_files:
                break

        findings: list[GitFinding] = []
        for hit in unique_hits:
            findings.append(self._collect_for_hit(hit, terms))
        return tuple(findings)

    def _collect_for_hit(self, hit: CodeHit, terms: tuple[str, ...]) -> GitFinding:
        if not self.git_path:
            return GitFinding(
                repo_path=hit.repo_path,
                file_path=hit.file_path,
                available=False,
                note="git executable was not found in PATH",
            )
        try:
            relative_path = hit.file_path.resolve().relative_to(hit.repo_path.resolve()).as_posix()
        except ValueError:
            relative_path = hit.file_path.as_posix()

        log_output = self._run(hit.repo_path, ["log", "--oneline", "--decorate", "-n", "12", "--", relative_path])
        blame_start = max(1, hit.line_number - 5)
        blame_end = hit.line_number + 5
        blame_output = self._run(hit.repo_path, ["blame", "-L", f"{blame_start},{blame_end}", "--", relative_path])
        pickaxe_output = self._collect_pickaxe(hit.repo_path, relative_path, terms)
        return GitFinding(
            repo_path=hit.repo_path,
            file_path=hit.file_path,
            available=True,
            log_output=log_output,
            blame_output=blame_output,
            pickaxe_output=pickaxe_output,
        )

    def _collect_pickaxe(self, repo_path: Path, relative_path: str, terms: tuple[str, ...]) -> str:
        outputs: list[str] = []
        for term in terms[:5]:
            if len(term) < 4 or "\n" in term:
                continue
            result = self._run(repo_path, ["log", "--oneline", "-S", term, "--", relative_path])
            if result.strip():
                outputs.append(f"$ git log -S {term!r} -- {relative_path}\n{result}")
        return "\n\n".join(outputs)

    def _run(self, repo_path: Path, args: list[str]) -> str:
        try:
            completed = subprocess.run(
                [self.git_path or "git", "-C", str(repo_path), *args],
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"git command failed: {exc}"

        output = (completed.stdout or "").strip()
        error = (completed.stderr or "").strip()
        if completed.returncode != 0:
            return error or f"git exited with code {completed.returncode}"
        return output or "_No git output._"
