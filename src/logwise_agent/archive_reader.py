from __future__ import annotations

import io
import re
import shutil
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from .models import LogArtifact


LOG_EXTENSIONS = (".log", ".txt", ".out", ".err", ".trace")
ARCHIVE_EXTENSIONS = (".zip", ".tar", ".tgz", ".tar.gz")
ERROR_RE = re.compile(rb"\b(ERROR|FATAL|CRITICAL|Exception|Caused by|Traceback|SQLException)\b")


class LogArchiveExtractor:
    def __init__(self, max_file_bytes: int = 2_000_000_000, max_files: int = 500) -> None:
        self.max_file_bytes = max_file_bytes
        self.max_files = max_files

    def collect(self, source_path: Path, target_dir: Path) -> tuple[LogArtifact, ...]:
        source_path = source_path.resolve()
        target_dir.mkdir(parents=True, exist_ok=True)

        if source_path.is_dir():
            return self._collect_directory(source_path, target_dir)
        if self._is_tar(source_path):
            return self._collect_tar(source_path, target_dir)
        if source_path.suffix.lower() == ".zip":
            return self._collect_zip(source_path, target_dir)
        return self._collect_file(source_path, target_dir)

    def _collect_file(self, source_path: Path, target_dir: Path) -> tuple[LogArtifact, ...]:
        if not self._is_log_name(source_path.name):
            return ()
        size_bytes = source_path.stat().st_size
        if size_bytes > self.max_file_bytes:
            return ()
        destination = self._unique_path(target_dir / self._safe_relative_path(source_path.name))
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_path, destination)
        return (
            LogArtifact(
                original_path=str(source_path),
                extracted_path=destination,
                size_bytes=size_bytes,
                error_hits=self._count_error_hits_file(destination),
                source_kind="file",
            ),
        )

    def _collect_directory(self, source_path: Path, target_dir: Path) -> tuple[LogArtifact, ...]:
        artifacts: list[LogArtifact] = []
        for path in source_path.rglob("*"):
            if len(artifacts) >= self.max_files:
                break
            if not path.is_file() or not self._is_log_name(path.name):
                continue
            try:
                if path.stat().st_size > self.max_file_bytes:
                    continue
                relative = path.relative_to(source_path).as_posix()
                destination = self._unique_path(target_dir / self._safe_relative_path(relative))
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, destination)
            except OSError:
                continue
            artifacts.append(
                LogArtifact(
                    original_path=relative,
                    extracted_path=destination,
                    size_bytes=path.stat().st_size,
                    error_hits=self._count_error_hits_file(destination),
                    source_kind="directory",
                )
            )
        return tuple(sorted(artifacts, key=lambda item: (-item.error_hits, item.original_path)))

    def _collect_tar(self, source_path: Path, target_dir: Path) -> tuple[LogArtifact, ...]:
        artifacts: list[LogArtifact] = []
        with tarfile.open(source_path, "r:*") as archive:
            for member in archive.getmembers():
                if len(artifacts) >= self.max_files:
                    break
                if not member.isfile() or member.size <= 0:
                    continue
                if member.size > self.max_file_bytes:
                    continue

                lower_name = member.name.lower()
                if lower_name.endswith(".zip"):
                    artifacts.extend(self._collect_nested_zip_from_tar(archive, member, target_dir))
                    continue
                if not self._is_log_name(member.name):
                    continue

                handle = archive.extractfile(member)
                if handle is None:
                    continue
                artifact = self._write_stream(member.name, handle, member.size, target_dir, "tar")
                artifacts.append(artifact)
        return tuple(sorted(artifacts[: self.max_files], key=lambda item: (-item.error_hits, item.original_path)))

    def _collect_zip(self, source_path: Path, target_dir: Path) -> tuple[LogArtifact, ...]:
        with zipfile.ZipFile(source_path) as archive:
            return self._collect_zip_members(archive, target_dir, source_path.name, "zip")

    def _collect_nested_zip_from_tar(
        self,
        archive: tarfile.TarFile,
        member: tarfile.TarInfo,
        target_dir: Path,
    ) -> list[LogArtifact]:
        handle = archive.extractfile(member)
        if handle is None:
            return []
        try:
            data = handle.read()
            with zipfile.ZipFile(io.BytesIO(data)) as nested:
                return list(self._collect_zip_members(nested, target_dir, member.name, "nested_zip"))
        except zipfile.BadZipFile:
            return []

    def _collect_zip_members(
        self,
        archive: zipfile.ZipFile,
        target_dir: Path,
        archive_name: str,
        source_kind: str,
    ) -> tuple[LogArtifact, ...]:
        artifacts: list[LogArtifact] = []
        for info in archive.infolist():
            if len(artifacts) >= self.max_files:
                break
            if info.is_dir() or info.file_size <= 0:
                continue
            if info.file_size > self.max_file_bytes or not self._is_log_name(info.filename):
                continue
            original_path = f"{archive_name}!/{info.filename}"
            with archive.open(info) as handle:
                artifacts.append(self._write_stream(original_path, handle, info.file_size, target_dir, source_kind))
        return tuple(artifacts)

    def _write_bytes(self, original_path: str, data: bytes, target_dir: Path, source_kind: str) -> LogArtifact:
        destination = self._unique_path(target_dir / self._safe_relative_path(original_path))
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        return LogArtifact(
            original_path=original_path,
            extracted_path=destination,
            size_bytes=len(data),
            error_hits=self._count_error_hits(data),
            source_kind=source_kind,
        )

    def _write_stream(
        self,
        original_path: str,
        source,
        size_bytes: int,
        target_dir: Path,
        source_kind: str,
    ) -> LogArtifact:
        destination = self._unique_path(target_dir / self._safe_relative_path(original_path))
        destination.parent.mkdir(parents=True, exist_ok=True)
        error_hits = 0
        with destination.open("wb") as output:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                output.write(chunk)
                error_hits += self._count_error_hits(chunk)
        return LogArtifact(
            original_path=original_path,
            extracted_path=destination,
            size_bytes=size_bytes,
            error_hits=error_hits,
            source_kind=source_kind,
        )

    def _safe_relative_path(self, value: str) -> Path:
        normalized = value.replace("\\", "/").replace("!/", "/zip/")
        parts = [
            part
            for part in PurePosixPath(normalized).parts
            if part not in {"", ".", "..", "/"} and not part.endswith(":")
        ]
        if not parts:
            parts = ["unnamed.log"]
        return Path(*parts)

    def _unique_path(self, path: Path) -> Path:
        if not path.exists():
            return path
        stem = path.stem
        suffix = path.suffix
        parent = path.parent
        for index in range(2, 10_000):
            candidate = parent / f"{stem}-{index}{suffix}"
            if not candidate.exists():
                return candidate
        raise RuntimeError(f"Could not create unique path for {path}")

    def _count_error_hits(self, data: bytes) -> int:
        return len(ERROR_RE.findall(data))

    def _count_error_hits_file(self, path: Path) -> int:
        hits = 0
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                hits += self._count_error_hits(chunk)
        return hits

    def _is_log_name(self, value: str) -> bool:
        return value.lower().endswith(LOG_EXTENSIONS)

    def _is_tar(self, path: Path) -> bool:
        name = path.name.lower()
        return name.endswith((".tar", ".tar.gz", ".tgz"))
