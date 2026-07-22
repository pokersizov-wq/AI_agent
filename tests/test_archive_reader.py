import io
import tarfile
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from logwise_agent.archive_reader import LogArchiveExtractor


class LogArchiveExtractorTests(TestCase):
    def test_extracts_tar_logs_and_nested_zip_logs(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive_path = root / "logs.tar.gz"
            nested_zip = io.BytesIO()
            with zipfile.ZipFile(nested_zip, "w") as archive:
                archive.writestr("nested/service.log", "ERROR nested failure\n")

            with tarfile.open(archive_path, "w:gz") as archive:
                self._add_bytes(archive, "home/app/root.log", b"INFO ok\nERROR root failure\n")
                self._add_bytes(archive, "home/app/archive.zip", nested_zip.getvalue())
                self._add_bytes(archive, "../ignored.txt", b"ERROR still safely inside\n")

            target_dir = root / "incident" / "inputs" / "logs"
            artifacts = LogArchiveExtractor().collect(archive_path, target_dir)

            original_paths = {artifact.original_path for artifact in artifacts}
            self.assertIn("home/app/root.log", original_paths)
            self.assertIn("home/app/archive.zip!/nested/service.log", original_paths)
            self.assertTrue(all(target_dir in artifact.extracted_path.parents for artifact in artifacts))
            self.assertGreaterEqual(sum(artifact.error_hits for artifact in artifacts), 2)

    def _add_bytes(self, archive: tarfile.TarFile, name: str, data: bytes) -> None:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
