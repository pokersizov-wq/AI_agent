from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from logwise_agent.web_server import validate_payload


class WebServerValidationTests(TestCase):
    def test_accepts_valid_payload(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            log = root / "app.log"
            repo = root / "repo"
            log.write_text("2026-07-20 15:31:07 ERROR failed\n", encoding="utf-8")
            repo.mkdir()

            errors, normalized = validate_payload(
                {
                    "logsPath": str(log),
                    "repoPaths": str(repo),
                    "timestamp": "2026-07-20 15:31:07",
                    "description": "Ошибка при продаже",
                    "expectedBehavior": "Продажа должна завершиться",
                    "outRoot": "incidents",
                },
                root,
            )

            self.assertEqual(errors, [])
            self.assertEqual(normalized["logs_path"], log.resolve())
            self.assertEqual(normalized["repo_paths"], (repo.resolve(),))

    def test_accepts_local_llm_settings(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            log = root / "app.log"
            repo = root / "repo"
            log.write_text("2026-07-20 15:31:07 ERROR failed\n", encoding="utf-8")
            repo.mkdir()

            errors, normalized = validate_payload(
                {
                    "logsPath": str(log),
                    "repoPaths": str(repo),
                    "description": "Ошибка при продаже табака",
                    "expectedBehavior": "Цена должна быть взята из марки",
                    "runLlm": "on",
                    "llmEndpoint": "http://127.0.0.1:11434/api/chat",
                    "llmModel": "qwen3:8b",
                },
                root,
            )

            self.assertEqual(errors, [])
            self.assertTrue(normalized["run_llm"])
            self.assertEqual(normalized["llm_config"].model, "qwen3:8b")

    def test_rejects_remote_llm_endpoint(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            log = root / "app.log"
            repo = root / "repo"
            log.write_text("2026-07-20 15:31:07 ERROR failed\n", encoding="utf-8")
            repo.mkdir()

            errors, _ = validate_payload(
                {
                    "logsPath": str(log),
                    "repoPaths": str(repo),
                    "description": "Ошибка при продаже табака",
                    "expectedBehavior": "Цена должна быть взята из марки",
                    "runLlm": "on",
                    "llmEndpoint": "https://example.com/v1/chat/completions",
                    "llmModel": "bad model",
                },
                root,
            )

            self.assertTrue(any("Endpoint LLM" in error for error in errors))
            self.assertTrue(any("Модель LLM" in error for error in errors))

    def test_autocorrects_tar_path_to_tar_gz(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            log = root / "logs-cash.tar.gz"
            repo = root / "repo"
            log.write_text("2026-07-20 15:31:07 ERROR failed\n", encoding="utf-8")
            repo.mkdir()

            errors, normalized = validate_payload(
                {
                    "logsPath": str(root / "logs-cash.tar"),
                    "repoPaths": str(repo),
                    "description": "Ошибка при продаже табака",
                    "expectedBehavior": "Цена должна быть взята из марки",
                },
                root,
            )

            self.assertEqual(errors, [])
            self.assertEqual(normalized["logs_path"], log.resolve())
            self.assertTrue(normalized["notices"])

    def test_rejects_placeholders_and_bad_timestamp(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            errors, _ = validate_payload(
                {
                    "logsPath": "-",
                    "repoPaths": "-",
                    "timestamp": "yesterday maybe",
                    "description": "-",
                    "expectedBehavior": " ",
                },
                root,
            )

            self.assertGreaterEqual(len(errors), 5)
            self.assertTrue(any("Timestamp" in error for error in errors))
