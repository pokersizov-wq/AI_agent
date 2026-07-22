from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from logwise_agent.investigation_tools import InvestigationToolbox


class InvestigationToolboxTests(TestCase):
    def test_searches_code_and_opens_relative_path_inside_repo(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            src = repo / "src" / "GoodsCiggyProcessor.java"
            src.parent.mkdir(parents=True)
            src.write_text(
                "\n".join(
                    [
                        "class GoodsCiggyProcessor {",
                        "  void processBarcode(String barcode) {",
                        "    plugin.processScannedMark(barcode);",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            toolbox = InvestigationToolbox(repo_paths=(repo,), log_paths=())

            search_result = toolbox.execute(
                {"tool": "search_code", "args": {"query": "processScannedMark", "max_results": 5}}
            )
            self.assertTrue(search_result.ok)
            self.assertEqual(len(search_result.items), 1)
            self.assertEqual(search_result.items[0]["line"], 3)

            open_result = toolbox.execute(
                {"tool": "open_code", "args": {"path": "src/GoodsCiggyProcessor.java", "line": 2}}
            )
            self.assertTrue(open_result.ok)
            self.assertIn("processBarcode", open_result.items[0]["excerpt"])

    def test_rejects_code_path_outside_repo(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            outside = root / "outside.java"
            repo.mkdir()
            outside.write_text("class Outside {}", encoding="utf-8")
            toolbox = InvestigationToolbox(repo_paths=(repo,), log_paths=())

            result = toolbox.execute({"tool": "open_code", "args": {"path": str(outside), "line": 1}})

            self.assertFalse(result.ok)
            self.assertIn("outside configured repositories", result.message)

    def test_searches_logs_and_opens_extracted_log(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            log = root / "logs" / "cash.log"
            log.parent.mkdir()
            log.write_text(
                "\n".join(
                    [
                        "2026-07-08 07:01:46 INFO age dialog opened",
                        "2026-07-08 07:01:47 WARN duplicate mark scan while dialog is open",
                        "2026-07-08 07:01:48 INFO item added",
                    ]
                ),
                encoding="utf-8",
            )
            toolbox = InvestigationToolbox(repo_paths=(), log_paths=(log,))

            search_result = toolbox.execute({"tool": "search_logs", "args": {"query": "duplicate mark"}})
            self.assertTrue(search_result.ok)
            self.assertEqual(search_result.items[0]["line"], 2)

            open_result = toolbox.execute({"tool": "open_log", "args": {"path": str(log), "line": 2}})
            self.assertTrue(open_result.ok)
            self.assertIn("age dialog opened", open_result.items[0]["excerpt"])
