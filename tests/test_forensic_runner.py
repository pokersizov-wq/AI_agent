from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from logwise_agent.forensic_runner import ForensicTriageRunner


class ForensicTriageRunnerTests(TestCase):
    def test_builds_evidence_pack_from_log_and_repo(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            repo.mkdir()
            (repo / "MarkValidationService.java").write_text(
                "\n".join(
                    [
                        "class MarkValidationService {",
                        '  static final String ERROR = "Товар с этой маркой был продан ранее. Продажа невозможна."; ',
                        "  void validateAlreadySold() {}",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            log = root / "cash.log"
            log.write_text(
                "\n".join(
                    [
                        "2026-06-07 13:45:10 INFO requestId=req-123 start sale",
                        '2026-06-07 13:45:12 ERROR requestId=req-123 "Товар с этой маркой был продан ранее. Продажа невозможна."',
                        "java.lang.IllegalStateException: duplicate mark",
                        "    at ru.company.MarkValidationService.validateAlreadySold(MarkValidationService.java:3)",
                        "2026-06-07 13:45:13 INFO requestId=req-123 sale failed",
                    ]
                ),
                encoding="utf-8",
            )

            result = ForensicTriageRunner().run(
                logs_path=log,
                repo_paths=(repo,),
                out_root=root / "incidents",
                timestamp="2026-06-07 13:45:12",
                description="Не продается маркированный товар",
                expected_behavior="Марка должна продаваться",
                incident_id="incident-123",
            )

            evidence = result.evidence_pack_path.read_text(encoding="utf-8")
            self.assertTrue(result.evidence_pack_path.exists())
            self.assertTrue(result.errors_path.exists())
            self.assertTrue(result.correlated_path.exists())
            self.assertIn("requestId", evidence)
            self.assertIn("java.lang.IllegalStateException", evidence)
            self.assertIn("MarkValidationService.java", evidence)
            self.assertIn("Code investigation facts", evidence)
            self.assertTrue(result.code_hits)
            self.assertTrue(result.domain_terms)
            self.assertTrue(result.code_investigations)
            self.assertTrue(result.identifiers)
