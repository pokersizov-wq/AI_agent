from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from logwise_agent.incident_runner import IncidentRunner


class IncidentRunnerTests(TestCase):
    def test_creates_incident_workspace(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            repo.mkdir()
            (repo / "OrderService.java").write_text(
                "\n".join(
                    [
                        "class OrderService {",
                        "  void submit() {",
                        "    throw new NullPointerException(\"customer is null\");",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            log = root / "service.log"
            log.write_text(
                "\n".join(
                    [
                        "2026-07-22 10:14:03 ERROR failed",
                        "java.lang.NullPointerException: customer is null",
                        "    at ru.company.orders.OrderService.submit(OrderService.java:3)",
                    ]
                ),
                encoding="utf-8",
            )

            run = IncidentRunner().run(
                source_path=log,
                repo_path=repo,
                incident_root=root / "incidents",
                description="Ошибка при оформлении заказа",
                expected_behavior="Заказ должен сохраняться",
                incident_id="demo",
            )

            self.assertTrue((run.incident_dir / "context.md").exists())
            self.assertTrue((run.incident_dir / "intermediate" / "events.json").exists())
            self.assertTrue(run.report_path.exists())
            self.assertEqual(len(run.result.events), 1)
            self.assertTrue(run.result.references)
