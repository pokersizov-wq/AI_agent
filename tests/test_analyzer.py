from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from logwise_agent.analyzer import IncidentAnalyzer


class IncidentAnalyzerTests(TestCase):
    def test_correlates_log_with_source_file(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            repo.mkdir()
            source = repo / "pricing.py"
            source.write_text(
                "\n".join(
                    [
                        "def calculate_discount(customer):",
                        "    return customer.profile['tier'].lower()",
                    ]
                ),
                encoding="utf-8",
            )
            log = root / "incident.log"
            log.write_text(
                "\n".join(
                    [
                        "2026-07-22 10:14:03,120 ERROR checkout failed",
                        "Traceback (most recent call last):",
                        '  File "/srv/app/pricing.py", line 2, in calculate_discount',
                        "    return customer.profile['tier'].lower()",
                        "AttributeError: 'NoneType' object has no attribute 'profile'",
                    ]
                ),
                encoding="utf-8",
            )

            result = IncidentAnalyzer().analyze(log, repo)

            self.assertEqual(len(result.events), 1)
            self.assertTrue(result.references)
            self.assertEqual(result.references[0].path.name, "pricing.py")
            self.assertIn("отсутствующим", result.hypotheses[0].title)
