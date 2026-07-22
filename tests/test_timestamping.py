from unittest import TestCase

from logwise_agent.timestamping import parse_timestamp


class TimestampingTests(TestCase):
    def test_parses_yearless_cash_timestamp_with_default_year(self):
        parsed = parse_timestamp("20.07 15:31:07.532", default_year=2026)

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.year, 2026)
        self.assertEqual(parsed.month, 7)
        self.assertEqual(parsed.day, 20)

    def test_parses_iso_like_timestamp(self):
        parsed = parse_timestamp("2026-06-07 13:45:12")

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.hour, 13)
