from unittest import TestCase

from logwise_agent.log_parser import LogParser


class LogParserTests(TestCase):
    def test_extracts_python_traceback(self):
        text = """2026-07-22 10:14:03,120 ERROR checkout failed
Traceback (most recent call last):
  File "/srv/app/src/orders/pricing.py", line 5, in calculate_discount
    tier = customer.profile["tier"].lower()
AttributeError: 'NoneType' object has no attribute 'profile'
"""

        events = LogParser().parse_text(text)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].severity, "ERROR")
        self.assertEqual(events[0].exception_type, "AttributeError")
        self.assertEqual(events[0].frames[0].file_path, "/srv/app/src/orders/pricing.py")
        self.assertEqual(events[0].frames[0].line, 5)

    def test_extracts_jvm_stack_frame(self):
        text = """2026-07-22 10:14:03 ERROR o.s.OrderService - failed
java.lang.NullPointerException: customer is null
    at ru.company.orders.OrderService.submit(OrderService.java:42)
"""

        events = LogParser().parse_text(text)

        self.assertEqual(events[0].exception_type, "java.lang.NullPointerException")
        self.assertEqual(events[0].frames[0].symbol, "ru.company.orders.OrderService.submit")
        self.assertEqual(events[0].frames[0].file_path, "OrderService.java")
        self.assertEqual(events[0].frames[0].line, 42)
