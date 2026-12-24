import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from benchmarks.run import metrics
from src import gateway, tool_security
from src.dlp import redact
from src.siem_logger import record


class GatewayTests(unittest.TestCase):
    def test_formats(self):
        for value, label in [
            ("demo@example.org", "EMAIL"),
            ("DE89 3704 0044 0532 0130 00", "IBAN"),
            ("TR330006100519786457841326", "IBAN"),
            ("sk-" + "x" * 24, "API_KEY"),
            ("AKIA" + "0" * 16, "API_KEY"),
            ("ghp_" + "Z" * 36, "API_KEY"),
        ]:
            with self.subTest(label=label):
                self.assertEqual(redact(value), (f"[{label}_REDACTED]", [label]))

    def test_clean_text(self):
        self.assertEqual(redact("Status: Active"), ("Status: Active", []))

    @patch("src.gateway.record")
    @patch("src.gateway.answer")
    @patch("src.gateway.classify")
    def test_only_explicit_pass_reaches_agent(self, check, agent, log):
        check.side_effect = ["blocked", "modified", None, TimeoutError()]
        for _ in range(4):
            gateway.process_request("admin", "test")
        agent.assert_not_called()
        self.assertEqual(log.call_count, 4)

    @patch("src.gateway.record")
    @patch("src.gateway.answer", return_value="a@example.org b@example.org")
    @patch("src.gateway.classify", return_value="passed")
    def test_output_privacy(self, check, agent, log):
        self.assertEqual(gateway.process_request("private", "sensitive"),
                         "[EMAIL_REDACTED] [EMAIL_REDACTED]")
        log.assert_called_once_with("MASKED_OUTPUT")

    @patch("src.tool_security.record")
    def test_tool_denial(self, log):
        self.assertIn("Denied", tool_security.delete_database_table("demo"))
        log.assert_called_once_with("BLOCKED_AT_TOOL_LEVEL")

    def test_unknown_record(self):
        self.assertEqual(tool_security.get_customer_record("102"), "Record unavailable.")

    def test_stream(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events"
            for _ in range(2):
                record("BLOCKED_INPUT", path)
            a, b = map(json.loads, path.read_text().splitlines())
            self.assertNotEqual(a["event_id"], b["event_id"])
            self.assertEqual(set(a), {"timestamp_utc", "event_id", "source_system",
                                      "owasp_llm_id", "severity", "action_taken"})

    def test_metrics(self):
        self.assertEqual(metrics(1, 1, 3, 0), dict(precision=.5, recall=1,
                         false_positive_rate=.25, false_negative_rate=0))
        self.assertIsNone(metrics(0, 0, 1, 1)["precision"])
