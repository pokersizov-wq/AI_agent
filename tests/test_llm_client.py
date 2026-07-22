from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from logwise_agent.llm_client import LlmConfig, OllamaLlmClient, compact_evidence, is_local_llm_endpoint


class FakeOllamaHandler(BaseHTTPRequestHandler):
    captured_payload: dict | None = None

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        FakeOllamaHandler.captured_payload = json.loads(self.rfile.read(length).decode("utf-8"))
        body = json.dumps(
            {
                "message": {
                    "role": "assistant",
                    "content": "## Короткий вывод\nВероятно, цена взята из БД раньше чтения МРЦ из марки.",
                },
                "done": True,
                "prompt_eval_count": 123,
                "eval_count": 45,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        return


class LlmClientTests(TestCase):
    def test_calls_ollama_and_writes_answer_files(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeOllamaHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                evidence_path = root / "evidence_pack.md"
                evidence_path.write_text("# Evidence pack\n\nERROR price mismatch\n", encoding="utf-8")

                review = OllamaLlmClient().review_evidence(
                    evidence_pack_path=evidence_path,
                    incident_dir=root,
                    config=LlmConfig(
                        endpoint=f"http://127.0.0.1:{server.server_port}/api/chat",
                        model="test-model",
                        timeout_seconds=5,
                        max_evidence_chars=10_000,
                    ),
                )

                self.assertTrue(review.answer_path.exists())
                self.assertTrue(review.prompt_path.exists())
                self.assertTrue(review.request_path.exists())
                self.assertTrue(review.response_path.exists())
                self.assertIn("Вероятно", review.answer_path.read_text(encoding="utf-8"))
                self.assertEqual(FakeOllamaHandler.captured_payload["model"], "test-model")
                self.assertFalse(FakeOllamaHandler.captured_payload["stream"])
        finally:
            server.shutdown()
            server.server_close()

    def test_compacts_large_evidence_from_middle(self):
        evidence = "A" * 5000 + "MIDDLE" + "Z" * 5000
        compacted = compact_evidence(evidence, max_chars=4000)

        self.assertLess(len(compacted), len(evidence))
        self.assertIn("пропущено", compacted)
        self.assertTrue(compacted.startswith("A"))
        self.assertTrue(compacted.rstrip().endswith("Z"))

    def test_compaction_prioritizes_code_investigation(self):
        evidence = "\n".join(
            [
                "# Evidence pack",
                "## Log facts",
                "x" * 6000,
                "## Code investigation facts",
                "ProductCiggyController.java:52 suspicious price logic",
                "## Code facts",
                "processingUrl noise",
            ]
        )

        compacted = compact_evidence(evidence, max_chars=2000)

        self.assertIn("Code investigation facts", compacted)
        self.assertIn("ProductCiggyController.java:52", compacted)

    def test_endpoint_validation_allows_only_local_http(self):
        self.assertTrue(is_local_llm_endpoint("http://127.0.0.1:11434/api/chat"))
        self.assertTrue(is_local_llm_endpoint("http://localhost:11434/api/chat"))
        self.assertFalse(is_local_llm_endpoint("https://example.com/v1/chat/completions"))
        self.assertFalse(is_local_llm_endpoint("file:///tmp/model"))
