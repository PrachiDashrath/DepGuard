import json
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

import server


class AnalyzerServerTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "name": "sample-package",
            "metadata": {"description": "A sample"},
            "registry": {"downloadsLastWeek": 1200, "version": "1.2.3"},
            "vulnerabilities": [],
            "assessment": {
                "version": "1.2.3",
                "score": 35,
                "verdict": "WARN",
                "findings": [{"level": "warn", "message": "A review is recommended"}],
                "alternatives": [],
            },
        }

    def test_analysis_preserves_deterministic_verdict_and_returns_structured_fields(self):
        with patch.dict("os.environ", {"GEMINI_API_KEY": ""}):
            result = server.analyze(self.payload)

        self.assertEqual(result["verdict"], "WARN")
        self.assertEqual(result["score"], 35)
        self.assertEqual(result["findings"], self.payload["assessment"]["findings"])
        self.assertEqual(result["facts"]["downloadsLastWeek"], 1200)
        self.assertIsInstance(result["explanation"], str)
        self.assertIsInstance(result["recommendations"], list)
        self.assertFalse(result["aiUsed"])

    def test_invalid_assessment_verdict_is_rejected(self):
        invalid = {**self.payload, "assessment": {**self.payload["assessment"], "verdict": "UNKNOWN"}}

        with self.assertRaises(ValueError):
            server.validate_payload(invalid)

    def test_boolean_score_is_rejected(self):
        invalid = {**self.payload, "assessment": {**self.payload["assessment"], "score": True}}

        with self.assertRaises(ValueError):
            server.validate_payload(invalid)

    def test_env_file_loads_values_without_overriding_existing_environment(self):
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as env_file:
            env_file.write('DEPguard_TEST_VALUE="from file"\n')
            env_file.write("DEPguard_EXISTING=value-from-file\n")
            env_path = env_file.name
        try:
            with patch.dict(os.environ, {"DEPguard_EXISTING": "from platform"}, clear=True):
                server.load_env_file(env_path)
                self.assertEqual(os.environ["DEPguard_TEST_VALUE"], "from file")
                self.assertEqual(os.environ["DEPguard_EXISTING"], "from platform")
        finally:
            os.unlink(env_path)

    def test_server_uses_render_port(self):
        with patch.dict(os.environ, {"DEPGUARD_ANALYZER_PORT": "", "PORT": "12345"}):
            with patch.object(server, "ThreadingHTTPServer") as http_server:
                http_server.return_value.serve_forever.side_effect = KeyboardInterrupt
                server.main()

        http_server.assert_called_once_with(("0.0.0.0", 12345), server.AnalyzerHandler)
        http_server.return_value.server_close.assert_called_once()

    def test_disconnected_client_does_not_raise_during_response_write(self):
        handler = object.__new__(server.AnalyzerHandler)
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler.wfile = Mock()
        handler.wfile.write.side_effect = ConnectionAbortedError()

        with self.assertLogs("depguard-analyzer", level="INFO"):
            handler.send_json(200, {"ok": True})

        handler.send_response.assert_called_once_with(200)
        handler.wfile.write.assert_called_once()

    def test_gemini_timeout_uses_local_fallback_with_configured_timeout(self):
        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}):
            with patch.object(server, "GEMINI_TIMEOUT_SECONDS", 18):
                with patch.object(server, "urlopen", side_effect=TimeoutError("read timed out")) as open_url:
                    with self.assertLogs("depguard-analyzer", level="WARNING") as logs:
                        result = server.gemini_analysis(self.payload)

        self.assertIsNone(result)
        self.assertEqual(open_url.call_args.kwargs["timeout"], 18)
        self.assertIn("timed out after 18 seconds", logs.output[0])

    def test_gemini_request_bounds_evidence_and_generated_tokens(self):
        response_body = {
            "candidates": [{
                "content": {
                    "parts": [
                        {"text": "internal thought", "thought": True},
                        {
                            "text": '{"explanation":"Review this package.","riskSummary":"Review recommended.",'
                                    '"recommendations":["Review findings."]}'
                        },
                    ]
                }
            }]
        }
        response = Mock()
        response.read.return_value = json.dumps(response_body).encode("utf-8")
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        payload = {
            **self.payload,
            "metadata": {"description": "x" * 20000},
        }

        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}):
            with patch.object(server, "urlopen", return_value=response) as open_url:
                result = server.gemini_analysis(payload)

        request_body = json.loads(open_url.call_args.args[0].data.decode("utf-8"))
        prompt = request_body["contents"][0]["parts"][0]["text"]
        evidence = prompt.split("Assessment evidence:\n", 1)[1]
        self.assertEqual(result["explanation"], "Review this package.")
        self.assertEqual(request_body["generationConfig"]["maxOutputTokens"], 4096)
        self.assertLessEqual(len(evidence), 12000)
        self.assertIn('"assessment"', evidence)

    def test_gemini_empty_generated_text_falls_back_with_finish_reason(self):
        response_body = {
            "candidates": [{
                "content": {"parts": [{"text": ""}]},
                "finishReason": "MAX_TOKENS",
            }]
        }
        response = Mock()
        response.read.return_value = json.dumps(response_body).encode("utf-8")
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)

        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}):
            with patch.object(server, "urlopen", return_value=response):
                with self.assertLogs("depguard-analyzer", level="WARNING") as logs:
                    result = server.gemini_analysis(self.payload)

        self.assertIsNone(result)
        self.assertIn("no generated text", logs.output[0])
        self.assertIn("MAX_TOKENS", logs.output[0])

    def test_gemini_empty_api_response_falls_back_with_diagnostic(self):
        response = Mock()
        response.read.return_value = b""
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)

        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}):
            with patch.object(server, "urlopen", return_value=response):
                with self.assertLogs("depguard-analyzer", level="WARNING") as logs:
                    result = server.gemini_analysis(self.payload)

        self.assertIsNone(result)
        self.assertIn("empty API response", logs.output[0])


if __name__ == "__main__":
    unittest.main()
