import unittest
from unittest.mock import patch
from types import SimpleNamespace

from agents import analyze_alert


class FakeLLM:
    def invoke(self, prompt):
        return SimpleNamespace(
            content='{"investigation": "Suspicious network activity detected.", '
                    '"severity": "High", '
                    '"recommendation": "Investigate the source IP."}'
        )


class TestAgent(unittest.TestCase):

    @patch("agents.llm", new=FakeLLM())
    def test_agent_output(self):

        alert = {
            "source_ip": "192.168.1.5",
            "destination_ip": "10.0.0.8",
            "attack_type": "Port Scan",
            "severity": "High",
            "confidence": 0.95,
            "description": "Suspicious scanning activity"
        }

        result = analyze_alert(alert)

        self.assertEqual(result["severity"], "High")
        self.assertEqual(result["status"], "Investigated")
        self.assertIn("investigation", result)
        self.assertIn("recommendation", result)


if __name__ == "__main__":
    unittest.main()