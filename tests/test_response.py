import unittest

from response import get_recommendation, generate_response, process_alert


class TestResponse(unittest.TestCase):

    def setUp(self):
        self.alert = {
            "alert_id": "TEST-001",
            "attack_type": "Brute Force",
            "severity": "High",
            "source_ip": "192.168.1.5",
            "destination_ip": "10.0.0.8",
            "confidence": 0.95,
            "description": "Repeated failed login attempts",
        }

    def test_high_severity_response(self):
        result = generate_response(self.alert)

        self.assertEqual(result["severity"], "High")
        self.assertIn(
            "as soon as possible",
            result["recommended_action"]
        )

    def test_low_severity_response(self):
        alert = self.alert.copy()
        alert["severity"] = "Low"

        result = generate_response(alert)

        self.assertIn(
            "Monitor the activity",
            result["recommended_action"]
        )

    def test_unknown_attack_type(self):
        alert = self.alert.copy()
        alert["attack_type"] = "Unknown Attack"

        result = generate_response(alert)

        self.assertIn(
            "Investigate the alert",
            result["recommended_action"]
        )

    def test_missing_attack_type(self):
        alert = self.alert.copy()
        del alert["attack_type"]

        with self.assertRaises(ValueError):
            generate_response(alert)

    def test_missing_severity(self):
        alert = self.alert.copy()
        del alert["severity"]

        with self.assertRaises(ValueError):
            generate_response(alert)

    def test_simulated_response_status(self):
        result = generate_response(self.alert)

        self.assertEqual(result["response_status"], "Simulated")
        self.assertIn("No real system action", result["message"])

    def test_process_alert(self):
        result = process_alert(self.alert)

        self.assertIn("recommended_action", result)
        self.assertEqual(result["response_status"], "Simulated")

    def test_original_alert_is_not_modified(self):
        original = self.alert.copy()

        process_alert(self.alert)

        self.assertEqual(self.alert, original)

    def test_recommendation_function(self):
        result = get_recommendation("Port Scan", "Medium")

        self.assertIn("connection patterns", result)


if __name__ == "__main__":
    unittest.main()