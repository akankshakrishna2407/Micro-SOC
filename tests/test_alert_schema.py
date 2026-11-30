
import unittest

from alert_schema import create_alert, Alert


class TestAlertSchema(unittest.TestCase):

    def setUp(self):
        self.alert = create_alert(
            source_ip="192.168.1.5",
            destination_ip="10.0.0.8",
            attack_type="Port Scan",
            severity="High",
            confidence=0.95,
            description="Suspicious scanning activity detected",
            source_port=51515,
            destination_port=80,
            protocol="TCP",
            raw_log={"test": "data"}
        )

    def test_alert_creation(self):
        self.assertIsInstance(self.alert, Alert)

    def test_alert_id_exists(self):
        self.assertTrue(self.alert.alert_id)

    def test_alert_fields(self):
        self.assertEqual(self.alert.source_ip, "192.168.1.5")
        self.assertEqual(self.alert.destination_ip, "10.0.0.8")
        self.assertEqual(self.alert.severity, "High")
        self.assertEqual(self.alert.attack_type, "Port Scan")

    def test_default_status(self):
        self.assertEqual(self.alert.status, "New")

    def test_to_dict(self):
        data = self.alert.to_dict()

        self.assertIsInstance(data, dict)
        self.assertEqual(data["source_ip"], "192.168.1.5")
        self.assertIn("alert_id", data)

    def test_invalid_confidence(self):
        with self.assertRaises(ValueError):
            create_alert(
                source_ip="192.168.1.5",
                destination_ip="10.0.0.8",
                attack_type="Port Scan",
                severity="High",
                confidence=1.5,
                description="Invalid confidence"
            )

    def test_invalid_severity(self):
        with self.assertRaises(ValueError):
            create_alert(
                source_ip="192.168.1.5",
                destination_ip="10.0.0.8",
                attack_type="Port Scan",
                severity="Unknown",
                confidence=0.8,
                description="Invalid severity"
            )


if __name__ == "__main__":
    unittest.main()
