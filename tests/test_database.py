
import unittest
import tempfile
from pathlib import Path

import database
from alert_schema import create_alert


class TestDatabase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_path = database.DB_PATH

        database.DB_PATH = Path(self.temp_dir.name) / "test.db"

        database.initialize_database()

        self.alert = create_alert(
            source_ip="192.168.1.5",
            destination_ip="10.0.0.8",
            attack_type="Port Scan",
            severity="High",
            confidence=0.95,
            description="Suspicious scanning activity",
            raw_log={"protocol": "TCP"}
        )

    def tearDown(self):
        database.DB_PATH = self.original_path
        self.temp_dir.cleanup()

    def test_save_alert(self):
        database.save_alert(self.alert)

        result = database.get_alert_by_id(self.alert.alert_id)

        self.assertIsNotNone(result)
        self.assertEqual(result["severity"], "High")

    def test_get_all_alerts(self):
        database.save_alert(self.alert)

        result = database.get_all_alerts()

        self.assertEqual(len(result), 1)

    def test_get_alert_by_id(self):
        database.save_alert(self.alert)

        result = database.get_alert_by_id(self.alert.alert_id)

        self.assertEqual(result["alert_id"], self.alert.alert_id)

    def test_get_alerts_by_severity(self):
        database.save_alert(self.alert)

        result = database.get_alerts_by_severity("High")

        self.assertEqual(len(result), 1)

    def test_update_alert_status(self):
        database.save_alert(self.alert)

        updated = database.update_alert_status(
            self.alert.alert_id, "Investigating"
        )

        self.assertTrue(updated)

        result = database.get_alert_by_id(self.alert.alert_id)

        self.assertEqual(result["status"], "Investigating")

    def test_duplicate_alert(self):
        database.save_alert(self.alert)
        database.save_alert(self.alert)

        result = database.get_all_alerts()

        self.assertEqual(len(result), 1)


if __name__ == "__main__":
    unittest.main()
