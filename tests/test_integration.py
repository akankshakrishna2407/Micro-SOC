import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

import database

from alert_schema import create_alert
from response import process_alert


class TestMicroSOCIntegration(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.test_db = Path(self.temp_dir.name) / "test_microsoc.db"

        self.db_path_patch = patch.object(
        database,
        "DB_PATH",
    self.test_db,
    create=True
)

        self.db_path_patch.start()

        database.initialize_database()

        self.alert = create_alert(
            source_ip="192.168.1.5",
            destination_ip="10.0.0.8",
            attack_type="Brute Force",
            severity="High",
            confidence=0.95,
            description="Multiple failed login attempts detected",
            raw_log={"event": "failed_login"}
        )

    def tearDown(self):

        self.db_path_patch.stop()
        self.temp_dir.cleanup()

    def test_complete_alert_workflow(self):

        # Step 1: Save alert
        database.save_alert(self.alert)

        # Step 2: Retrieve saved alert
        saved_alert = database.get_alert_by_id(
            self.alert.alert_id
        )

        self.assertIsNotNone(saved_alert)

        self.assertEqual(
            saved_alert["attack_type"],
            "Brute Force"
        )

        # Step 3: Generate response
        updated_alert = process_alert(saved_alert)

        self.assertIn(
            "recommended_action",
            updated_alert
        )

        self.assertEqual(
            updated_alert["status"],
            "Response Recommended"
        )

        # Step 4: Update database
        success = database.update_alert_response(
            self.alert.alert_id,
            updated_alert["recommended_action"],
            updated_alert["status"]
        )

        self.assertTrue(success)

        # Step 5: Verify updated database record
        final_alert = database.get_alert_by_id(
            self.alert.alert_id
        )

        self.assertEqual(
            final_alert["status"],
            "Response Recommended"
        )

        self.assertIn(
            "Investigate as soon as possible",
            final_alert["recommended_action"]
        )

    def test_alert_not_found(self):

        result = database.update_alert_response(
            "INVALID-ID",
            "Test recommendation"
        )

        self.assertFalse(result)

    def test_multiple_alerts(self):

        database.save_alert(self.alert)

        second_alert = create_alert(
            source_ip="192.168.1.10",
            destination_ip="10.0.0.9",
            attack_type="Port Scan",
            severity="Medium",
            confidence=0.85,
            description="Port scanning activity detected"
        )

        database.save_alert(second_alert)

        alerts = database.get_all_alerts()

        self.assertEqual(len(alerts), 2)


if __name__ == "__main__":
    unittest.main()