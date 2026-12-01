
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

import database
from alert_schema import create_alert
from main import run_workflow


class TestMainWorkflow(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_db = Path(self.temp_dir.name) / "test_workflow.db"

        self.db_patch = patch.object(database, "DB_PATH", self.test_db)
        self.db_patch.start()

        database.initialize_database()

        self.alert = create_alert(
            source_ip="192.168.1.5",
            destination_ip="10.0.0.8",
            attack_type="Brute Force",
            severity="High",
            confidence=0.95,
            description="Multiple failed login attempts",
            raw_log={"event": "failed_login"}
        )

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    @patch("main.analyze_alert")
    def test_complete_main_workflow(self, mock_analyze):

        mock_analyze.return_value = {
            "investigation": "Suspicious login activity detected.",
            "severity": "High",
            "recommendation": "Investigate source IP.",
            "status": "Investigated"
        }

        result = run_workflow(self.alert)

        self.assertEqual(result["workflow_status"], "Completed")
        self.assertIn("investigation", result)
        self.assertIn("recommended_action", result)

        saved_alert = database.get_alert_by_id(
            self.alert.alert_id
        )

        self.assertIsNotNone(saved_alert)
        self.assertEqual(
            saved_alert["status"],
            "Response Recommended"
        )


if __name__ == "__main__":
    unittest.main()
