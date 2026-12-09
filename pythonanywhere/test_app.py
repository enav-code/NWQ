import base64
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from app import create_app


class DashboardFeatureTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {
            "DASHBOARD_VIEWER_USER": "test-user",
            "DASHBOARD_VIEWER_PASSWORD": "test-password",
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.device_id = str(uuid.uuid4())
        self.other_device_id = str(uuid.uuid4())
        self.token = "approved-device-token"
        self.other_token = "other-approved-device-token"
        state = {
            "tabs": [],
            "blockedSites": [],
            "rulesRevision": 0,
            "devices": [
                {
                    "deviceId": self.device_id,
                    "name": "My browser",
                    "status": "approved",
                    "token": self.token,
                    "tabs": [{"tabId": 7, "title": "Current", "url": "https://example.com/current"}],
                },
                {
                    "deviceId": self.other_device_id,
                    "name": "Other browser",
                    "status": "approved",
                    "token": self.other_token,
                    "tabs": [],
                },
            ],
        }
        data_dir = Path(self.temp_dir.name)
        (data_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
        app = create_app()
        app.config["TESTING"] = True
        app.config["DATA_DIR"] = data_dir
        self.client = app.test_client()
        basic_token = base64.b64encode(b"test-user:test-password").decode("ascii")
        self.viewer_headers = {
            "Authorization": f"Basic {basic_token}",
            "Origin": "https://localhost",
            "Content-Type": "application/json",
        }

    def _queue(self, device_id, payload):
        return self.client.post(
            f"/extension/devices/{device_id}/commands",
            headers=self.viewer_headers,
            json=payload,
            base_url="https://localhost",
        )

    def test_viewer_exposes_timeline_report_and_scene_controls(self):
        response = self.client.get(
            "/",
            headers={"Authorization": self.viewer_headers["Authorization"]},
            base_url="https://localhost",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'id="timeline-list"', response.data)
        self.assertIn(b'id="export-report"', response.data)
        self.assertIn(b'id="announcement-form"', response.data)
        self.assertIn(b'id="scene-open-urls"', response.data)

    def test_open_command_is_scoped_to_approved_device(self):
        response = self._queue(
            self.device_id,
            {"action": "open_tab", "url": "https://example.net/lesson"},
        )
        self.assertEqual(response.status_code, 202)

        policy = self.client.get(
            "/extension/policy",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        other_policy = self.client.get(
            "/extension/policy",
            headers={"Authorization": f"Bearer {self.other_token}"},
        )
        self.assertEqual(policy.status_code, 200)
        self.assertEqual(policy.json["commands"][0]["url"], "https://example.net/lesson")
        self.assertEqual(other_policy.json["commands"], [])

        command_id = policy.json["commands"][0]["id"]
        acknowledged = self.client.post(
            "/extension/commands/ack",
            headers={"Authorization": f"Bearer {self.token}"},
            json={"results": [{"id": command_id, "status": "done"}]},
        )
        self.assertEqual(acknowledged.status_code, 200)
        data = self.client.get(
            "/data",
            headers={"Authorization": self.viewer_headers["Authorization"]},
            base_url="https://localhost",
        )
        self.assertEqual(data.json["devices"][0]["commandResults"][0]["action"], "open_tab")
        self.assertEqual(data.json["tabs"][0]["deviceId"], self.device_id)

    def test_close_command_requires_a_current_reported_tab(self):
        stale = self._queue(
            self.device_id,
            {"action": "close_tab", "tabId": 8, "url": "https://example.com/current"},
        )
        self.assertEqual(stale.status_code, 409)

        current = self._queue(
            self.device_id,
            {"action": "close_tab", "tabId": 7, "url": "https://example.com/current"},
        )
        self.assertEqual(current.status_code, 202)

    def test_announcement_command_is_validated_and_delivered(self):
        queued = self._queue(
            self.device_id,
            {"action": "announce", "text": "Remember to save your work."},
        )
        self.assertEqual(queued.status_code, 202, queued.json)
        policy = self.client.get(
            "/extension/policy",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        self.assertEqual(policy.json["commands"][0]["action"], "announce")
        self.assertEqual(policy.json["commands"][0]["text"], "Remember to save your work.")

        invalid = self._queue(
            self.device_id,
            {"action": "announce", "text": " "},
        )
        self.assertEqual(invalid.status_code, 400)

    def test_tab_limit_command_is_bounded_and_saved_after_ack(self):
        queued = self._queue(
            self.device_id,
            {"action": "set_tab_limit", "maxTabs": 3},
        )
        self.assertEqual(queued.status_code, 202, queued.json)
        policy = self.client.get(
            "/extension/policy",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        command = policy.json["commands"][0]
        self.assertEqual(command["maxTabs"], 3)

        invalid = self._queue(
            self.device_id,
            {"action": "set_tab_limit", "maxTabs": 101},
        )
        self.assertEqual(invalid.status_code, 400)
        acknowledged = self.client.post(
            "/extension/commands/ack",
            headers={"Authorization": f"Bearer {self.token}"},
            json={"results": [{"id": command["id"], "status": "done"}]},
        )
        self.assertEqual(acknowledged.status_code, 200)
        data = self.client.get(
            "/data",
            headers={"Authorization": self.viewer_headers["Authorization"]},
            base_url="https://localhost",
        )
        self.assertEqual(data.json["devices"][0]["maxTabs"], 3)

    def test_rejects_unsafe_urls_and_unapproved_devices(self):
        unsafe_url = self._queue(
            self.device_id,
            {"action": "open_tab", "url": "javascript:alert(1)"},
        )
        self.assertEqual(unsafe_url.status_code, 400)

        state_path = Path(self.temp_dir.name) / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["devices"][0]["status"] = "revoked"
        state_path.write_text(json.dumps(state), encoding="utf-8")
        revoked = self._queue(
            self.device_id,
            {"action": "open_tab", "url": "https://example.net"},
        )
        self.assertEqual(revoked.status_code, 403)

    def test_expired_commands_are_reported_to_the_viewer(self):
        queued = self._queue(
            self.device_id,
            {"action": "open_tab", "url": "https://example.net"},
        )
        self.assertEqual(queued.status_code, 202)
        state_path = Path(self.temp_dir.name) / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["devices"][0]["commands"][0]["expiresAt"] = 0
        state_path.write_text(json.dumps(state), encoding="utf-8")

        policy = self.client.get(
            "/extension/policy",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        data = self.client.get(
            "/data",
            headers={"Authorization": self.viewer_headers["Authorization"]},
            base_url="https://localhost",
        )
        self.assertEqual(policy.json["commands"], [])
        result = data.json["devices"][0]["commandResults"][0]
        self.assertEqual(result["status"], "error")
        self.assertIn("expired", result["error"])

    def test_applying_scene_queues_lesson_urls_on_approved_devices(self):
        saved = self.client.post(
            "/scenes",
            headers=self.viewer_headers,
            json={
                "action": "save",
                "name": "Reading",
                "blockedSites": [],
                "openUrls": ["https://example.net/lesson"],
            },
            base_url="https://localhost",
        )
        self.assertEqual(saved.status_code, 200, saved.json)

        applied = self.client.post(
            "/scenes",
            headers=self.viewer_headers,
            json={"action": "apply", "name": "Reading"},
            base_url="https://localhost",
        )
        self.assertEqual(applied.status_code, 200, applied.json)
        self.assertEqual(applied.json["queuedTabs"], 2)

        for token in (self.token, self.other_token):
            policy = self.client.get(
                "/extension/policy",
                headers={"Authorization": f"Bearer {token}"},
            )
            self.assertEqual(policy.json["commands"][0]["url"], "https://example.net/lesson")

    def test_active_tab_changes_build_a_per_device_timeline(self):
        bearer = {"Authorization": f"Bearer {self.token}"}
        tabs = [
            {"tabId": 7, "title": "Google Doc", "url": "https://docs.google.com/document/d/abc/edit"},
            {"tabId": 8, "title": "Reference", "url": "https://example.net/reference"},
        ]
        first = self.client.post(
            "/report",
            headers=bearer,
            json={"tabs": tabs, "activeTab": {"tabId": 7}},
        )
        self.assertEqual(first.status_code, 200, first.json)
        second = self.client.post(
            "/report",
            headers=bearer,
            json={"tabs": tabs, "activeTab": {"tabId": 8}},
        )
        self.assertEqual(second.status_code, 200, second.json)

        data = self.client.get(
            "/data",
            headers={"Authorization": self.viewer_headers["Authorization"]},
            base_url="https://localhost",
        )
        visits = data.json["timeline"]
        completed_doc_visit = next(
            visit for visit in visits
            if visit["url"] == tabs[0]["url"] and not visit["isCurrent"]
        )
        current_reference_visit = next(
            visit for visit in visits
            if visit["url"] == tabs[1]["url"] and visit["isCurrent"]
        )
        self.assertGreaterEqual(completed_doc_visit["durationSeconds"], 0)
        self.assertEqual(current_reference_visit["deviceName"], "My browser")
        self.assertEqual(current_reference_visit["deviceId"], self.device_id)


if __name__ == "__main__":
    unittest.main()
