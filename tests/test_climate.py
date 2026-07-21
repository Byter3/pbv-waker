"""Contract tests for the authenticated, allowlisted climate API.

The Home Assistant boundary is always mocked: this suite cannot send IR or
otherwise mutate a real office device.
"""

import copy
import os
import unittest
from unittest.mock import Mock, patch

import app as app_module
from home_assistant import DEFAULT_CLIMATE_UNITS, HomeAssistantConnectionError


class ClimateApiTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config.update(TESTING=True, SECRET_KEY="climate-test-secret")
        self.users = {
            "artist": {
                "email": "artist@example.invalid",
                "assigned_macs": [],
                "is_admin": False,
            },
            "admin": {
                "email": "admin@example.invalid",
                "assigned_macs": [],
                "is_admin": True,
            },
        }
        self.read_users_patch = patch.object(
            app_module, "read_users", return_value=self.users
        )
        self.read_users_patch.start()
        self.client = app_module.app.test_client()
        self.csrf_token = "csrf-token-for-tests"
        self._authenticate_artist()

        # Tests run in one process; discard locks cached by earlier test cases.
        with app_module.climate_command_locks_guard:
            app_module.climate_command_locks.clear()

    def tearDown(self):
        self.read_users_patch.stop()

    def _authenticate_artist(self):
        with self.client.session_transaction() as session:
            session["_user_id"] = "artist"
            session["_fresh"] = True
            session[app_module.CLIMATE_CSRF_SESSION_KEY] = self.csrf_token

    def _backend_patch(self, client):
        return patch.object(
            app_module,
            "get_climate_backend",
            return_value=(client, copy.deepcopy(DEFAULT_CLIMATE_UNITS)),
        )

    @staticmethod
    def _state(entity_id="climate.configure_unit_1", state="cool"):
        return {
            "entity_id": entity_id,
            "state": state,
            "attributes": {"temperature": 22, "fan_mode": "level3"},
        }

    def test_climate_api_requires_login(self):
        anonymous = app_module.app.test_client()

        response = anonymous.get("/api/climate")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_state_endpoint_returns_six_normalized_units_and_csrf_token(self):
        ha_client = Mock()
        ha_client.get_states.return_value = [
            self._state(),
            self._state("climate.configure_unit_2", "unavailable"),
            self._state("climate.not_allowlisted", "heat"),
        ]

        with self._backend_patch(ha_client):
            response = self.client.get("/api/climate")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        payload = response.get_json()
        self.assertEqual(payload["status"], "success")
        self.assertEqual(payload["csrf_token"], self.csrf_token)
        self.assertEqual(len(payload["climates"]), 6)

        climates = {climate["key"]: climate for climate in payload["climates"]}
        self.assertEqual(
            set(climates["unit1"]),
            {
                "key",
                "name",
                "room",
                "available",
                "is_on",
                "temperature",
                "fan_mode",
                "min_temperature",
                "max_temperature",
                "temperature_step",
            },
        )
        self.assertTrue(climates["unit1"]["available"])
        self.assertTrue(climates["unit1"]["is_on"])
        self.assertEqual(climates["unit1"]["temperature"], 22)
        self.assertFalse(climates["unit2"]["available"])
        self.assertNotIn("entity_id", climates["unit1"])
        ha_client.get_states.assert_called_once_with()

    def test_write_requires_valid_csrf_before_contacting_home_assistant(self):
        with patch.object(app_module, "get_climate_backend") as backend:
            response = self.client.post(
                "/api/climate/unit1/power", json={"power": "on"}
            )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["status"], "error")
        backend.assert_not_called()

    def test_power_is_restricted_to_cool_or_off_server_side(self):
        cases = (
            ("on", "cool", "cool"),
            ("off", "off", "off"),
        )
        for requested_power, expected_mode, updated_state in cases:
            with self.subTest(power=requested_power):
                ha_client = Mock()
                ha_client.get_state.side_effect = [
                    self._state(),
                    self._state(state=updated_state),
                ]
                with self._backend_patch(ha_client):
                    response = self.client.post(
                        "/api/climate/unit1/power",
                        # An untrusted mode field must not influence the command.
                        json={"power": requested_power, "hvac_mode": "heat"},
                        headers={"X-CSRF-Token": self.csrf_token},
                    )

                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json()["status"], "success")
                ha_client.call_service.assert_called_once_with(
                    "set_hvac_mode",
                    "climate.configure_unit_1",
                    hvac_mode=expected_mode,
                )

    def test_temperature_and_fan_commands_use_narrow_service_payloads(self):
        ha_client = Mock()
        ha_client.get_state.side_effect = [self._state(), self._state()]
        with self._backend_patch(ha_client):
            temperature_response = self.client.post(
                "/api/climate/unit1/temperature",
                json={"temperature": 23},
                headers={"X-CSRF-Token": self.csrf_token},
            )

        self.assertEqual(temperature_response.status_code, 200)
        ha_client.call_service.assert_called_once_with(
            "set_temperature", "climate.configure_unit_1", temperature=23
        )

        ha_client = Mock()
        ha_client.get_state.side_effect = [self._state(), self._state()]
        with self._backend_patch(ha_client):
            fan_response = self.client.post(
                "/api/climate/unit1/fan",
                # The JSON token form is supported for clients without headers.
                json={"fan_mode": "level5", "csrf_token": self.csrf_token},
            )

        self.assertEqual(fan_response.status_code, 200)
        ha_client.call_service.assert_called_once_with(
            "set_fan_mode", "climate.configure_unit_1", fan_mode="level5"
        )

    def test_invalid_control_values_are_rejected_before_backend_access(self):
        cases = (
            ("/api/climate/unit1/power", {"power": "heat"}),
            ("/api/climate/unit1/temperature", {"temperature": 16}),
            ("/api/climate/unit1/temperature", {"temperature": 31}),
            ("/api/climate/unit1/temperature", {"temperature": 22.5}),
            ("/api/climate/unit1/temperature", {"temperature": True}),
            ("/api/climate/unit1/fan", {"fan_mode": "silent"}),
        )
        for route, body in cases:
            with self.subTest(route=route, body=body):
                with patch.object(app_module, "get_climate_backend") as backend:
                    response = self.client.post(
                        route,
                        json=body,
                        headers={"X-CSRF-Token": self.csrf_token},
                    )

                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.get_json()["status"], "error")
                backend.assert_not_called()

    def test_unknown_unit_and_offline_setting_changes_are_rejected(self):
        ha_client = Mock()
        with self._backend_patch(ha_client):
            unknown_response = self.client.post(
                "/api/climate/not-allowlisted/power",
                json={"power": "on"},
                headers={"X-CSRF-Token": self.csrf_token},
            )
        self.assertEqual(unknown_response.status_code, 404)
        ha_client.call_service.assert_not_called()

        for raw_state, expected_message in (
            ("off", "Turn this AC on"),
            ("unavailable", "currently unavailable"),
        ):
            with self.subTest(state=raw_state):
                ha_client = Mock()
                ha_client.get_state.return_value = self._state(state=raw_state)
                with self._backend_patch(ha_client):
                    response = self.client.post(
                        "/api/climate/unit1/fan",
                        json={"fan_mode": "auto"},
                        headers={"X-CSRF-Token": self.csrf_token},
                    )
                self.assertEqual(response.status_code, 409)
                self.assertIn(expected_message, response.get_json()["message"])
                ha_client.call_service.assert_not_called()

    def test_home_assistant_failures_are_sanitized(self):
        with patch.object(
            app_module,
            "get_climate_backend",
            side_effect=HomeAssistantConnectionError("secret internal detail"),
        ):
            response = self.client.get("/api/climate")

        self.assertEqual(response.status_code, 502)
        payload = response.get_json()
        self.assertEqual(payload["status"], "error")
        self.assertNotIn("secret internal detail", payload["message"])

    def test_builtin_default_admin_path_remains_enabled_for_this_release(self):
        test_password = "test-only-retained-admin-password"
        with patch.dict(
            os.environ,
            {app_module.DEFAULT_ADMIN_PASSWORD_ENV: test_password},
        ), patch.object(app_module, "authenticate_user", return_value=False):
            response = self.client.post(
                "/login",
                data={
                    "username": app_module.DEFAULT_ADMIN_USERNAME,
                    "password": test_password,
                },
            )

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/"))


if __name__ == "__main__":
    unittest.main()
