"""Template-level regression tests for shared service navigation."""

import unittest
from unittest.mock import patch

import app as app_module


class ServiceNavigationTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config.update(TESTING=True, SECRET_KEY="navigation-test-secret")
        self.users = {
            "artist": {
                "email": "artist@example.invalid",
                "assigned_macs": [],
                "is_admin": False,
            }
        }
        self.read_users_patch = patch.object(
            app_module, "read_users", return_value=self.users
        )
        self.read_users_patch.start()
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.read_users_patch.stop()

    def _authenticate_artist(self):
        with self.client.session_transaction() as session:
            session["_user_id"] = "artist"
            session["_fresh"] = True

    def test_login_offers_grafana_with_safe_external_link(self):
        response = self.client.get("/login")
        body = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn('href="https://grafana.postboxvisual.com/"', body)
        self.assertIn('rel="noopener noreferrer" aria-label="Open PBV Grafana"', body)
        self.assertIn('img/grafana_transparent.png', body)
        self.assertIn('service-btn service-btn--grafana', body)

    def test_authenticated_header_contains_all_destinations_and_brand_icons(self):
        self._authenticate_artist()

        response = self.client.get("/climate")
        body = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        self.assertIn('navbar-expand-lg', body)
        self.assertIn('href="/"', body)
        self.assertIn('href="/climate"', body)
        self.assertIn('href="https://wiki.postboxvisual.com/"', body)
        self.assertIn('href="https://postbox-visual.ftrackapp.com/"', body)
        self.assertIn('href="https://grafana.postboxvisual.com/"', body)
        self.assertIn('img/wiki_transparent.png', body)
        self.assertIn('img/ftrack_transparent.png', body)
        self.assertIn('img/grafana_transparent.png', body)


if __name__ == "__main__":
    unittest.main()
