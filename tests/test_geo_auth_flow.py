import importlib
import os
import sqlite3
import sys
import tempfile
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, ROOT_DIR)

os.environ.setdefault("DATABASE_PATH", os.path.join(ROOT_DIR, "security_assessment.db"))
os.environ.setdefault("GEO_DB_PATH", os.path.join(ROOT_DIR, "geodesic_auth.db"))

import app as app_module

app_module = importlib.reload(app_module)
create_app = app_module.create_app


class GeoAuthFlowTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="geo-auth-test-", dir=os.path.dirname(os.path.dirname(__file__)))
        self.addCleanup(self._cleanup_temp_dir)

        temp_db = os.path.join(self.temp_dir, "security_assessment.db")
        temp_geo_db = os.path.join(self.temp_dir, "geodesic_auth.db")
        os.environ["DATABASE_PATH"] = temp_db
        os.environ["GEO_DB_PATH"] = temp_geo_db

        app_module = importlib.reload(importlib.import_module("app"))
        self.create_app = app_module.create_app
        self.database_path = app_module.DATABASE
        self.geo_db_path = app_module.GEO_DB_PATH

        self.app = self.create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def _cleanup_temp_dir(self):
        for filename in ("security_assessment.db", "geodesic_auth.db"):
            path = os.path.join(self.temp_dir, filename)
            if os.path.exists(path):
                try:
                    os.remove(path)
                except PermissionError:
                    pass
        try:
            os.rmdir(self.temp_dir)
        except OSError:
            pass

    def tearDown(self):
        from app import close_geo_db_for_tests

        close_geo_db_for_tests()

    def test_register_login_redirects_to_main_app(self):
        register_response = self.client.post(
            "/geo-auth/api/register",
            json={
                "username": "geouser",
                "password": "geoPass123",
                "points": [
                    {"lat": 10.0, "lng": 20.0},
                    {"lat": 11.0, "lng": 21.0},
                    {"lat": 12.0, "lng": 22.0},
                ],
            },
        )
        self.assertEqual(register_response.status_code, 201)

        login_response = self.client.post(
            "/geo-auth/api/login",
            json={
                "username": "geouser",
                "password": "geoPass123",
                "points": [
                    {"lat": 10.0, "lng": 20.0},
                    {"lat": 11.0, "lng": 21.0},
                    {"lat": 12.0, "lng": 22.0},
                ],
            },
        )
        self.assertEqual(login_response.status_code, 200)
        self.assertIn("redirect_url", login_response.get_json())

        redirect_response = self.client.get("/geo-auth/after-login", follow_redirects=False)
        self.assertEqual(redirect_response.status_code, 302)
        self.assertEqual(redirect_response.headers["Location"], "/dashboard")

        dashboard = self.client.get("/dashboard", follow_redirects=True)
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn("Enterprise Security Assessment", dashboard.get_data(as_text=True))

    def test_register_supports_admin_and_user_roles(self):
        for username, role in (("geoadmin", "admin"), ("geouser", "assessor")):
            with self.subTest(username=username, role=role):
                response = self.client.post(
                    "/geo-auth/api/register",
                    json={
                        "username": username,
                        "password": "geoPass123",
                        "role": role,
                        "points": [
                            {"lat": 10.0, "lng": 20.0},
                            {"lat": 11.0, "lng": 21.0},
                            {"lat": 12.0, "lng": 22.0},
                        ],
                    },
                )
                self.assertEqual(response.status_code, 201)

                main_conn = sqlite3.connect(self.database_path)
                try:
                    row = main_conn.execute(
                        "SELECT role FROM users WHERE username = ?",
                        (username,),
                    ).fetchone()
                finally:
                    main_conn.close()

                self.assertIsNotNone(row)
                self.assertEqual(row[0], role)

    def test_login_cannot_promote_user_to_admin(self):
        register_response = self.client.post(
            "/geo-auth/api/register",
            json={
                "username": "geouser2",
                "password": "geoPass123",
                "role": "user",
                "points": [
                    {"lat": 10.0, "lng": 20.0},
                    {"lat": 11.0, "lng": 21.0},
                    {"lat": 12.0, "lng": 22.0},
                ],
            },
        )
        self.assertEqual(register_response.status_code, 201)

        login_response = self.client.post(
            "/geo-auth/api/login",
            json={
                "username": "geouser2",
                "password": "geoPass123",
                "points": [
                    {"lat": 10.0, "lng": 20.0},
                    {"lat": 11.0, "lng": 21.0},
                    {"lat": 12.0, "lng": 22.0},
                ],
                "role": "admin",
            },
        )
        self.assertEqual(login_response.status_code, 200)

        main_conn = sqlite3.connect(self.database_path)
        try:
            row = main_conn.execute(
                "SELECT role FROM users WHERE username = ?",
                ("geouser2",),
            ).fetchone()
        finally:
            main_conn.close()

        self.assertIsNotNone(row)
        self.assertEqual(row[0], "assessor")

    def test_main_login_redirects_to_geo_auth_when_not_configured(self):
        response = self.client.post(
            "/api/login",
            json={"username": "admin", "password": "admin123"},
        )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload.get("geo_required"))
        self.assertEqual(payload.get("redirect_url"), "/geo-auth/")

    def test_homepage_serves_geo_auth_page(self):
        response = self.client.get("/", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Geodesic Auth", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
