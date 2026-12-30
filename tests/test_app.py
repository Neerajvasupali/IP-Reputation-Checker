"""Tests for the Flask application."""

import unittest

from app import app


class TestAppRoutes(unittest.TestCase):
    """Tests for the Flask app routes."""

    def setUp(self):
        self.client = app.test_client()

    def test_page_loads_get(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"IP Reputation Checker", response.data)

    def test_valid_ip_shows_result(self):
        response = self.client.post("/", data={"ip": "8.8.8.8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"8.8.8.8", response.data)
        self.assertIn(b"appears valid and public", response.data)

    def test_valid_defanged_ip_shows_result(self):
        response = self.client.post("/", data={"ip": "8[.]8[.]8[.]8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"8.8.8.8", response.data)
        self.assertIn(b"appears valid and public", response.data)

    def test_empty_input_shows_error(self):
        response = self.client.post("/", data={"ip": ""})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Please enter an IP address", response.data)

    def test_invalid_ip_shows_error(self):
        response = self.client.post("/", data={"ip": "not.an.ip"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Not a valid IPv4 address", response.data)

    def test_private_ip_shows_error(self):
        response = self.client.post("/", data={"ip": "192.168.1.1"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Only public IPv4 addresses are accepted", response.data)

    def test_multicast_ip_shows_error(self):
        response = self.client.post("/", data={"ip": "224.0.0.1"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Multicast addresses are not accepted", response.data)


if __name__ == "__main__":
    unittest.main()