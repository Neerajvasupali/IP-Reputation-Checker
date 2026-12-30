"""Tests for the Flask application."""

import unittest
from unittest.mock import patch

from app import app


class TestAppRoutes(unittest.TestCase):
    """Tests for the Flask app routes."""

    def setUp(self):
        self.client = app.test_client()

    def test_page_loads_get(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"IP Reputation Checker", response.data)

    @patch("app.check_ip_with_abuseipdb")
    def test_valid_ip_shows_result(self, mock_check):
        mock_check.return_value = {
            "status": "ok",
            "input_ip": "8.8.8.8",
            "abuse_confidence_score": 0,
            "total_reports": 0,
            "num_distinct_users": 0,
            "country_code": "US",
            "country_name": "United States",
            "isp": "Google LLC",
            "domain": "dns.google",
            "usage_type": "ISP",
            "last_reported_at": None,
        }
        response = self.client.post("/", data={"ip": "8.8.8.8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"8.8.8.8", response.data)
        self.assertIn(b"AbuseIPDB Results", response.data)

    @patch("app.check_ip_with_abuseipdb")
    def test_valid_defanged_ip_shows_result(self, mock_check):
        mock_check.return_value = {
            "status": "ok",
            "input_ip": "8.8.8.8",
            "abuse_confidence_score": 0,
            "total_reports": 0,
            "num_distinct_users": 0,
            "country_code": "US",
            "country_name": "United States",
            "isp": "Google LLC",
            "domain": "dns.google",
            "usage_type": "ISP",
            "last_reported_at": None,
        }
        response = self.client.post("/", data={"ip": "8[.]8[.]8[.]8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"8.8.8.8", response.data)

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

    @patch("app.check_ip_with_abuseipdb")
    def test_unavailable_provider_shows_warning(self, mock_check):
        mock_check.return_value = {
            "status": "unavailable",
            "message": "AbuseIPDB API key is not configured.",
        }
        response = self.client.post("/", data={"ip": "8.8.8.8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"API key", response.data)


if __name__ == "__main__":
    unittest.main()