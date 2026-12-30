"""Tests for the Flask application."""

import unittest
from unittest.mock import patch

from app import app, compare_results


class TestAppRoutes(unittest.TestCase):
    """Tests for the Flask app routes."""

    def setUp(self):
        self.client = app.test_client()

    def test_page_loads_get(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"IP Reputation Checker", response.data)

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_valid_ip_shows_results(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {
            "status": "ok",
            "abuse_confidence_score": 0,
            "total_reports": 0,
            "num_distinct_users": 0,
            "country_code": "US",
            "country_name": "United States",
            "isp": "Google LLC",
        }
        mock_vt.return_value = {
            "status": "ok",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 50,
            "undetected": 10,
            "country": "US",
            "as_owner": "GOOGLE",
            "network": "8.8.8.0/24",
        }
        response = self.client.post("/", data={"ip": "8.8.8.8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"AbuseIPDB", response.data)
        self.assertIn(b"VirusTotal", response.data)

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_valid_defanged_ip_shows_results(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0}
        mock_vt.return_value = {"status": "ok", "malicious": 0, "suspicious": 0}
        response = self.client.post("/", data={"ip": "8[.]8[.]8[.]8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"AbuseIPDB", response.data)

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

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_unavailable_provider_shows_warning(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "unavailable", "message": "AbuseIPDB API key is not configured."}
        mock_vt.return_value = {"status": "unavailable", "message": "VirusTotal API key is not configured."}
        response = self.client.post("/", data={"ip": "8.8.8.8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"API key", response.data)


class TestCompareResults(unittest.TestCase):
    """Tests for the compare_results function."""

    def test_both_have_warnings(self):
        abuse = {"status": "ok", "abuse_confidence_score": 50}
        vt = {"status": "ok", "malicious": 5, "suspicious": 2}
        result = compare_results(abuse, vt)
        self.assertTrue(result["abuse_warning"])
        self.assertTrue(result["vt_warning"])
        self.assertIn("Both providers", result["summary"])

    def test_only_abuse_has_warning(self):
        abuse = {"status": "ok", "abuse_confidence_score": 50}
        vt = {"status": "ok", "malicious": 0, "suspicious": 0}
        result = compare_results(abuse, vt)
        self.assertTrue(result["abuse_warning"])
        self.assertFalse(result["vt_warning"])
        self.assertIn("AbuseIPDB", result["summary"])

    def test_only_vt_has_warning(self):
        abuse = {"status": "ok", "abuse_confidence_score": 0}
        vt = {"status": "ok", "malicious": 5, "suspicious": 2}
        result = compare_results(abuse, vt)
        self.assertFalse(result["abuse_warning"])
        self.assertTrue(result["vt_warning"])
        self.assertIn("VirusTotal", result["summary"])

    def test_neither_has_warning(self):
        abuse = {"status": "ok", "abuse_confidence_score": 0}
        vt = {"status": "ok", "malicious": 0, "suspicious": 0}
        result = compare_results(abuse, vt)
        self.assertFalse(result["abuse_warning"])
        self.assertFalse(result["vt_warning"])
        self.assertIn("No warning signs", result["summary"])

    def test_both_unavailable(self):
        abuse = {"status": "unavailable", "message": "API key missing"}
        vt = {"status": "unavailable", "message": "API key missing"}
        result = compare_results(abuse, vt)
        self.assertIn("Try again later", result["summary"])

    def test_only_one_available(self):
        abuse = {"status": "ok", "abuse_confidence_score": 50}
        vt = {"status": "unavailable", "message": "API key missing"}
        result = compare_results(abuse, vt)
        self.assertIn("different data", result["summary"])

    def test_no_combined_score(self):
        abuse = {"status": "ok", "abuse_confidence_score": 50}
        vt = {"status": "ok", "malicious": 5}
        result = compare_results(abuse, vt)
        self.assertIn("Both providers", result["summary"])
        self.assertNotIn("score", result["summary"].lower())


if __name__ == "__main__":
    unittest.main()