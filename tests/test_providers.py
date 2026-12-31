"""Tests for the AbuseIPDB provider."""

import unittest
from unittest.mock import patch

import requests

from providers import check_ip_with_abuseipdb, check_ip_with_virustotal


SAMPLE_SUCCESS_RESPONSE = {
    "data": {
        "ipAddress": "8.8.8.8",
        "abuseConfidenceScore": 0,
        "totalReports": 0,
        "numDistinctUsers": 0,
        "countryCode": "US",
        "countryName": "United States",
        "isp": "Google LLC",
        "domain": "dns.google",
        "usageType": "ISP",
        "lastReportedAt": None,
        "isWhitelisted": False,
    }
}

SAMPLE_MALICIOUS_RESPONSE = {
    "data": {
        "ipAddress": "192.168.1.1",
        "abuseConfidenceScore": 85,
        "totalReports": 50,
        "numDistinctUsers": 3,
        "countryCode": "CN",
        "countryName": "China",
        "isp": "China Telecom",
        "domain": "",
        "usageType": "Data Center",
        "lastReportedAt": "2024-01-15T10:30:00Z",
        "isWhitelisted": False,
    }
}


class TestCheckIpWithAbuseipdb(unittest.TestCase):
    """Tests for check_ip_with_abuseipdb function."""

    @patch("providers.ABUSEIPDB_API_KEY", "")
    def test_missing_api_key(self):
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("API key", result["message"])

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_timeout(self, mock_get, *args):
        mock_get.side_effect = requests.exceptions.Timeout("timed out")
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("timed out", result["message"])

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_too_many_redirects(self, mock_get, *args):
        """Other RequestException subclasses (e.g. TooManyRedirects) return unavailable."""
        mock_get.side_effect = requests.exceptions.TooManyRedirects("Redirect loop")
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("failed", result["message"])

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_connection_error(self, mock_get, *args):
        """ConnectionError (server unreachable) returns unavailable."""
        mock_get.side_effect = requests.exceptions.ConnectionError("Connection refused")
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("connect", result["message"])

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_http_401_unauthorized(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 401
        mock_get.return_value = mock_response
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("invalid", result["message"])

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_http_422_validation_error(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 422
        mock_response.json.return_value = {
            "errors": [{"detail": "Invalid IP address format."}]
        }
        mock_get.return_value = mock_response
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("Invalid IP address format", result["message"])

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_http_429_rate_limit(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 429
        mock_get.return_value = mock_response
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("rate limit", result["message"])

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_http_500_server_error(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 500
        mock_get.return_value = mock_response
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("server error", result["message"])

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_invalid_json_response(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 200
        mock_response.json.side_effect = ValueError("No JSON")
        mock_get.return_value = mock_response
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("unreadable", result["message"])

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_success_clean_ip(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = SAMPLE_SUCCESS_RESPONSE
        mock_get.return_value = mock_response
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["ip_address"], "8.8.8.8")
        self.assertEqual(result["abuse_confidence_score"], 0)
        self.assertEqual(result["total_reports"], 0)
        self.assertEqual(result["num_distinct_users"], 0)
        self.assertEqual(result["country_code"], "US")
        self.assertEqual(result["country_name"], "United States")
        self.assertEqual(result["isp"], "Google LLC")
        self.assertEqual(result["domain"], "dns.google")
        self.assertEqual(result["usage_type"], "ISP")

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_success_malicious_ip(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = SAMPLE_MALICIOUS_RESPONSE
        mock_get.return_value = mock_response
        result = check_ip_with_abuseipdb("192.168.1.1")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["abuse_confidence_score"], 85)
        self.assertEqual(result["total_reports"], 50)
        self.assertEqual(result["num_distinct_users"], 3)
        self.assertEqual(result["country_code"], "CN")

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_score_0_with_reports_returned(self, mock_get, *args):
        """Score 0 with reports: both values must be preserved in the result."""
        response_data = {
            "data": {
                "ipAddress": "8.8.8.8",
                "abuseConfidenceScore": 0,
                "totalReports": 5,
                "numDistinctUsers": 2,
                "countryCode": "US",
                "countryName": "United States",
                "isp": "Google LLC",
                "domain": "",
                "usageType": "ISP",
                "lastReportedAt": None,
                "isWhitelisted": False,
            }
        }
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = response_data
        mock_get.return_value = mock_response
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["abuse_confidence_score"], 0)
        self.assertEqual(result["total_reports"], 5)

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_api_key_not_in_result(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 401
        mock_get.return_value = mock_response
        result = check_ip_with_abuseipdb("8.8.8.8")
        result_str = str(result)
        self.assertNotIn("fake-key", result_str)
        self.assertNotIn("ABUSE", result_str)


SAMPLE_VT_SUCCESS = {
    "data": {
        "id": "8.8.8.8",
        "attributes": {
            "country": "US",
            "as_owner": "GOOGLE",
            "network": "8.8.8.0/24",
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "harmless": 50,
                "undetected": 10,
                "timeout": 0,
            },
            "last_analysis_date": 1704067200,
        }
    }
}

SAMPLE_VT_MALICIOUS = {
    "data": {
        "id": "1.2.3.4",
        "attributes": {
            "country": "CN",
            "as_owner": "China Telecom",
            "network": "1.2.3.0/24",
            "last_analysis_stats": {
                "malicious": 15,
                "suspicious": 3,
                "harmless": 2,
                "undetected": 30,
                "timeout": 1,
            },
            "last_analysis_date": 1704067200,
        }
    }
}


class TestCheckIpWithVirustotal(unittest.TestCase):
    """Tests for check_ip_with_virustotal function."""

    @patch("providers.VIRUSTOTAL_API_KEY", "")
    def test_missing_api_key(self):
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("API key", result["message"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_timeout(self, mock_get, *args):
        mock_get.side_effect = requests.exceptions.Timeout("timed out")
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("timed out", result["message"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_connection_error(self, mock_get, *args):
        mock_get.side_effect = requests.exceptions.ConnectionError("Connection refused")
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("connect", result["message"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_too_many_redirects(self, mock_get, *args):
        """TooManyRedirects (other RequestException subclass) returns unavailable."""
        mock_get.side_effect = requests.exceptions.TooManyRedirects("Redirect loop")
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("failed", result["message"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_http_401_unauthorized(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 401
        mock_get.return_value = mock_response
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("invalid", result["message"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_http_404_no_data(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 404
        mock_response.json.return_value = {"error": {"code": "NotFound", "message": "IP not found"}}
        mock_get.return_value = mock_response
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "no_data")
        self.assertIn("No VirusTotal data", result["message"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_http_429_rate_limit(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 429
        mock_get.return_value = mock_response
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("rate limit", result["message"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_http_500_server_error(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 500
        mock_get.return_value = mock_response
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("server error", result["message"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_invalid_json_response(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 200
        mock_response.json.side_effect = ValueError("No JSON")
        mock_get.return_value = mock_response
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("unreadable", result["message"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_success_clean_ip(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = SAMPLE_VT_SUCCESS
        mock_get.return_value = mock_response
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["ip_address"], "8.8.8.8")
        self.assertEqual(result["country"], "US")
        self.assertEqual(result["as_owner"], "GOOGLE")
        self.assertEqual(result["malicious"], 0)
        self.assertEqual(result["suspicious"], 0)
        self.assertEqual(result["harmless"], 50)
        self.assertEqual(result["undetected"], 10)

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_success_malicious_ip(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = SAMPLE_VT_MALICIOUS
        mock_get.return_value = mock_response
        result = check_ip_with_virustotal("1.2.3.4")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["malicious"], 15)
        self.assertEqual(result["suspicious"], 3)
        self.assertEqual(result["country"], "CN")

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_api_key_not_in_result(self, mock_get, *args):
        mock_response = unittest.mock.Mock()
        mock_response.status_code = 401
        mock_get.return_value = mock_response
        result = check_ip_with_virustotal("8.8.8.8")
        result_str = str(result)
        self.assertNotIn("fake-key", result_str)
        self.assertNotIn("VIRUS", result_str)


class TestMissingProviderData(unittest.TestCase):
    """Missing data must not be reported as zero."""

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_abuseipdb_missing_score(self, mock_get):
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {"data": {}}
        result = check_ip_with_abuseipdb("8.8.8.8")
        self.assertEqual(result["status"], "unavailable")

    @patch("providers.requests.get")
    @patch("providers.ABUSEIPDB_API_KEY", "fake-key")
    def test_abuseipdb_requests_country_name(self, mock_get):
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = SAMPLE_SUCCESS_RESPONSE
        check_ip_with_abuseipdb("8.8.8.8")
        self.assertIn("verbose", mock_get.call_args.kwargs["params"])

    @patch("providers.requests.get")
    @patch("providers.VIRUSTOTAL_API_KEY", "fake-key")
    def test_virustotal_all_zero_counts(self, mock_get):
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {
            "data": {
                "attributes": {
                    "as_owner": "EXAMPLE",
                    "last_analysis_stats": {"malicious": 0, "harmless": 0},
                }
            }
        }
        result = check_ip_with_virustotal("8.8.8.8")
        self.assertEqual(result["status"], "no_data")
        self.assertEqual(result["as_owner"], "EXAMPLE")
        self.assertNotIn("malicious", result)


if __name__ == "__main__":
    unittest.main()