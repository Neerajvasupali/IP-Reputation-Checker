"""Tests for the Flask application.

Every test replaces real network calls with unittest.mock so no live API
requests are made.  This is called mocking: we replace check_ip_with_abuseipdb
and check_ip_with_virustotal with functions that return stored data instead
of going over the network.  The app still processes the results normally.
"""

import csv
import io
import unittest
from unittest.mock import patch

from app import (
    app,
    build_overview,
    readable_date,
)
from comparison import compare_results
from report import protect_csv_field, results_to_csv_row


# check_ip_with_virustotal always returns every count when the status is ok.
VT_COUNTS = {"harmless": 0, "undetected": 0, "timeout": 0}


class TestProtectCsvField(unittest.TestCase):
    """Tests for CSV formula injection protection."""

    def test_normal_value(self):
        self.assertEqual(protect_csv_field("Google LLC"), "Google LLC")

    def test_formula_prefix_equals(self):
        self.assertEqual(protect_csv_field("=HYPERLINK(...)"), "'=HYPERLINK(...)")

    def test_formula_prefix_plus(self):
        self.assertEqual(protect_csv_field("+cmd"), "'+cmd")

    def test_formula_prefix_minus(self):
        self.assertEqual(protect_csv_field("-1"), "'-1")

    def test_formula_prefix_at(self):
        self.assertEqual(protect_csv_field("@SUM(A1:A10)"), "'@SUM(A1:A10)")

    def test_formula_prefix_tab(self):
        self.assertEqual(protect_csv_field("\tcell"), "'\tcell")

    def test_formula_prefix_carriage_return(self):
        self.assertEqual(protect_csv_field("\rcell"), "'\rcell")

    def test_formula_prefix_line_feed_and_full_width(self):
        for value in ("\ncell", "＝1+1", "＋1", "－1", "＠SUM"):
            self.assertEqual(protect_csv_field(value), "'" + value)

    def test_none_value(self):
        self.assertEqual(protect_csv_field(None), "")

    def test_integer_zero(self):
        self.assertEqual(protect_csv_field(0), "0")

    def test_integer_positive(self):
        self.assertEqual(protect_csv_field(50), "50")

    def test_comma_in_value(self):
        self.assertEqual(protect_csv_field("San Francisco, CA"), "San Francisco, CA")


class TestResultsToCsvRow(unittest.TestCase):
    """Tests for CSV row generation."""

    def test_complete_data(self):
        abuse = {
            "status": "ok",
            "abuse_confidence_score": 50,
            "total_reports": 10,
            "num_distinct_users": 3,
            "country_code": "US",
            "country_name": "United States",
            "isp": "Google LLC",
            "last_reported_at": "2024-01-15T10:30:00Z",
            "domain": "dns.google",
            "usage_type": "ISP",
            "is_whitelisted": False,
        }
        vt = {
            "status": "ok",
            "malicious": 5,
            "suspicious": 2,
            "harmless": 50,
            "undetected": 10,
            "country": "US",
            "as_owner": "GOOGLE",
            "network": "8.8.8.0/24",
        }
        comp = {"summary": "Both providers report warning signs."}
        row = results_to_csv_row("8.8.8.8", "2024-01-15 12:00:00 UTC", abuse, vt, comp)
        self.assertEqual(row["IP Address"], "8.8.8.8")
        self.assertEqual(row["Lookup Date (UTC)"], "2024-01-15 12:00:00 UTC")
        self.assertEqual(row["AbuseIPDB Abuse Confidence Score"], 50)
        self.assertEqual(row["AbuseIPDB Total Reports"], 10)
        self.assertEqual(row["VirusTotal Malicious"], 5)
        self.assertEqual(row["VirusTotal Suspicious"], 2)
        self.assertEqual(row["VirusTotal Country"], "US")

    def test_missing_provider(self):
        abuse = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0}
        row = results_to_csv_row("8.8.8.8", "2024-01-15 12:00:00 UTC", abuse, None, None)
        self.assertEqual(row["IP Address"], "8.8.8.8")
        self.assertEqual(row["VirusTotal Malicious"], "")
        self.assertEqual(row["VirusTotal Suspicious"], "")
        self.assertEqual(row["AbuseIPDB Status"], "ok")

    def test_zero_values_preserved(self):
        abuse = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0, "num_distinct_users": 0}
        vt = {"status": "ok", "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0}
        row = results_to_csv_row("8.8.8.8", "", abuse, vt, None)
        self.assertEqual(row["AbuseIPDB Total Reports"], 0)
        self.assertEqual(row["VirusTotal Malicious"], 0)
        self.assertEqual(row["VirusTotal Suspicious"], 0)

    def test_special_characters_protected(self):
        abuse = {"status": "ok", "abuse_confidence_score": 0, "country_name": "=HYPERLINK(\"http://evil.com\")"}
        vt = {"status": "ok", "malicious": 0, "suspicious": 0}
        row = results_to_csv_row("8.8.8.8", "", abuse, vt, None)
        self.assertTrue(row["AbuseIPDB Country Name"].startswith("'"))


class TestAppRoutes(unittest.TestCase):
    """Tests for the Flask app routes."""

    def setUp(self):
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = "test-secret"
        self.client = app.test_client()

    def test_page_loads_get(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"IP Reputation Checker", response.data)

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_valid_ip_shows_results(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0}
        mock_vt.return_value = {**VT_COUNTS, "status": "ok", "malicious": 0, "suspicious": 0}
        response = self.client.post("/", data={"ip": "8.8.8.8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"AbuseIPDB", response.data)
        self.assertIn(b"VirusTotal", response.data)

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_valid_defanged_ip_shows_results(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0}
        mock_vt.return_value = {**VT_COUNTS, "status": "ok", "malicious": 0, "suspicious": 0}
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

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_download_button_present_after_results(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0}
        mock_vt.return_value = {**VT_COUNTS, "status": "ok", "malicious": 0, "suspicious": 0}
        response = self.client.post("/", data={"ip": "8.8.8.8"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Download CSV", response.data)

    def test_download_without_results_returns_400(self):
        response = self.client.get("/download")
        self.assertEqual(response.status_code, 400)

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_download_returns_csv(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {
            "status": "ok",
            "abuse_confidence_score": 50,
            "total_reports": 10,
            "num_distinct_users": 3,
            "country_code": "US",
            "country_name": "United States",
            "isp": "Google",
            "last_reported_at": None,
            "domain": "",
            "usage_type": "ISP",
            "is_whitelisted": False,
        }
        mock_vt.return_value = {
            **VT_COUNTS,
            "status": "ok",
            "malicious": 5,
            "suspicious": 2,
            "harmless": 50,
            "undetected": 10,
            "country": "US",
            "as_owner": "GOOGLE",
            "network": "8.8.8.0/24",
        }
        self.client.post("/", data={"ip": "8.8.8.8"})
        response = self.client.get("/download")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response.content_type)
        self.assertIn("attachment", response.headers.get("Content-Disposition"))
        self.assertIn("ip-report-8-8-8-8.csv", response.headers.get("Content-Disposition"))

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_download_csv_contains_correct_headers(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0, "num_distinct_users": 0, "country_code": "US", "country_name": "United States", "isp": "Google", "last_reported_at": None, "domain": "", "usage_type": "ISP", "is_whitelisted": False}
        mock_vt.return_value = {**VT_COUNTS, "status": "ok", "malicious": 0, "suspicious": 0, "harmless": 50, "undetected": 10, "country": "US", "as_owner": "GOOGLE", "network": "8.8.8.0/24"}
        self.client.post("/", data={"ip": "8.8.8.8"})
        response = self.client.get("/download")
        lines = response.data.decode("utf-8").splitlines()
        reader = csv.DictReader(io.StringIO(response.data.decode("utf-8")))
        headers = reader.fieldnames
        self.assertIn("IP Address", headers)
        self.assertIn("Lookup Date (UTC)", headers)
        self.assertIn("Comparison Summary", headers)
        self.assertIn("AbuseIPDB Abuse Confidence Score", headers)
        self.assertIn("VirusTotal Malicious", headers)
        self.assertIn("VirusTotal Suspicious", headers)
        self.assertIn("VirusTotal Country", headers)
        self.assertIn("VirusTotal Network Owner", headers)

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_download_csv_zeros_preserved(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0, "num_distinct_users": 0, "country_code": "US", "country_name": "United States", "isp": "Google", "last_reported_at": None, "domain": "", "usage_type": "ISP", "is_whitelisted": False}
        mock_vt.return_value = {**VT_COUNTS, "status": "ok", "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "country": "US", "as_owner": "GOOGLE", "network": "8.8.8.0/24"}
        self.client.post("/", data={"ip": "8.8.8.8"})
        response = self.client.get("/download")
        reader = csv.DictReader(io.StringIO(response.data.decode("utf-8")))
        row = next(reader)
        self.assertEqual(row["AbuseIPDB Abuse Confidence Score"], "0")
        self.assertEqual(row["AbuseIPDB Total Reports"], "0")
        self.assertEqual(row["VirusTotal Malicious"], "0")
        self.assertEqual(row["VirusTotal Suspicious"], "0")

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_download_csv_partial_results(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0, "num_distinct_users": 0, "country_code": "US", "country_name": "United States", "isp": "Google", "last_reported_at": None, "domain": "", "usage_type": "ISP", "is_whitelisted": False}
        mock_vt.return_value = {"status": "unavailable", "message": "API key missing"}
        self.client.post("/", data={"ip": "8.8.8.8"})
        response = self.client.get("/download")
        self.assertEqual(response.status_code, 200)
        reader = csv.DictReader(io.StringIO(response.data.decode("utf-8")))
        row = next(reader)
        self.assertEqual(row["VirusTotal Malicious"], "")
        self.assertEqual(row["VirusTotal Suspicious"], "")
        self.assertEqual(row["VirusTotal Status"], "unavailable")

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_download_csv_injection_protection(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0, "num_distinct_users": 0, "country_code": "US", "country_name": "=HYPERLINK(\"http://evil.com\")", "isp": "+cmd", "last_reported_at": None, "domain": "", "usage_type": "ISP", "is_whitelisted": False}
        mock_vt.return_value = {**VT_COUNTS, "status": "ok", "malicious": 0, "suspicious": 0, "harmless": 50, "undetected": 10, "country": "US", "as_owner": "GOOGLE", "network": "8.8.8.0/24"}
        self.client.post("/", data={"ip": "8.8.8.8"})
        response = self.client.get("/download")
        data = response.data.decode("utf-8")
        # The cell value should be escaped with a leading single quote
        self.assertIn("'=HYPERLINK", data)
        self.assertIn("'+cmd", data)
        # The raw unescaped formula should not appear unescaped
        # We check that lines do NOT start with =HYPERLINK (cell-level check)
        lines = data.splitlines()
        for line in lines[1:]:  # skip header
            cells = next(csv.reader([line]))
            for cell in cells:
                self.assertFalse(cell.startswith("=HYPERLINK"))
                self.assertFalse(cell.startswith("+cmd"))
                self.assertFalse(cell.startswith("-"))

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_download_no_api_calls_on_download(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0, "num_distinct_users": 0, "country_code": "US", "country_name": "United States", "isp": "Google", "last_reported_at": None, "domain": "", "usage_type": "ISP", "is_whitelisted": False}
        mock_vt.return_value = {**VT_COUNTS, "status": "ok", "malicious": 0, "suspicious": 0, "harmless": 50, "undetected": 10, "country": "US", "as_owner": "GOOGLE", "network": "8.8.8.0/24"}
        self.client.post("/", data={"ip": "8.8.8.8"})
        mock_abuse.reset_mock()
        mock_vt.reset_mock()
        response = self.client.get("/download")
        self.assertEqual(response.status_code, 200)
        mock_abuse.assert_not_called()
        mock_vt.assert_not_called()

    @patch("app.check_ip_with_virustotal")
    @patch("app.check_ip_with_abuseipdb")
    def test_download_no_api_keys_in_output(self, mock_abuse, mock_vt):
        mock_abuse.return_value = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0, "num_distinct_users": 0, "country_code": "US", "country_name": "United States", "isp": "Google", "last_reported_at": None, "domain": "", "usage_type": "ISP", "is_whitelisted": False}
        mock_vt.return_value = {**VT_COUNTS, "status": "ok", "malicious": 0, "suspicious": 0, "harmless": 50, "undetected": 10, "country": "US", "as_owner": "GOOGLE", "network": "8.8.8.0/24"}
        self.client.post("/", data={"ip": "8.8.8.8"})
        response = self.client.get("/download")
        data = response.data.decode("utf-8")
        self.assertNotIn("ABUSE", data)
        self.assertNotIn("VIRUS", data)
        self.assertNotIn("fake-key", data)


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

    def test_warning_with_other_provider_unavailable(self):
        abuse = {"status": "ok", "abuse_confidence_score": 50}
        vt = {"status": "unavailable", "message": "API key missing"}
        result = compare_results(abuse, vt)
        self.assertEqual(result["level"], "warning")
        self.assertIn("VirusTotal returned no data", result["summary"])
        self.assertNotIn("no malicious", result["summary"])

    def test_no_warning_with_other_provider_unavailable(self):
        abuse = {"status": "unavailable", "message": "API key missing"}
        vt = {"status": "ok", "malicious": 0, "suspicious": 0}
        result = compare_results(abuse, vt)
        self.assertEqual(result["level"], "incomplete")
        self.assertIn("AbuseIPDB returned no data", result["summary"])
        self.assertIn("does not mean the IP is safe", result["summary"])
        self.assertNotIn("either provider", result["summary"])

    def test_virustotal_no_data_is_not_compared(self):
        abuse = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 0}
        vt = {"status": "no_data", "message": "No data"}
        result = compare_results(abuse, vt)
        self.assertEqual(result["level"], "incomplete")

    def test_score_0_with_reports_not_a_warning(self):
        """A score of 0 means no confident determination -- reports alone do NOT warn."""
        abuse = {"status": "ok", "abuse_confidence_score": 0, "total_reports": 2}
        vt = {"status": "ok", "malicious": 0, "suspicious": 0}
        result = compare_results(abuse, vt)
        self.assertFalse(result["abuse_warning"])
        self.assertEqual(result["level"], "neutral")
        # The summary must not say "no reports" or imply the IP is clean.
        self.assertNotIn("reports", result["summary"].lower())

    def test_score_above_0_is_a_warning(self):
        """AbuseIPDB score > 0 always triggers a warning, regardless of report count."""
        abuse = {"status": "ok", "abuse_confidence_score": 25, "total_reports": 2}
        vt = {"status": "ok", "malicious": 0, "suspicious": 0}
        result = compare_results(abuse, vt)
        self.assertTrue(result["abuse_warning"])
        self.assertEqual(result["level"], "warning")

    def test_no_combined_score(self):
        abuse = {"status": "ok", "abuse_confidence_score": 50}
        vt = {"status": "ok", "malicious": 5}
        result = compare_results(abuse, vt)
        self.assertIn("Both providers", result["summary"])
        self.assertNotIn("score", result["summary"].lower())


class TestDashboard(unittest.TestCase):
    """Tests for what the dashboard shows."""

    def setUp(self):
        self.client = app.test_client()

    def lookup(self, abuse, vt, ip="8.8.8.8"):
        with patch("app.check_ip_with_abuseipdb", return_value=abuse), \
                patch("app.check_ip_with_virustotal", return_value=vt):
            return self.client.post("/", data={"ip": ip}).get_data(as_text=True)

    def test_empty_page_has_no_results(self):
        page = self.client.get("/").get_data(as_text=True)
        self.assertNotIn("IP overview", page)
        self.assertNotIn("Download CSV", page)

    def test_invalid_input_stays_in_the_field(self):
        page = self.client.post("/", data={"ip": "999.1.1.1"}).get_data(as_text=True)
        self.assertIn('value="999.1.1.1"', page)
        self.assertIn('aria-invalid="true"', page)

    def test_input_is_escaped(self):
        page = self.client.post("/", data={"ip": '"><script>'}).get_data(as_text=True)
        self.assertNotIn('"><script>', page)

    def test_score_and_detections_are_shown(self):
        abuse = {"status": "ok", "abuse_confidence_score": 80, "total_reports": 12}
        vt = {**VT_COUNTS, "status": "ok", "malicious": 3, "suspicious": 1,
              "harmless": 6, "last_analysis_date": 86400}
        page = self.lookup(abuse, vt)
        self.assertIn('aria-valuenow="80"', page)
        self.assertIn("of 10 engines", page)
        self.assertIn("02 Jan 1970, 00:00 UTC", page)

    def test_unavailable_provider_shows_no_numbers(self):
        abuse = {"status": "unavailable", "message": "AbuseIPDB request timed out."}
        vt = {"status": "unavailable", "message": "VirusTotal request timed out."}
        page = self.lookup(abuse, vt)
        self.assertIn("No data from AbuseIPDB", page)
        self.assertIn("No data from VirusTotal", page)
        self.assertNotIn("Abuse confidence score", page)
        self.assertNotIn("engines", page.split('class="provider-grid"')[-1])

    def test_no_data_keeps_network_details(self):
        abuse = {"status": "unavailable", "message": "Missing"}
        vt = {"status": "no_data", "message": "No analysis", "as_owner": "EXAMPLE-AS"}
        page = self.lookup(abuse, vt)
        self.assertIn("No analysis results", page)
        self.assertIn("EXAMPLE-AS", page)

    def test_github_link_and_local_assets(self):
        page = self.client.get("/").get_data(as_text=True)
        self.assertIn("https://github.com/Neerajvasupali/IP-Reputation-Checker", page)
        for name in ("style.css", "script.js", "favicon.svg", "inter.woff2"):
            with self.client.get(f"/static/{name}") as response:
                self.assertEqual(response.status_code, 200, name)


class TestViewHelpers(unittest.TestCase):
    """Tests for the values prepared for the template."""

    def test_readable_date_converts_to_utc(self):
        self.assertEqual(
            readable_date("2026-12-30T10:30:00+02:00"), "30 Dec 2026, 08:30 UTC"
        )

    def test_overview_prefers_abuseipdb(self):
        abuse = {"country_name": "United States", "country_code": "US", "isp": "Google LLC"}
        overview = build_overview(abuse, {"country": "DE", "as_owner": "OTHER"})
        self.assertEqual(overview["country"], "United States (US)")
        self.assertEqual(overview["owner_label"], "ISP")
        self.assertEqual(overview["owner"], "Google LLC")

    def test_overview_falls_back_to_virustotal(self):
        overview = build_overview({}, {"country": "US", "as_owner": "GOOGLE"})
        self.assertEqual(overview["country"], "US")
        self.assertEqual(overview["owner_label"], "Network owner")
        self.assertEqual(overview["owner"], "GOOGLE")


if __name__ == "__main__":
    unittest.main()