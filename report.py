"""
CSV report generation for IP reputation check results.

build_csv() and _csv_columns() are the only public functions.  They live here
so the CSV format can be reviewed and updated without touching the web
application code.

CSV column names are written once in _csv_columns() and used both for the
header row and when building each data row.  This keeps the column order
consistent.
"""

import csv
import io

# All columns in the order they appear in the CSV file.  Written once here so
# that results_to_csv_row() and the /download route in app.py both use the
# same list and cannot drift apart.
_CSV_COLUMNS = [
    "IP Address",
    "Lookup Date (UTC)",
    "Comparison Summary",
    # AbuseIPDB fields
    "AbuseIPDB Status",
    "AbuseIPDB Abuse Confidence Score",
    "AbuseIPDB Total Reports",
    "AbuseIPDB Distinct Users",
    "AbuseIPDB Country Code",
    "AbuseIPDB Country Name",
    "AbuseIPDB ISP",
    "AbuseIPDB Last Reported At",
    "AbuseIPDB Domain",
    "AbuseIPDB Usage Type",
    "AbuseIPDB Is Whitelisted",
    # VirusTotal fields
    "VirusTotal Status",
    "VirusTotal Malicious",
    "VirusTotal Suspicious",
    "VirusTotal Harmless",
    "VirusTotal Undetected",
    "VirusTotal Country",
    "VirusTotal Network Owner",
    "VirusTotal Network",
]


def protect_csv_field(value):
    """
    Prevent CSV formula injection by prefixing dangerous leading characters.

    When a spreadsheet cell starts with =, +, -, @ (or their full-width
    Unicode equivalents), or with a tab, carriage-return or line-feed
    character, Excel and Google Sheets will interpret the cell as a
    formula or command.  Prepending a single quote (') forces the cell to
    be treated as plain text.  This is the protection recommended by OWASP:
    https://owasp.org/www-community/attacks/CSV_Injection

    Args:
        value: The cell value (will be converted to str; None becomes "").
    Returns:
        The safe string, either unchanged or prefixed with "'".
    """
    if value is None:
        return ""
    s = str(value)
    # A leading apostrophe hides the formula trigger from the spreadsheet.
    if s.startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠", "\t", "\r", "\n")):
        return "'" + s
    return s


def results_to_csv_row(ip_address, lookup_date, abuseipdb, virustotal, comparison):
    """
    Build a single CSV data row from the result dictionaries.

    Args:
        ip_address:   string - the IP that was checked.
        lookup_date:   string - UTC timestamp of the lookup.
        abuseipdb:     dict or None - AbuseIPDB result from providers.py.
        virustotal:    dict or None - VirusTotal result from providers.py.
        comparison:    dict or None - result from comparison.py.

    Returns:
        A dictionary mapping column names to safe cell values.
    """
    return {
        "IP Address": ip_address,
        "Lookup Date (UTC)": lookup_date,
        # Text fields that could contain formula characters are protected.
        "Comparison Summary": protect_csv_field(
            comparison.get("summary", "") if comparison else ""
        ),
        # --- AbuseIPDB ---
        "AbuseIPDB Status": abuseipdb.get("status", "") if abuseipdb else "",
        "AbuseIPDB Abuse Confidence Score": abuseipdb.get(
            "abuse_confidence_score", ""
        ) if abuseipdb else "",
        "AbuseIPDB Total Reports": abuseipdb.get(
            "total_reports", ""
        ) if abuseipdb else "",
        "AbuseIPDB Distinct Users": abuseipdb.get(
            "num_distinct_users", ""
        ) if abuseipdb else "",
        "AbuseIPDB Country Code": abuseipdb.get(
            "country_code", ""
        ) if abuseipdb else "",
        # Text fields that could start with formula characters.
        "AbuseIPDB Country Name": protect_csv_field(
            abuseipdb.get("country_name", "") if abuseipdb else ""
        ),
        "AbuseIPDB ISP": protect_csv_field(
            abuseipdb.get("isp", "") if abuseipdb else ""
        ),
        "AbuseIPDB Last Reported At": abuseipdb.get(
            "last_reported_at", ""
        ) if abuseipdb else "",
        "AbuseIPDB Domain": protect_csv_field(
            abuseipdb.get("domain", "") if abuseipdb else ""
        ),
        "AbuseIPDB Usage Type": protect_csv_field(
            abuseipdb.get("usage_type", "") if abuseipdb else ""
        ),
        "AbuseIPDB Is Whitelisted": abuseipdb.get(
            "is_whitelisted", ""
        ) if abuseipdb else "",
        # --- VirusTotal ---
        "VirusTotal Status": virustotal.get("status", "") if virustotal else "",
        "VirusTotal Malicious": virustotal.get("malicious", "") if virustotal else "",
        "VirusTotal Suspicious": virustotal.get("suspicious", "") if virustotal else "",
        "VirusTotal Harmless": virustotal.get("harmless", "") if virustotal else "",
        "VirusTotal Undetected": virustotal.get("undetected", "") if virustotal else "",
        "VirusTotal Country": protect_csv_field(
            virustotal.get("country", "") if virustotal else ""
        ),
        "VirusTotal Network Owner": protect_csv_field(
            virustotal.get("as_owner", "") if virustotal else ""
        ),
        "VirusTotal Network": protect_csv_field(
            virustotal.get("network", "") if virustotal else ""
        ),
    }


def build_csv(ip_address, lookup_date, abuseipdb, virustotal, comparison):
    """
    Build a complete CSV file (header + one data row) from the result data.

    Uses io.StringIO so no temporary file is needed.  The caller sets the
    Content-Type and Content-Disposition headers in the Flask response.

    Args:
        Same as results_to_csv_row().

    Returns:
        A string containing the full CSV text.
    """
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=_CSV_COLUMNS)
    writer.writeheader()
    row = results_to_csv_row(ip_address, lookup_date, abuseipdb, virustotal, comparison)
    writer.writerow(row)
    return output.getvalue()