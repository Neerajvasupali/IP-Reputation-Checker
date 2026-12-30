"""Flask application for IP Reputation Checker."""

import csv
import io
from datetime import datetime, timezone

from flask import Flask, make_response, render_template, request, session

from validator import is_valid_public_ipv4
from providers import check_ip_with_abuseipdb, check_ip_with_virustotal


app = Flask(__name__)
app.secret_key = "change-this-in-production"


def protect_csv_field(value):
    """Prevent CSV formula injection by prefixing dangerous characters.

    Cells starting with =, +, -, @, tab or carriage return are prefixed
    with a single quote so spreadsheets treat them as plain text.
    """
    if value is None:
        return ""
    s = str(value)
    if s.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + s
    return s


def results_to_csv_row(ip_address, lookup_date, abuseipdb, virustotal, comparison):
    """Build a single CSV row from result data."""
    return {
        "IP Address": ip_address,
        "Lookup Date (UTC)": lookup_date,
        "Comparison Summary": protect_csv_field(comparison.get("summary", "") if comparison else ""),
        # AbuseIPDB
        "AbuseIPDB Status": abuseipdb.get("status", "") if abuseipdb else "",
        "AbuseIPDB Abuse Confidence Score": abuseipdb.get("abuse_confidence_score", "") if abuseipdb else "",
        "AbuseIPDB Total Reports": abuseipdb.get("total_reports", "") if abuseipdb else "",
        "AbuseIPDB Distinct Users": abuseipdb.get("num_distinct_users", "") if abuseipdb else "",
        "AbuseIPDB Country Code": abuseipdb.get("country_code", "") if abuseipdb else "",
        "AbuseIPDB Country Name": protect_csv_field(abuseipdb.get("country_name", "") if abuseipdb else ""),
        "AbuseIPDB ISP": protect_csv_field(abuseipdb.get("isp", "") if abuseipdb else ""),
        "AbuseIPDB Last Reported At": abuseipdb.get("last_reported_at", "") if abuseipdb else "",
        "AbuseIPDB Domain": protect_csv_field(abuseipdb.get("domain", "") if abuseipdb else ""),
        "AbuseIPDB Usage Type": protect_csv_field(abuseipdb.get("usage_type", "") if abuseipdb else ""),
        "AbuseIPDB Is Whitelisted": abuseipdb.get("is_whitelisted", "") if abuseipdb else "",
        # VirusTotal
        "VirusTotal Status": virustotal.get("status", "") if virustotal else "",
        "VirusTotal Malicious": virustotal.get("malicious", "") if virustotal else "",
        "VirusTotal Suspicious": virustotal.get("suspicious", "") if virustotal else "",
        "VirusTotal Harmless": virustotal.get("harmless", "") if virustotal else "",
        "VirusTotal Undetected": virustotal.get("undetected", "") if virustotal else "",
        "VirusTotal Country": protect_csv_field(virustotal.get("country", "") if virustotal else ""),
        "VirusTotal Network Owner": protect_csv_field(virustotal.get("as_owner", "") if virustotal else ""),
        "VirusTotal Network": protect_csv_field(virustotal.get("network", "") if virustotal else ""),
    }


def compare_results(abuseipdb_result, virustotal_result):
    """Compare AbuseIPDB and VirusTotal results and return a summary.

    Returns a dict with 'summary' and 'abuse_warning' and 'vt_warning' booleans.
    """
    abuse_warning = False
    vt_warning = False

    if abuseipdb_result.get("status") == "ok":
        if abuseipdb_result.get("abuse_confidence_score", 0) > 0:
            abuse_warning = True

    if virustotal_result.get("status") == "ok":
        mal = virustotal_result.get("malicious", 0)
        susp = virustotal_result.get("suspicious", 0)
        if mal > 0 or susp > 0:
            vt_warning = True

    both_have_warning = abuse_warning and vt_warning
    only_one_has_warning = (abuse_warning and not vt_warning) or (not abuse_warning and vt_warning)
    neither_has_warning = not abuse_warning and not vt_warning
    both_unavailable = (
        abuseipdb_result.get("status") == "unavailable" and
        virustotal_result.get("status") in ("unavailable", "no_data")
    )
    abuse_no_data = abuseipdb_result.get("status") == "unavailable"
    vt_no_data = virustotal_result.get("status") in ("unavailable", "no_data")

    if both_have_warning:
        summary = "Both providers report warning signs for this IP address."
    elif both_unavailable:
        summary = "No reputation results are available from either provider. Try again later."
    elif only_one_has_warning:
        if abuse_warning:
            summary = (
                "AbuseIPDB reports a positive abuse confidence score, "
                "but VirusTotal shows no malicious or suspicious detections. "
                "The providers may have different data or use different detection methods."
            )
        else:
            summary = (
                "VirusTotal reports malicious or suspicious detections, "
                "but AbuseIPDB shows no abuse reports. "
                "The providers may have different data or use different detection methods."
            )
    elif neither_has_warning:
        summary = "No warning signs were found by either provider. This does not mean the IP is safe."
    elif abuse_no_data and not vt_no_data:
        summary = "Results cannot be compared. Showing VirusTotal data only."
        if virustotal_result.get("status") == "ok" and not vt_warning:
            summary += " No warning signs found. This does not mean the IP is safe."
    elif vt_no_data and not abuse_no_data:
        summary = "Results cannot be compared. Showing AbuseIPDB data only."
        if abuseipdb_result.get("status") == "ok" and not abuse_warning:
            summary += " No abuse confidence score. This does not mean the IP is safe."
    else:
        summary = "Results cannot be fully compared. Showing available data."

    return {
        "summary": summary,
        "abuse_warning": abuse_warning,
        "vt_warning": vt_warning,
    }


@app.route("/", methods=["GET", "POST"])
def index():
    """Show the main page with the IP check form."""
    error = None
    abuseipdb_result = None
    virustotal_result = None
    comparison = None

    if request.method == "POST":
        ip_input = request.form.get("ip", "")
        is_valid, cleaned_ip, error = is_valid_public_ipv4(ip_input)

        if is_valid:
            abuseipdb_result = check_ip_with_abuseipdb(cleaned_ip)
            virustotal_result = check_ip_with_virustotal(cleaned_ip)
            comparison = compare_results(abuseipdb_result, virustotal_result)
            comparison["input_ip"] = cleaned_ip

            # Store results in session for CSV download (no additional API calls)
            session["last_ip"] = cleaned_ip
            session["last_abuseipdb"] = abuseipdb_result
            session["last_virustotal"] = virustotal_result
            session["last_comparison"] = comparison
            session["last_lookup_date"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return render_template(
        "index.html",
        error=error,
        abuseipdb=abuseipdb_result,
        virustotal=virustotal_result,
        comparison=comparison,
        has_results=(comparison is not None),
    )


@app.route("/download")
def download():
    """Generate and return a CSV file of the last IP reputation check.

    Reuses results stored in the session without making additional API calls.
    Returns an error if no results are available.
    """
    ip_address = session.get("last_ip")
    abuseipdb = session.get("last_abuseipdb")
    virustotal = session.get("last_virustotal")
    comparison = session.get("last_comparison")
    lookup_date = session.get("last_lookup_date", "")

    if not ip_address:
        return "No results available to download.", 400

    fieldnames = [
        "IP Address",
        "Lookup Date (UTC)",
        "Comparison Summary",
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
        "VirusTotal Status",
        "VirusTotal Malicious",
        "VirusTotal Suspicious",
        "VirusTotal Harmless",
        "VirusTotal Undetected",
        "VirusTotal Country",
        "VirusTotal Network Owner",
        "VirusTotal Network",
    ]

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()

    row = results_to_csv_row(
        ip_address,
        lookup_date,
        abuseipdb,
        virustotal,
        comparison,
    )
    writer.writerow(row)

    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    safe_ip = ip_address.replace(".", "-")
    response.headers["Content-Disposition"] = f"attachment; filename=ip-report-{safe_ip}.csv"
    return response


if __name__ == "__main__":
    app.run(debug=False)