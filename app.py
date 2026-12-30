"""Flask application for IP Reputation Checker."""

import csv
import io
import secrets
from datetime import datetime, timezone

from flask import Flask, make_response, render_template, request, session

from validator import is_valid_public_ipv4
from providers import check_ip_with_abuseipdb, check_ip_with_virustotal


app = Flask(__name__)
app.secret_key = secrets.token_hex(32)


@app.template_filter("readable_date")
def readable_date(value):
    """Format a provider date: ISO text (AbuseIPDB) or Unix time (VirusTotal)."""
    if isinstance(value, int):
        moment = datetime.fromtimestamp(value, timezone.utc)
    else:
        moment = datetime.fromisoformat(value).astimezone(timezone.utc)
    return moment.strftime("%d %b %Y, %H:%M UTC")


def build_overview(abuseipdb_result, virustotal_result):
    """Pick the country and network owner, preferring AbuseIPDB."""
    country = virustotal_result.get("country")
    if abuseipdb_result.get("country_name"):
        country = f"{abuseipdb_result['country_name']} ({abuseipdb_result['country_code']})"
    elif abuseipdb_result.get("country_code"):
        country = abuseipdb_result["country_code"]

    if abuseipdb_result.get("isp"):
        owner_label, owner = "ISP", abuseipdb_result["isp"]
    else:
        owner_label, owner = "Network owner", virustotal_result.get("as_owner")

    return {"country": country, "owner_label": owner_label, "owner": owner}


def protect_csv_field(value):
    """Prevent CSV formula injection by prefixing dangerous characters.

    Cells starting with =, +, -, @ (including full-width forms), tab, carriage
    return or line feed are prefixed with a single quote so spreadsheets treat
    them as plain text.
    """
    if value is None:
        return ""
    s = str(value)
    if s.startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠", "\t", "\r", "\n")):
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
    """Compare both provider results without combining them into one score.

    Returns a dict with 'level', 'title', 'summary', 'abuse_warning' and
    'vt_warning'.
    """
    abuse_ok = abuseipdb_result["status"] == "ok"
    vt_ok = virustotal_result["status"] == "ok"

    abuse_warning = abuse_ok and (
        abuseipdb_result.get("abuse_confidence_score", 0) > 0
        or abuseipdb_result.get("total_reports", 0) > 0
    )
    vt_warning = vt_ok and (
        virustotal_result.get("malicious", 0) > 0
        or virustotal_result.get("suspicious", 0) > 0
    )

    if not abuse_ok and not vt_ok:
        level = "unavailable"
        title = "No reputation result"
        summary = "Neither provider returned a reputation result. Try again later."
    elif not abuse_ok or not vt_ok:
        available = "AbuseIPDB" if abuse_ok else "VirusTotal"
        missing = "VirusTotal" if abuse_ok else "AbuseIPDB"
        summary = f"The results cannot be compared because {missing} returned no data."
        if abuse_warning or vt_warning:
            level = "warning"
            title = f"Warning signs from {available}"
        else:
            level = "incomplete"
            title = "Incomplete result"
            summary += (
                f" {available} shows no warning signs. "
                "This does not mean the IP is safe."
            )
    elif abuse_warning and vt_warning:
        level = "danger"
        title = "Warning signs from both providers"
        summary = "Both providers report warning signs for this IP address."
    elif abuse_warning or vt_warning:
        level = "warning"
        title = "The providers disagree"
        if abuse_warning:
            summary = (
                "AbuseIPDB has abuse reports, but VirusTotal shows no "
                "malicious or suspicious detections."
            )
        else:
            summary = (
                "VirusTotal shows malicious or suspicious detections, "
                "but AbuseIPDB has no abuse reports."
            )
        summary += (
            " AbuseIPDB relies on user reports and VirusTotal on security "
            "scanners, so they can differ."
        )
    else:
        level = "neutral"
        title = "No warning signs found"
        summary = (
            "No warning signs were found by either provider. "
            "This does not mean the IP is safe."
        )

    return {
        "level": level,
        "title": title,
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
    overview = None
    lookup_date = None
    ip_input = ""

    if request.method == "POST":
        ip_input = request.form.get("ip", "")
        is_valid, cleaned_ip, error = is_valid_public_ipv4(ip_input)

        if is_valid:
            abuseipdb_result = check_ip_with_abuseipdb(cleaned_ip)
            virustotal_result = check_ip_with_virustotal(cleaned_ip)
            comparison = compare_results(abuseipdb_result, virustotal_result)
            comparison["input_ip"] = cleaned_ip
            overview = build_overview(abuseipdb_result, virustotal_result)
            lookup_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

            # Store results in session for CSV download (no additional API calls)
            session["last_ip"] = cleaned_ip
            session["last_abuseipdb"] = abuseipdb_result
            session["last_virustotal"] = virustotal_result
            session["last_comparison"] = comparison
            session["last_lookup_date"] = lookup_date

    return render_template(
        "index.html",
        error=error,
        abuseipdb=abuseipdb_result,
        virustotal=virustotal_result,
        comparison=comparison,
        overview=overview,
        lookup_date=lookup_date,
        ip_input=ip_input,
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