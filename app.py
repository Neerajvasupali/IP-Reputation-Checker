"""
Flask application for the IP Reputation Checker.

This is the web entry point.  It sets up the Flask app, handles the two routes
(index page and CSV download), reads environment variables for API keys, and
passes everything to the HTML template.

app.py is deliberately thin: it validates input, calls the two provider
functions, asks comparison.py for a plain-language summary, and renders the
template.  All the interesting logic lives in the other modules.
"""

import secrets
from datetime import datetime, timezone

from flask import Flask, make_response, render_template, request, session

from validator import is_valid_public_ipv4
from providers import check_ip_with_abuseipdb, check_ip_with_virustotal
from comparison import compare_results
from report import build_csv


app = Flask(__name__)
app.secret_key = secrets.token_hex(32)


# --- Template helpers (used by index.html via the | filter) -------------

@app.template_filter("readable_date")
def readable_date(value):
    """
    Format a provider date into a human-readable UTC string.

    AbuseIPDB sends ISO text (e.g. "2024-01-15T10:30:00Z"); VirusTotal sends
    a Unix timestamp (seconds since 1970-01-01 UTC).  This function handles
    both so the template never needs to know which format arrived.
    """
    if isinstance(value, int):
        moment = datetime.fromtimestamp(value, timezone.utc)
    else:
        moment = datetime.fromisoformat(value).astimezone(timezone.utc)
    return moment.strftime("%d %b %Y, %H:%M UTC")


def build_overview(abuseipdb_result, virustotal_result):
    """
    Build the short "IP overview" section shown below the search bar.

    Prefers AbuseIPDB data (country name, ISP) because it is more detailed.
    Falls back to VirusTotal fields only when AbuseIPDB is unavailable.
    """
    # Try AbuseIPDB country first; fall back to VirusTotal country code.
    country = virustotal_result.get("country")
    if abuseipdb_result.get("country_name"):
        country = f"{abuseipdb_result['country_name']} ({abuseipdb_result['country_code']})"
    elif abuseipdb_result.get("country_code"):
        country = abuseipdb_result["country_code"]

    # AbuseIPDB calls it "ISP"; VirusTotal calls it "Network owner".
    if abuseipdb_result.get("isp"):
        owner_label, owner = "ISP", abuseipdb_result["isp"]
    else:
        owner_label, owner = "Network owner", virustotal_result.get("as_owner")

    return {"country": country, "owner_label": owner_label, "owner": owner}


@app.route("/", methods=["GET", "POST"])
def index():
    """
    Show the main page with the IP check form.

    GET: Displays the empty form.  POST: validates the IP, calls both
    providers, stores results in the session for the download route,
    and renders the results template.
    """
    error = None
    abuseipdb_result = None
    virustotal_result = None
    comparison = None
    overview = None
    lookup_date = None
    ip_input = ""

    if request.method == "POST":
        ip_input = request.form.get("ip", "")
        # Validate and defang the user-supplied IP string.
        is_valid, cleaned_ip, error = is_valid_public_ipv4(ip_input)

        if is_valid:
            # Call both providers.  One failure does not block the other.
            abuseipdb_result = check_ip_with_abuseipdb(cleaned_ip)
            virustotal_result = check_ip_with_virustotal(cleaned_ip)

            # Ask comparison.py for a plain-language summary of both results.
            comparison = compare_results(abuseipdb_result, virustotal_result)
            comparison["input_ip"] = cleaned_ip

            # Build the short "IP overview" strip shown below the search bar.
            overview = build_overview(abuseipdb_result, virustotal_result)

            # Record the time in UTC for the CSV file and the page display.
            lookup_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

            # Store everything in the Flask session so /download can build
            # a CSV without making new API calls.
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
    """
    Generate and return a CSV file of the most recent IP reputation check.

    The CSV is built from data stored in the Flask session by the index route.
    No additional API calls are made here.  If no lookup has been performed
    yet the route returns a 400 error so the browser does not download a
    blank file.
    """
    ip_address = session.get("last_ip")
    abuseipdb = session.get("last_abuseipdb")
    virustotal = session.get("last_virustotal")
    comparison = session.get("last_comparison")
    lookup_date = session.get("last_lookup_date", "")

    if not ip_address:
        return "No results available to download.", 400

    # build_csv from report.py returns the full CSV text (header + one row).
    csv_text = build_csv(ip_address, lookup_date, abuseipdb, virustotal, comparison)

    response = make_response(csv_text)
    # Tell the browser to treat this as a downloadable file, not as HTML.
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    safe_ip = ip_address.replace(".", "-")
    response.headers["Content-Disposition"] = f"attachment; filename=ip-report-{safe_ip}.csv"
    return response


if __name__ == "__main__":
    app.run(debug=False)