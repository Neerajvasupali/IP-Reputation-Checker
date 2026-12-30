"""Flask application for IP Reputation Checker."""

from flask import Flask, render_template, request

from validator import is_valid_public_ipv4
from providers import check_ip_with_abuseipdb, check_ip_with_virustotal


app = Flask(__name__)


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

    return render_template(
        "index.html",
        error=error,
        abuseipdb=abuseipdb_result,
        virustotal=virustotal_result,
        comparison=comparison,
    )


if __name__ == "__main__":
    app.run(debug=False)