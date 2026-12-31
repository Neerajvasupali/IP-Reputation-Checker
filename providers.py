"""
AbuseIPDB and VirusTotal API integration for IP reputation checking.

Each function in this module makes one HTTP request to a provider's REST API
and returns a plain Python dictionary.  No API keys are printed or logged.
The keys are read once from environment variables at module load time; if a
key is missing the function returns status "unavailable" immediately.

Timeouts are set to 10 seconds.  The request library raises its own
Timeout exception if that limit is reached, rather than waiting for the
underlying socket to close.
"""

import os

import requests


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# AbuseIPDB API endpoint for checking a single IPv4 address.
# Docs: https://docs.abuseipdb.com/api/v2-check-endpoint/
ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/check"

# Read the API key from the environment.  An empty value causes an early
# "unavailable" return so the network is never touched without credentials.
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")

# VirusTotal API endpoint for IP address reports.
# Docs: https://docs.virustotal.com/reference/ip-info
VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/ip_addresses"

VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")

# How long (seconds) each request waits before raising a Timeout exception.
# 10 seconds is long enough for a server to respond and short enough that a
# user will notice and not wait indefinitely.
TIMEOUT_SECONDS = 10


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def unavailable(message: str) -> dict:
    """
    Return a standardised 'unavailable' result dictionary.

    Every error return from both providers uses this shape so the calling
    code in app.py can always look for the same keys regardless of which
    provider failed.
    """
    return {"status": "unavailable", "message": message}


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------

def check_ip_with_abuseipdb(ip_address: str) -> dict:
    """
    Look up an IP address in AbuseIPDB and return the result.

    What it asks for:
        ip_address -- a plain dotted-decimal IPv4 string, already validated.

    What it returns:
        A dictionary with at minimum ``status`` (always present) and, when
        status is ``"ok"``, also:
            ip_address, abuse_confidence_score, total_reports,
            num_distinct_users, country_code, country_name, isp, domain,
            usage_type, last_reported_at, is_whitelisted.

        When status is ``"unavailable"`` the dictionary contains only
        ``status`` and ``message``.

    Why it exists:
        Abstracts the HTTP call and response parsing away from the Flask
        route so the route stays easy to read.
    """
    # Refuse to make a network call without a key.  This is checked before
    # any request so a missing key returns fast without hitting the network.
    if not ABUSEIPDB_API_KEY:
        return unavailable("AbuseIPDB API key is not configured.")

    headers = {
        # The API key identifies the caller's account.
        "Key": ABUSEIPDB_API_KEY,
        # Tell the server we want JSON, not HTML or anything else.
        "Accept": "application/json",
    }

    # maxAgeInDays=30 limits results to the last 30 days.
    # The single-IP check endpoint supports 1-365; the check-block (CIDR)
    # endpoint has plan-specific limits, but we use the single-IP endpoint.
    # The verbose flag adds countryName to the response.
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 30,
        "verbose": "",
    }

    # --- Make the HTTP GET request ---------------------------------------
    # The outer try/except handles the top-level request failures:
    # timeout (server did not respond in time) and connection error (could
    # not reach the server at all).  More specific HTTP status codes are
    # handled after the request succeeds, inside the else block.
    try:
        response = requests.get(
            ABUSEIPDB_API_URL,
            headers=headers,
            params=params,
            timeout=TIMEOUT_SECONDS,
        )
    except requests.exceptions.Timeout:
        return unavailable("AbuseIPDB request timed out.")
    except requests.exceptions.ConnectionError:
        return unavailable("Could not connect to AbuseIPDB.")
    except requests.exceptions.RequestException:
        # Catch anything else that the requests library might raise
        # (e.g. TooManyRedirects, InvalidURL, etc.) and treat it as
        # unavailable rather than crashing the page.
        return unavailable("AbuseIPDB request failed.")

    # --- Handle HTTP status codes ----------------------------------------
    # Every non-200 response is an error; status codes 401/422/429/5xx each
    # have their own message so the user knows what went wrong.
    if response.status_code == 401:
        return unavailable("AbuseIPDB API key is invalid.")
    if response.status_code == 422:
        # 422 means the IP address format was rejected.  Try to extract the
        # detail from the JSON error body; fall back to a plain message.
        try:
            error_data = response.json()
            detail = error_data.get("errors", [{}])[0].get(
                "detail", "Validation error."
            )
        except Exception:
            detail = "Validation error from AbuseIPDB."
        return unavailable(detail)
    if response.status_code == 429:
        return unavailable("AbuseIPDB rate limit reached. Try again later.")
    if response.status_code >= 500:
        return unavailable("AbuseIPDB server error. Try again later.")

    # --- Parse the JSON body ---------------------------------------------
    # Even a 200 response might contain malformed JSON in edge cases.
    try:
        data = response.json()
    except Exception:
        return unavailable("AbuseIPDB returned an unreadable response.")

    # If the HTTP status was not 200, the JSON usually contains an errors list.
    if response.status_code != 200:
        detail = data.get("errors", [{}])[0].get("detail", "Unknown error.")
        return unavailable(detail)

    # --- Extract the data ------------------------------------------------
    # The actual IP data lives under the "data" key.
    d = data.get("data", {})

    # If either required field is missing, treat the whole response as bad.
    # This guards against unexpected response shapes.
    if d.get("abuseConfidenceScore") is None or d.get("totalReports") is None:
        return unavailable("AbuseIPDB returned an incomplete response.")

    # Map the provider's camelCase field names to snake_case for consistency.
    # The abuse confidence score is an integer 0-100; 0 means no confident
    # abuse determination has been made.  A score of 0 does NOT mean the IP
    # is safe -- it means the score has not been established.
    return {
        "status": "ok",
        "ip_address": d.get("ipAddress"),
        "abuse_confidence_score": d.get("abuseConfidenceScore"),
        "total_reports": d.get("totalReports"),
        "num_distinct_users": d.get("numDistinctUsers"),
        "country_code": d.get("countryCode"),
        "country_name": d.get("countryName"),
        "isp": d.get("isp"),
        "domain": d.get("domain"),
        "usage_type": d.get("usageType"),
        "last_reported_at": d.get("lastReportedAt"),
        "is_whitelisted": d.get("isWhitelisted"),
    }


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------

VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/ip_addresses"
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")


def check_ip_with_virustotal(ip_address: str) -> dict:
    """
    Look up an IP address in VirusTotal and return the result.

    What it asks for:
        ip_address -- a plain dotted-decimal IPv4 string, already validated.

    What it returns:
        A dictionary with at minimum ``status`` and, when status is ``"ok"``,
        also:
            ip_address, country, as_owner, network, malicious, suspicious,
            harmless, undetected, timeout, last_analysis_date.

        Status can be ``"ok"``, ``"no_data"`` (the IP is not in VirusTotal's
        database) or ``"unavailable"`` (any other failure).

    Why it exists:
        Same goal as check_ip_with_abuseipdb -- keep the HTTP logic out of
        the Flask route.
    """
    if not VIRUSTOTAL_API_KEY:
        return unavailable("VirusTotal API key is not configured.")

    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    try:
        response = requests.get(
            f"{VIRUSTOTAL_API_URL}/{ip_address}",
            headers=headers,
            timeout=TIMEOUT_SECONDS,
        )
    except requests.exceptions.Timeout:
        return unavailable("VirusTotal request timed out.")
    except requests.exceptions.ConnectionError:
        return unavailable("Could not connect to VirusTotal.")
    except requests.exceptions.RequestException:
        # Catch all other request-layer exceptions (TooManyRedirects, etc.).
        return unavailable("VirusTotal request failed.")

    # --- Handle HTTP status codes ----------------------------------------
    if response.status_code == 401:
        return unavailable("VirusTotal API key is invalid.")
    if response.status_code == 404:
        # 404 means VirusTotal has never seen this IP -- different from an
        # error, so it gets its own status.
        return {"status": "no_data",
                "message": "No VirusTotal data found for this IP address."}
    if response.status_code == 429:
        return unavailable("VirusTotal rate limit reached. Try again later.")
    if response.status_code >= 500:
        return unavailable("VirusTotal server error. Try again later.")

    # --- Parse the JSON body ---------------------------------------------
    try:
        data = response.json()
    except Exception:
        return unavailable("VirusTotal returned an unreadable response.")

    if response.status_code != 200:
        error_code = data.get("error", {}).get("code", "Unknown error.")
        error_msg = data.get("error", {}).get("message", "Unknown error.")
        return unavailable(f"VirusTotal error: {error_msg}")

    # --- Extract the data ------------------------------------------------
    attrs = data.get("data", {}).get("attributes", {})

    # last_analysis_stats contains the scanner verdict counts.
    # Keys: malicious, suspicious, harmless, undetected, timeout.
    analysis_stats = attrs.get("last_analysis_stats", {})

    # If every count is zero the scanner has not processed this IP yet.
    # Return "no_data" so the page can show a neutral message rather than
    # zeros that look like a clean result.
    if not any(analysis_stats.values()):
        return {
            "status": "no_data",
            "message": "VirusTotal has no analysis results for this IP address.",
            "country": attrs.get("country"),
            "as_owner": attrs.get("as_owner"),
            "network": attrs.get("network"),
        }

    return {
        "status": "ok",
        "ip_address": data.get("data", {}).get("id"),
        "country": attrs.get("country"),
        "as_owner": attrs.get("as_owner"),
        "network": attrs.get("network"),
        "malicious": analysis_stats.get("malicious", 0),
        "suspicious": analysis_stats.get("suspicious", 0),
        "harmless": analysis_stats.get("harmless", 0),
        "undetected": analysis_stats.get("undetected", 0),
        "timeout": analysis_stats.get("timeout", 0),
        "last_analysis_date": attrs.get("last_analysis_date"),
    }