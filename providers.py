"""AbuseIPDB API integration for IP reputation checking."""

import os
import requests


ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/check"
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
TIMEOUT_SECONDS = 10


def check_ip_with_abuseipdb(ip_address):
    """Look up an IP address in AbuseIPDB and return the result.

    Args:
        ip_address: A valid public IPv4 address string.

    Returns:
        A dictionary with 'status' set to 'ok' or 'unavailable', and
        other keys for the AbuseIPDB data when available.
    """
    if not ABUSEIPDB_API_KEY:
        return {
            "status": "unavailable",
            "message": "AbuseIPDB API key is not configured.",
        }

    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json",
    }

    # maxAgeInDays=30 is the maximum for free accounts.
    # The plan says 90 but the API rejects that for free accounts.
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 30,
    }

    try:
        response = requests.get(
            ABUSEIPDB_API_URL,
            headers=headers,
            params=params,
            timeout=TIMEOUT_SECONDS,
        )
    except requests.exceptions.Timeout:
        return {
            "status": "unavailable",
            "message": "AbuseIPDB request timed out.",
        }
    except requests.exceptions.ConnectionError:
        return {
            "status": "unavailable",
            "message": "Could not connect to AbuseIPDB.",
        }

    if response.status_code == 401:
        return {
            "status": "unavailable",
            "message": "AbuseIPDB API key is invalid.",
        }
    if response.status_code == 422:
        try:
            error_data = response.json()
            detail = error_data.get("errors", [{}])[0].get("detail", "Validation error.")
        except Exception:
            detail = "Validation error from AbuseIPDB."
        return {
            "status": "unavailable",
            "message": detail,
        }
    if response.status_code == 429:
        return {
            "status": "unavailable",
            "message": "AbuseIPDB rate limit reached. Try again later.",
        }
    if response.status_code >= 500:
        return {
            "status": "unavailable",
            "message": "AbuseIPDB server error. Try again later.",
        }

    try:
        data = response.json()
    except Exception:
        return {
            "status": "unavailable",
            "message": "AbuseIPDB returned an unreadable response.",
        }

    if response.status_code != 200:
        detail = data.get("errors", [{}])[0].get("detail", "Unknown error.")
        return {
            "status": "unavailable",
            "message": detail,
        }

    d = data.get("data", {})

    result = {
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

    return result