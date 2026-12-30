"""AbuseIPDB and VirusTotal API integration for IP reputation checking."""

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

    # maxAgeInDays=30 is the default and minimum for the single-IP check endpoint.
    # The single-IP check endpoint supports maxAgeInDays from 1 to 365 (no plan-specific limit).
    # The check-block endpoint (CIDR networks) has plan-specific limits: free=30, basic=60, premium=365.
    # We use 30 to limit results to recent reports and reduce response size.
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 30,
        # countryName is only returned in verbose mode.
        "verbose": "",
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

    if d.get("abuseConfidenceScore") is None or d.get("totalReports") is None:
        return {
            "status": "unavailable",
            "message": "AbuseIPDB returned an incomplete response.",
        }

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


VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/ip_addresses"
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")


def check_ip_with_virustotal(ip_address):
    """Look up an IP address in VirusTotal and return the result.

    Args:
        ip_address: A valid public IPv4 address string.

    Returns:
        A dictionary with 'status' set to 'ok', 'no_data' or 'unavailable',
        and other keys for the VirusTotal data when available.
    """
    if not VIRUSTOTAL_API_KEY:
        return {
            "status": "unavailable",
            "message": "VirusTotal API key is not configured.",
        }

    headers = {
        "x-apikey": VIRUSTOTAL_API_KEY,
    }

    try:
        response = requests.get(
            f"{VIRUSTOTAL_API_URL}/{ip_address}",
            headers=headers,
            timeout=TIMEOUT_SECONDS,
        )
    except requests.exceptions.Timeout:
        return {
            "status": "unavailable",
            "message": "VirusTotal request timed out.",
        }
    except requests.exceptions.ConnectionError:
        return {
            "status": "unavailable",
            "message": "Could not connect to VirusTotal.",
        }

    if response.status_code == 401:
        return {
            "status": "unavailable",
            "message": "VirusTotal API key is invalid.",
        }
    if response.status_code == 404:
        return {
            "status": "no_data",
            "message": "No VirusTotal data found for this IP address.",
        }
    if response.status_code == 429:
        return {
            "status": "unavailable",
            "message": "VirusTotal rate limit reached. Try again later.",
        }
    if response.status_code >= 500:
        return {
            "status": "unavailable",
            "message": "VirusTotal server error. Try again later.",
        }

    try:
        data = response.json()
    except Exception:
        return {
            "status": "unavailable",
            "message": "VirusTotal returned an unreadable response.",
        }

    if response.status_code != 200:
        error_code = data.get("error", {}).get("code", "Unknown error.")
        error_msg = data.get("error", {}).get("message", "Unknown error.")
        return {
            "status": "unavailable",
            "message": f"VirusTotal error: {error_msg}",
        }

    attrs = data.get("data", {}).get("attributes", {})

    analysis_stats = attrs.get("last_analysis_stats", {})

    # Without any engine results, zero counts would look like a clean result.
    if not any(analysis_stats.values()):
        return {
            "status": "no_data",
            "message": "VirusTotal has no analysis results for this IP address.",
            "country": attrs.get("country"),
            "as_owner": attrs.get("as_owner"),
            "network": attrs.get("network"),
        }

    result = {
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

    return result