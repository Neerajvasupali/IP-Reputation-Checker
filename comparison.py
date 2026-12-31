"""
Comparison logic for AbuseIPDB and VirusTotal results.

compare_results() looks at both providers' data and produces a plain-language
summary without combining them into one score. It is kept here (not in app.py)
so the comparison rules can be understood and tested independently of the web
application.
"""

from typing import Optional


def compare_results(
    abuseipdb_result: dict,
    virustotal_result: dict,
) -> dict:
    """Compare both provider results without combining them into one score.

    A warning sign from AbuseIPDB means the abuse confidence score is above 0.
    The total report count alone does NOT trigger a warning -- a score of 0
    means no confident abuse determination has been made, regardless of how
    many reports exist.  A score of 0 with reports present is still shown as
    "0" so the user can see both numbers.

    A warning sign from VirusTotal means the malicious or suspicious count is
    above 0.

    Returns a dict with keys:
        level        -- "danger", "warning", "incomplete", "neutral" or
                        "unavailable"
        title        -- short heading for the dashboard
        summary      -- one or two sentences explaining the situation
        abuse_warning -- True when AbuseIPDB shows a warning sign
        vt_warning   -- True when VirusTotal shows a warning sign
    """
    # Check whether each provider gave us usable data.
    abuse_ok = abuseipdb_result["status"] == "ok"
    vt_ok = virustotal_result["status"] == "ok"

    # AbuseIPDB warning: score above 0.  Reports alone are NOT a warning.
    abuse_warning = abuse_ok and abuseipdb_result.get("abuse_confidence_score", 0) > 0

    # VirusTotal warning: malicious or suspicious detections above 0.
    vt_warning = vt_ok and (
        virustotal_result.get("malicious", 0) > 0
        or virustotal_result.get("suspicious", 0) > 0
    )

    # Neither provider returned data.
    if not abuse_ok and not vt_ok:
        return _both_unavailable()

    # Only one provider returned data -- comparison is not possible.
    if not abuse_ok or not vt_ok:
        available = "AbuseIPDB" if abuse_ok else "VirusTotal"
        missing = "VirusTotal" if abuse_ok else "AbuseIPDB"
        if abuse_warning or vt_warning:
            level = "warning"
            title = f"Warning signs from {available}"
            summary = (
                f"The results cannot be compared because {missing} returned no data."
            )
        else:
            level = "incomplete"
            title = "Incomplete result"
            summary = (
                f"The results cannot be compared because {missing} returned no data."
                f" {available} shows no warning signs. This does not mean the IP is safe."
            )
        return {"level": level, "title": title, "summary": summary,
                "abuse_warning": abuse_warning, "vt_warning": vt_warning}

    # Both providers returned data -- compare them.
    if abuse_warning and vt_warning:
        return _both_warns()

    if abuse_warning or vt_warning:
        return _one_warns(abuse_warning, vt_warning)

    # Neither has warning signs.
    return _neither_warns()


def _both_unavailable() -> dict:
    return {
        "level": "unavailable",
        "title": "No reputation result",
        "summary": "Neither provider returned a reputation result. Try again later.",
        "abuse_warning": False,
        "vt_warning": False,
    }


def _both_warns() -> dict:
    return {
        "level": "danger",
        "title": "Warning signs from both providers",
        "summary": "Both providers report warning signs for this IP address.",
        "abuse_warning": True,
        "vt_warning": True,
    }


def _one_warns(abuse_warning: bool, vt_warning: bool) -> dict:
    """One provider has a warning sign; the other does not."""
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
    return {
        "level": "warning",
        "title": "The providers disagree",
        "summary": summary,
        "abuse_warning": abuse_warning,
        "vt_warning": vt_warning,
    }


def _neither_warns() -> dict:
    return {
        "level": "neutral",
        "title": "No warning signs found",
        "summary": (
            "No warning signs were found by either provider. "
            "This does not mean the IP is safe."
        ),
        "abuse_warning": False,
        "vt_warning": False,
    }