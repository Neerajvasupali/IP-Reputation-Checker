"""Defanged input and IPv4 validation."""

import ipaddress
import re


def defang_to_clean(text):
    """Convert defanged IP text to a clean dotted-decimal string.

    Handles common defanging formats used in threat intelligence sharing.
    """
    text = text.strip()
    text = re.sub(r'\s+', '', text)
    text = text.replace('[.]', '.')
    text = text.replace('(.)', '.')
    text = text.replace('{.}', '.')
    text = text.replace('[dot]', '.')
    return text


def is_valid_public_ipv4(text):
    """Check if the input is a valid, publicly routable IPv4 address.

    Returns:
        tuple: (is_valid, cleaned_ip_or_none, error_message_or_none)
    """
    cleaned = defang_to_clean(text)

    if not cleaned:
        return False, None, "Please enter an IP address."

    try:
        ip = ipaddress.IPv4Address(cleaned)
    except ValueError:
        return False, None, "Not a valid IPv4 address."

    if ip.is_multicast:
        return False, None, "Multicast addresses are not accepted."

    if not ip.is_global:
        return False, None, "Only public IPv4 addresses are accepted."

    return True, str(ip), None