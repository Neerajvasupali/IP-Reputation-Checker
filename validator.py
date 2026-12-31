"""
Defanged IP input cleaning and public IPv4 address validation.

validator.py is the first thing the web application calls when a user submits
an IP address.  It exists so that app.py does not need to know the details of
how defanged input works or which Python standard library classes to use.

The ipaddress module (part of Python's standard library) handles the actual
parsing.  We check is_global to ensure the address is publicly routable, and
is_multicast separately because Python can incorrectly classify some multicast
addresses as global.
"""

import ipaddress
import re


# --- Input cleaning -------------------------------------------------------

def defang_to_clean(text):
    """
    Convert a defanged IP address string into a clean dotted-decimal string.

    Defanging is a way to write IP addresses that looks like text but is not
    clickable or parseable as an address.  Analysts use [.] instead of .
    to avoid accidentally opening a link.  This function reverses that trick so
    the cleaned value can be validated normally.

    Examples of accepted defang formats:
        8[.]8[.]8[.]8   ->  8.8.8.8
        8(.)8(.)8(.)8    ->  8.8.8.8
        8{.}8{.}8{.}8    ->  8.8.8.8
        8[dot]8[dot]8    ->  8.8.8.8

    Returns:
        A plain dotted-decimal string with all defanging patterns removed.
    """
    text = text.strip()
    # Remove any spaces, including between octets that someone might have typed.
    text = re.sub(r'\s+', '', text)
    # Replace each common defanging pattern with a normal dot.
    text = text.replace('[.]', '.')
    text = text.replace('(.)', '.')
    text = text.replace('{.}', '.')
    text = text.replace('[dot]', '.')
    return text


# --- IPv4 validation ------------------------------------------------------

def is_valid_public_ipv4(text):
    """
    Check if the input is a valid, publicly routable IPv4 address.

    This is the main entry point called by app.py.  It handles the full
    pipeline: cleaning defanged input, parsing the address, and checking
    whether it is suitable to send to the threat-intelligence providers.

    Returns:
        A 3-tuple: (is_valid: bool, cleaned_ip: str or None,
                     error_message: str or None)

        When is_valid is True, cleaned_ip is the clean dotted-decimal string.
        When is_valid is False, cleaned_ip is None and error_message explains why.
    """
    cleaned = defang_to_clean(text)

    # Reject empty input before asking ipaddress to parse it.
    if not cleaned:
        return False, None, "Please enter an IP address."

    try:
        # IPv4Address parses the string and raises ValueError if it is not
        # a valid dotted-decimal IPv4 address (wrong format, out-of-range
        # octets, etc.).
        ip = ipaddress.IPv4Address(cleaned)
    except ValueError:
        return False, None, "Not a valid IPv4 address."

    # Multicast (224.0.0.0 - 239.255.255.255) is used for broadcasting to
    # many recipients.  It is publicly routable by routing standards but is
    # not a host that can be queried for reputation, so we reject it.
    if ip.is_multicast:
        return False, None, "Multicast addresses are not accepted."

    # is_global returns True for publicly routable unicast addresses.
    # This covers everything except private, loopback, link-local and
    # reserved ranges.  It can also return True for some multicast ranges,
    # which is why we check is_multicast separately above.
    if not ip.is_global:
        return False, None, "Only public IPv4 addresses are accepted."

    return True, str(ip), None