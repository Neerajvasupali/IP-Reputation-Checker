"""Tests for the IP validator."""

import unittest

from validator import defang_to_clean, is_valid_public_ipv4


class TestDefangToClean(unittest.TestCase):
    """Tests for the defang_to_clean function."""

    def test_normal_ip(self):
        self.assertEqual(defang_to_clean("8.8.8.8"), "8.8.8.8")

    def test_brackets_defang(self):
        self.assertEqual(defang_to_clean("8[.]8[.]8[.]8"), "8.8.8.8")

    def test_parens_defang(self):
        self.assertEqual(defang_to_clean("8(.)8(.)8(.)8"), "8.8.8.8")

    def test_braces_defang(self):
        self.assertEqual(defang_to_clean("8{.}8{.}8{.}8"), "8.8.8.8")

    def test_bracket_word_defang(self):
        self.assertEqual(defang_to_clean("8[dot]8[dot]8[dot]8"), "8.8.8.8")

    def test_whitespace_stripped(self):
        self.assertEqual(defang_to_clean("  8.8.8.8  "), "8.8.8.8")

    def test_inline_whitespace_removed(self):
        self.assertEqual(defang_to_clean("8.8.8.8   1.1.1.1"), "8.8.8.81.1.1.1")


class TestIsValidPublicIpv4(unittest.TestCase):
    """Tests for the is_valid_public_ipv4 function."""

    def test_valid_normal_ip(self):
        is_valid, cleaned, error = is_valid_public_ipv4("8.8.8.8")
        self.assertTrue(is_valid)
        self.assertEqual(cleaned, "8.8.8.8")
        self.assertIsNone(error)

    def test_valid_defanged_ip(self):
        is_valid, cleaned, error = is_valid_public_ipv4("8[.]8[.]8[.]8")
        self.assertTrue(is_valid)
        self.assertEqual(cleaned, "8.8.8.8")
        self.assertIsNone(error)

    def test_empty_input(self):
        is_valid, cleaned, error = is_valid_public_ipv4("")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertEqual(error, "Please enter an IP address.")

    def test_random_text(self):
        is_valid, cleaned, error = is_valid_public_ipv4("not an ip")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertEqual(error, "Not a valid IPv4 address.")

    def test_incomplete_ip(self):
        is_valid, cleaned, error = is_valid_public_ipv4("192.168.1")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertEqual(error, "Not a valid IPv4 address.")

    def test_number_above_255(self):
        is_valid, cleaned, error = is_valid_public_ipv4("256.0.0.1")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertEqual(error, "Not a valid IPv4 address.")

    def test_private_ip(self):
        is_valid, cleaned, error = is_valid_public_ipv4("192.168.1.1")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertIsNotNone(error)

    def test_loopback_ip(self):
        is_valid, cleaned, error = is_valid_public_ipv4("127.0.0.1")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertIsNotNone(error)

    def test_link_local_ip(self):
        is_valid, cleaned, error = is_valid_public_ipv4("169.254.169.254")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertIsNotNone(error)

    def test_multicast_ip(self):
        is_valid, cleaned, error = is_valid_public_ipv4("224.0.0.1")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertEqual(error, "Multicast addresses are not accepted.")

    def test_reserved_ip(self):
        is_valid, cleaned, error = is_valid_public_ipv4("240.0.0.1")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertIsNotNone(error)

    def test_documentation_ip(self):
        is_valid, cleaned, error = is_valid_public_ipv4("192.0.2.1")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertIsNotNone(error)

    def test_ipv6_not_accepted(self):
        is_valid, cleaned, error = is_valid_public_ipv4("2001:db8::1")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertEqual(error, "Not a valid IPv4 address.")

    def test_valid_public_ip_google_dns(self):
        is_valid, cleaned, error = is_valid_public_ipv4("8.8.8.8")
        self.assertTrue(is_valid)
        self.assertEqual(cleaned, "8.8.8.8")

    def test_valid_public_ip_cloudflare(self):
        is_valid, cleaned, error = is_valid_public_ipv4("1.1.1.1")
        self.assertTrue(is_valid)
        self.assertEqual(cleaned, "1.1.1.1")

    def test_whitespace_only(self):
        is_valid, cleaned, error = is_valid_public_ipv4("   ")
        self.assertFalse(is_valid)
        self.assertIsNone(cleaned)
        self.assertEqual(error, "Please enter an IP address.")


if __name__ == "__main__":
    unittest.main()