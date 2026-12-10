import hashlib
import unittest
from email.message import EmailMessage
from triage_email import analyze, MAX_BYTES


class TriageTests(unittest.TestCase):
    def test_domain_mismatch_and_unverified_authentication(self):
        m = EmailMessage()
        m["From"] = "sender@example.test"
        m["Reply-To"] = "reply@other.test"
        m["Authentication-Results"] = "mx.example.test; spf=none; dkim=fail"
        m.set_content("Test message")
        result = analyze(m.as_bytes())
        self.assertIn("example[.]test", result["from_domains"])
        self.assertIn("other[.]test", result["reply_to_domains"])
        self.assertIn("spf=none", result["reported_authentication"][0])
        self.assertNotIn("spf=fail", result["reported_authentication"][0])
        self.assertEqual(result["verdict"], "not_assessed")
        self.assertTrue(result["review_notes"])

    def test_html_and_plain_links_deduplicated_without_tokens(self):
        m = EmailMessage()
        m["From"] = "sender@example.test"
        m.set_content("https://example.test/path?secret=sample")
        m.add_alternative('<a href="https://example.test/other">link</a>', subtype="html")
        result = analyze(m.as_bytes())
        self.assertEqual(result["url_hosts_defanged"], ["example[.]test"])
        self.assertNotIn("secret", str(result))

    def test_attachment_hash_only(self):
        m = EmailMessage()
        m["From"] = "sender@example.test"
        m.set_content("Test")
        m.add_attachment(b"fixture", maintype="application", subtype="octet-stream",
                         filename="sample.bin")
        result = analyze(m.as_bytes())
        self.assertEqual(result["attachments"][0]["sha256"],
                         hashlib.sha256(b"fixture").hexdigest())
        self.assertNotIn("sample.bin", str(result))

    def test_missing_authentication_is_unknown(self):
        result = analyze(b"From: sender@example.test\n\nHello")
        self.assertEqual(result["authentication_header_count"], 0)
        self.assertTrue(any("unknown" in n for n in result["review_notes"]))

    def test_invalid_or_oversized_input(self):
        for raw in (b"", b"not an email", b"x" * (MAX_BYTES + 1)):
            with self.assertRaises(ValueError):
                analyze(raw)


if __name__ == "__main__":
    unittest.main()
