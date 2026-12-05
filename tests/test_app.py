import unittest
import tempfile
import io, zipfile
from pathlib import Path
import app

class GuardianTests(unittest.TestCase):
    def test_email_detection(self):
        found = app.detect("Reach me at demo@example.com")
        self.assertTrue(any(x["rule_id"] == "EMAIL" for x in found))

    def test_pan_detection(self):
        found = app.detect("PAN: ABCDE1234F")
        self.assertTrue(any(x["rule_id"] == "PAN" for x in found))

    def test_sk_test_api_key_detection(self):
        found = app.detect("My API key is sk_test_12345678901234567890")
        self.assertTrue(any(x["rule_id"] == "API_KEY" for x in found))

    def test_no_match_allows(self):
        result = app.inspect({"content":"Hello world","destination":"public_ai","purpose":"general"})
        self.assertEqual(result["action"], "ALLOW")

    def test_public_ai_blocks_critical_pattern(self):
        result = app.inspect({"content":"PAN ABCDE1234F and key sk-1234567890abcdef","destination":"public_ai","purpose":"general"})
        self.assertEqual(result["action"], "BLOCK")

    def test_unknown_destination_requires_approval(self):
        result = app.inspect({"content":"Card 4111 1111 1111 1111","destination":"unknown","purpose":"general"})
        self.assertEqual(result["action"], "REQUIRE_APPROVAL")


    def test_txt_file_extraction(self):
        text = app.extract_uploaded_text("sample.txt", b"Contact demo@example.com")
        self.assertIn("demo@example.com", text)

    def test_docx_file_extraction(self):
        xml = b'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Contact demo@example.com</w:t></w:r></w:p></w:body></w:document>'''
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("word/document.xml", xml)
        text = app.extract_uploaded_text("sample.docx", buffer.getvalue())
        self.assertIn("demo@example.com", text)

    def test_unsupported_file_rejected(self):
        with self.assertRaises(ValueError):
            app.extract_uploaded_text("sample.exe", b"not allowed")

    def test_upload_size_limit(self):
        with self.assertRaises(ValueError):
            app.extract_uploaded_text("sample.txt", b"x" * (app.MAX_UPLOAD_BYTES + 1))

    def test_sanitization(self):
        sample = "email demo@example.com"
        found = app.detect(sample)
        cleaned = app.sanitize(sample, found)
        self.assertNotIn("demo@example.com", cleaned)
        self.assertIn("[REDACTED:EMAIL]", cleaned)

if __name__ == "__main__":
    unittest.main()
