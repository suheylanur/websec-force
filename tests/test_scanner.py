import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from requests import Response
from requests.structures import CaseInsensitiveDict

from websecforge.cli import main
from websecforge.reporting.reporter import save_report
from websecforge.scanner import scan_target


class ScannerAndCliTests(unittest.TestCase):
    def test_scan_target_handles_fetch_error(self) -> None:
        result = scan_target("not-a-valid-url")
        self.assertFalse(result.ok)
        self.assertIsNotNone(result.error)

    @patch("websecforge.scanner.analyze_tls", return_value=[])
    @patch("websecforge.scanner.fetch_url")
    def test_scan_target_and_save_report(self, mock_fetch, _mock_tls) -> None:
        resp = Response()
        resp.url = "https://example.com/"
        resp.status_code = 200
        resp.headers = CaseInsensitiveDict(
            {
                "Content-Type": "text/html",
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "X-Content-Type-Options": "nosniff",
            }
        )
        resp.history = []
        mock_fetch.return_value = resp

        result = scan_target("https://example.com")
        self.assertTrue(result.ok)
        self.assertEqual(result.status_code, 200)
        self.assertTrue(all(f.url == "https://example.com/" for f in result.findings))

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = save_report([result], Path(tmpdir) / "report.json", fmt="json")
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["total_targets"], 1)
            self.assertEqual(data["results"][0]["status_code"], 200)

            md_path = save_report([result], Path(tmpdir) / "report.md", fmt="md")
            self.assertIn("# WebSec Forge Scan Report", md_path.read_text(encoding="utf-8"))

            html_path = save_report([result], Path(tmpdir) / "report.html", fmt="html")
            html_content = html_path.read_text(encoding="utf-8")
            self.assertIn("WebSec Forge Scan Report", html_content)
            self.assertIn("filterSev", html_content)

    @patch("websecforge.scanner.analyze_tls", return_value=[])
    @patch("websecforge.scanner.fetch_url")
    def test_cli_exit_code_and_output(self, mock_fetch, _mock_tls) -> None:
        resp = Response()
        resp.url = "https://example.com/"
        resp.status_code = 200
        resp.headers = CaseInsensitiveDict({"Content-Type": "text/html"})
        resp.history = []
        mock_fetch.return_value = resp

        exit_code = main(["-u", "https://example.com"])
        self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
