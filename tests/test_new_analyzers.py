import unittest
from unittest.mock import MagicMock, patch

from requests import Response
from requests.structures import CaseInsensitiveDict

from websecforge.analyzers.discovery import analyze_discovery
from websecforge.analyzers.html_checks import analyze_html_security
from websecforge.analyzers.tls import analyze_tls
from websecforge.scanner import scan_targets


def make_html_response(url: str, html_body: str) -> Response:
    resp = Response()
    resp.url = url
    resp.status_code = 200
    resp.headers = CaseInsensitiveDict({"Content-Type": "text/html; charset=utf-8"})
    resp._content = html_body.encode("utf-8")
    resp.history = []
    return resp


class HtmlAnalyzerTests(unittest.TestCase):
    def test_detects_mixed_content_missing_sri_and_insecure_form(self) -> None:
        body = (
            "<html><body>"
            '<script src="http://cdn.example.com/app.js"></script>'
            '<script src="https://cdn.example.com/lib.js"></script>'
            '<form action="http://example.com/login"><input type="password"></form>'
            "</body></html>"
        )
        resp = make_html_response("https://example.com", body)
        findings = analyze_html_security(resp)
        titles = {f.title for f in findings}
        self.assertIn("Mixed content: insecure HTTP script on HTTPS page", titles)
        self.assertIn("External scripts missing Subresource Integrity (SRI)", titles)
        self.assertIn("Form submits data over plain HTTP", titles)


class TlsAnalyzerTests(unittest.TestCase):
    def test_skips_http_urls(self) -> None:
        self.assertEqual(analyze_tls("http://example.com"), [])

    @patch("websecforge.analyzers.tls.socket.create_connection")
    @patch("websecforge.analyzers.tls.ssl.create_default_context")
    def test_detects_deprecated_tls_and_expired_cert(self, mock_ctx, mock_conn) -> None:
        ssock = MagicMock()
        ssock.version.return_value = "TLSv1.0"
        ssock.getpeercert.return_value = {"notAfter": "Jan 01 00:00:00 2020 GMT"}
        mock_ctx.return_value.wrap_socket.return_value.__enter__.return_value = ssock
        mock_conn.return_value.__enter__.return_value = MagicMock()

        findings = analyze_tls("https://example.com")
        titles = {f.title for f in findings}
        self.assertIn("Deprecated TLS protocol negotiated (TLSv1.0)", titles)
        self.assertIn("Expired TLS certificate", titles)


class DiscoveryAnalyzerTests(unittest.TestCase):
    @patch("websecforge.analyzers.discovery.requests.get")
    def test_detects_exposed_git_and_env(self, mock_get) -> None:
        sec_resp = MagicMock(status_code=404, text="")
        git_resp = MagicMock(status_code=200, text="ref: refs/heads/main\n")
        env_resp = MagicMock(
            status_code=200,
            text="SECRET_KEY=supersecret\n",
            headers={"Content-Type": "text/plain"},
        )
        mock_get.side_effect = [sec_resp, git_resp, env_resp]

        findings = analyze_discovery("https://example.com")
        titles = {f.title for f in findings}
        self.assertIn("Missing or incomplete security.txt", titles)
        self.assertIn("Exposed .git/HEAD repository metadata", titles)
        self.assertIn("Exposed .env environment file", titles)
        env_finding = [f for f in findings if "Exposed .env" in f.title][0]
        self.assertNotIn("supersecret", env_finding.evidence)


class ParallelScanTests(unittest.TestCase):
    @patch("websecforge.scanner.analyze_tls", return_value=[])
    @patch("websecforge.scanner.fetch_url")
    def test_parallel_scan_preserves_order(self, mock_fetch, _mock_tls) -> None:
        def fake_fetch(url, **_kwargs):
            resp = Response()
            resp.url = url
            resp.status_code = 200
            resp.headers = CaseInsensitiveDict({"Content-Type": "application/json"})
            resp.history = []
            return resp

        mock_fetch.side_effect = fake_fetch
        urls = ["https://a.example", "https://b.example", "https://c.example"]
        results = scan_targets(urls, max_workers=3)
        self.assertEqual([r.target for r in results], urls)


if __name__ == "__main__":
    unittest.main()
