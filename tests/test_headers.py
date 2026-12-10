import unittest
from unittest.mock import MagicMock

from requests import Response
from requests.structures import CaseInsensitiveDict

from websecforge.analyzers.headers import (
    analyze_security_headers,
    check_cookie_security,
    check_csp_value,
    check_deprecated_headers,
    check_hsts_value,
    check_missing_headers,
    check_transport,
)
from websecforge.models.finding import Finding


def make_response(
    url: str = "https://example.com",
    headers: dict[str, str] | None = None,
    cookies: list[str] | None = None,
    history: list[Response] | None = None,
) -> Response:
    resp = Response()
    resp.url = url
    resp.status_code = 200
    resp.headers = CaseInsensitiveDict(headers or {"Content-Type": "text/html"})
    resp.history = history or []

    if cookies:
        raw_headers = MagicMock()
        raw_headers.getlist.return_value = cookies
        resp.raw = MagicMock()
        resp.raw.headers = raw_headers

    return resp


class FindingModelTests(unittest.TestCase):
    def test_finding_validation_and_to_dict(self) -> None:
        finding = Finding(
            title="Test",
            severity="medium",
            description="Desc",
            evidence="Evid",
            recommendation="Rec",
        )
        self.assertEqual(finding.to_dict()["severity"], "medium")

        with self.assertRaises(ValueError):
            Finding(
                title="Test",
                severity="critical",
                description="Desc",
                evidence="Evid",
                recommendation="Rec",
            )


class HeaderAnalyzerTests(unittest.TestCase):
    def test_missing_headers_skips_html_only_for_json(self) -> None:
        resp = make_response(headers={"Content-Type": "application/json"})
        titles = {f.title for f in check_missing_headers(resp)}
        self.assertIn("Missing Strict-Transport-Security header", titles)
        self.assertIn("Missing X-Content-Type-Options header", titles)
        self.assertNotIn("Missing Content-Security-Policy header", titles)

    def test_hsts_valid_and_invalid(self) -> None:
        bad = make_response(headers={"Strict-Transport-Security": "max-age=0"})
        self.assertIn("HSTS is disabled (max-age=0)", {f.title for f in check_hsts_value(bad)})

        good = make_response(
            headers={"Strict-Transport-Security": "max-age=31536000; includeSubDomains"}
        )
        self.assertEqual(check_hsts_value(good), [])

    def test_csp_hardening_and_unsafe_inline(self) -> None:
        resp = make_response(
            headers={"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"}
        )
        titles = {f.title for f in check_csp_value(resp)}
        self.assertIn("CSP allows unsafe-inline script ", titles)
        self.assertIn("CSP lacks hardening directives.", titles)

    def test_deprecated_headers(self) -> None:
        resp = make_response(headers={"X-XSS-Protection": "1; mode=block"})
        findings = check_deprecated_headers(resp)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "info")

    def test_cookie_security_multiple_cookies_and_host_prefix(self) -> None:
        resp = make_response(
            cookies=[
                "__Host-sid=secret; Path=/app",
                "prefs=1; HttpOnly; Secure; SameSite=Lax",
            ]
        )
        findings = check_cookie_security(resp)
        self.assertEqual(len(findings), 1)
        self.assertIn("__Host- prefix rules not satisfied", findings[0].description)
        self.assertNotIn("secret", findings[0].evidence)

    def test_transport_downgrade(self) -> None:
        hop = make_response(url="https://example.com")
        final = make_response(url="http://example.com", history=[hop])
        titles = {f.title for f in check_transport(final)}
        self.assertIn("Response served over HTTP ", titles)
        self.assertIn("HTTPS to HTTP redirect downgrade", titles)

    def test_analyze_security_headers_sorts_by_severity(self) -> None:
        resp = make_response(url="http://example.com")
        findings = analyze_security_headers(resp)
        self.assertTrue(len(findings) > 0)
        self.assertEqual(findings[0].severity, "medium")


if __name__ == "__main__":
    unittest.main()
