"""HTML icerigi uzerinde pasif guvenlik kontrolleri (SRI, mixed content, form)."""

from html.parser import HTMLParser
from urllib.parse import urlparse

from requests import Response

from websecforge.models.finding import Finding


class _SecurityHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.external_scripts_no_sri: list[str] = []
        self.mixed_content_scripts: list[str] = []
        self.insecure_form_actions: list[str] = []
        self.has_password_input: bool = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        tag_lower = tag.lower()

        if tag_lower == "script":
            src = attr_map.get("src", "").strip()
            if not src:
                return
            if src.lower().startswith("http://"):
                self.mixed_content_scripts.append(src)
            if src.lower().startswith(("http://", "https://", "//")) and "integrity" not in attr_map:
                self.external_scripts_no_sri.append(src)

        elif tag_lower == "form":
            action = attr_map.get("action", "").strip()
            if action.lower().startswith("http://"):
                self.insecure_form_actions.append(action)

        elif tag_lower == "input":
            if attr_map.get("type", "").lower() == "password":
                self.has_password_input = True


def _is_html_response(response: Response) -> bool:
    content_type = (response.headers.get("Content-Type") or "").lower()
    return content_type == "" or "html" in content_type


def analyze_html_security(response: Response) -> list[Finding]:
    """HTML yanitlarinda SRI eksikligi, mixed content ve guvensiz formlari tespit eder."""
    if not _is_html_response(response) or not getattr(response, "text", ""):
        return []

    parser = _SecurityHTMLParser()
    parser.feed(response.text)

    findings: list[Finding] = []
    is_https = urlparse(response.url).scheme.lower() == "https"

    if is_https and parser.mixed_content_scripts:
        sample = ", ".join(parser.mixed_content_scripts[:3])
        findings.append(
            Finding(
                title="Mixed content: insecure HTTP script on HTTPS page",
                severity="medium",
                description=(
                    f"Found {len(parser.mixed_content_scripts)} script(s) loaded over plain HTTP "
                    "on an HTTPS page, which allows active content tampering."
                ),
                evidence=f"Sample: {sample}",
                recommendation="Load all external scripts over HTTPS.",
                url=response.url,
            )
        )

    if parser.external_scripts_no_sri:
        sample = ", ".join(parser.external_scripts_no_sri[:3])
        findings.append(
            Finding(
                title="External scripts missing Subresource Integrity (SRI)",
                severity="low",
                description=(
                    f"Found {len(parser.external_scripts_no_sri)} external script(s) without an "
                    "'integrity' attribute."
                ),
                evidence=f"Sample: {sample}",
                recommendation="Add integrity='sha384-...' and crossorigin attributes to third-party scripts.",
                url=response.url,
            )
        )

    if parser.insecure_form_actions:
        sample = ", ".join(parser.insecure_form_actions[:3])
        findings.append(
            Finding(
                title="Form submits data over plain HTTP",
                severity="high" if parser.has_password_input else "medium",
                description="An HTML form targets an unencrypted http:// action URL.",
                evidence=f"Action: {sample}",
                recommendation="Update form action URLs to use HTTPS.",
                url=response.url,
            )
        )
    elif not is_https and parser.has_password_input:
        findings.append(
            Finding(
                title="Password input served over plain HTTP",
                severity="high",
                description="A password field is rendered on an unencrypted HTTP page.",
                evidence=f"URL: {response.url}",
                recommendation="Serve login and password forms exclusively over HTTPS.",
                url=response.url,
            )
        )

    return findings
