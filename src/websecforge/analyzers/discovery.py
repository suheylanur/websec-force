"""Yetkili hedeflerde security.txt ve hassas dosya ifsa kontrolleri."""

from urllib.parse import urljoin

import requests

from websecforge.http_client import DEFAULT_USER_AGENT
from websecforge.models.finding import Finding


def analyze_discovery(
    base_url: str,
    timeout: float = 10,
    verify: bool = True,
) -> list[Finding]:
    """security.txt varligini ve .git/.env gibi hassas dosyalarin acik olup olmadigini kontrol eder."""
    findings: list[Finding] = []
    headers = {"User-Agent": DEFAULT_USER_AGENT}

    sec_txt_url = urljoin(base_url, "/.well-known/security.txt")
    try:
        sec_resp = requests.get(
            sec_txt_url,
            timeout=timeout,
            verify=verify,
            allow_redirects=True,
            headers=headers,
        )
        if sec_resp.status_code != 200 or "contact:" not in sec_resp.text.lower():
            findings.append(
                Finding(
                    title="Missing or incomplete security.txt",
                    severity="info",
                    description="No valid /.well-known/security.txt disclosure policy was found.",
                    evidence=f"GET {sec_txt_url} -> HTTP {sec_resp.status_code}",
                    recommendation="Publish /.well-known/security.txt (RFC 9116) with a security Contact.",
                    url=base_url,
                )
            )
    except requests.RequestException:
        pass

    git_url = urljoin(base_url, "/.git/HEAD")
    try:
        git_resp = requests.get(
            git_url,
            timeout=timeout,
            verify=verify,
            allow_redirects=False,
            headers=headers,
        )
        if git_resp.status_code == 200 and "ref:" in git_resp.text:
            findings.append(
                Finding(
                    title="Exposed .git/HEAD repository metadata",
                    severity="high",
                    description="The web server exposes Git repository metadata publicly.",
                    evidence=f"GET {git_url} -> HTTP 200 (contains 'ref:')",
                    recommendation="Block public access to .git directories in web server configuration.",
                    url=base_url,
                )
            )
    except requests.RequestException:
        pass

    env_url = urljoin(base_url, "/.env")
    try:
        env_resp = requests.get(
            env_url,
            timeout=timeout,
            verify=verify,
            allow_redirects=False,
            headers=headers,
        )
        content_type = (env_resp.headers.get("Content-Type") or "").lower()
        if (
            env_resp.status_code == 200
            and "html" not in content_type
            and "=" in env_resp.text
        ):
            findings.append(
                Finding(
                    title="Exposed .env environment file",
                    severity="high",
                    description="A .env configuration file appears publicly accessible (contents redacted).",
                    evidence=f"GET {env_url} -> HTTP 200 (redacted)",
                    recommendation="Remove .env from web root and deny access to dotfiles.",
                    url=base_url,
                )
            )
    except requests.RequestException:
        pass

    return findings
