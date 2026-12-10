"""SSL/TLS sertifika ve protokol guvenligi analizoru."""

from datetime import datetime, timezone
import socket
import ssl
from urllib.parse import urlparse

from websecforge.models.finding import Finding

DEPRECATED_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
EXPIRY_WARNING_DAYS = 30


def _parse_cert_expiry(not_after: str) -> datetime:
    """OpenSSL notAfter tarihini UTC datetime nesnesine cevirir."""
    dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
    return dt.replace(tzinfo=timezone.utc)


def analyze_tls(url: str, timeout: float = 10, verify: bool = True) -> list[Finding]:
    """HTTPS hedefleri icin TLS surumu ve sertifika gecerliligini denetler."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return []

    hostname = parsed.hostname
    port = parsed.port or 443
    findings: list[Finding] = []

    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                tls_version = ssock.version()
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as error:
        findings.append(
            Finding(
                title="Invalid or untrusted TLS certificate",
                severity="high",
                description="The server presented a TLS certificate that failed verification.",
                evidence=f"{hostname}:{port} -> {error}",
                recommendation="Install a valid certificate issued by a trusted Certificate Authority.",
                url=url,
            )
        )
        return findings
    except (OSError, ssl.SSLError) as error:
        findings.append(
            Finding(
                title="TLS handshake inspection failed",
                severity="info",
                description="Could not complete direct TLS inspection against the host.",
                evidence=f"{hostname}:{port} -> {error}",
                recommendation="Verify TLS port accessibility and firewall rules.",
                url=url,
            )
        )
        return findings

    if tls_version in DEPRECATED_TLS_VERSIONS:
        findings.append(
            Finding(
                title=f"Deprecated TLS protocol negotiated ({tls_version})",
                severity="high",
                description=(
                    f"The server negotiated {tls_version}, which is deprecated and "
                    "vulnerable to known cryptographic attacks."
                ),
                evidence=f"{hostname}:{port} negotiated {tls_version}",
                recommendation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 or TLS 1.3.",
                url=url,
            )
        )

    not_after = cert.get("notAfter") if cert else None
    if not_after:
        expiry = _parse_cert_expiry(not_after)
        days_left = (expiry - datetime.now(timezone.utc)).days
        if days_left < 0:
            findings.append(
                Finding(
                    title="Expired TLS certificate",
                    severity="high",
                    description=f"The TLS certificate expired {abs(days_left)} day(s) ago.",
                    evidence=f"notAfter={not_after}",
                    recommendation="Renew and deploy a valid TLS certificate immediately.",
                    url=url,
                )
            )
        elif days_left <= EXPIRY_WARNING_DAYS:
            findings.append(
                Finding(
                    title="TLS certificate expiring soon",
                    severity="medium",
                    description=f"The TLS certificate will expire in {days_left} day(s).",
                    evidence=f"notAfter={not_after}",
                    recommendation="Renew the TLS certificate before expiration (consider automated renewal).",
                    url=url,
                )
            )

    return findings
