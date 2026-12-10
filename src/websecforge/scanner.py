"""Tekli ve toplu (paralel) hedef taramalarini yoneten cekirdek tarayici modulu."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
import time
from typing import Callable, Iterable

from websecforge.analyzers.discovery import analyze_discovery
from websecforge.analyzers.headers import analyze_security_headers
from websecforge.analyzers.html_checks import analyze_html_security
from websecforge.analyzers.tls import analyze_tls
from websecforge.http_client import DEFAULT_TIMEOUT, fetch_url
from websecforge.models.finding import SEVERITY_ORDER, Finding
from websecforge.models.results import ScanResult


def scan_target(
    target: str,
    probe_cors: bool = False,
    check_tls: bool = True,
    check_html: bool = True,
    discover: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    verify: bool = True,
) -> ScanResult:
    """Tek bir hedef URL'yi tarar ve ScanResult dondurur."""
    start = time.monotonic()
    try:
        response = fetch_url(target, timeout=timeout, verify=verify)
    except (ValueError, RuntimeError) as error:
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return ScanResult(target=target, elapsed_ms=elapsed_ms, error=str(error))

    elapsed_ms = int((time.monotonic() - start) * 1000)
    raw_findings: list[Finding] = []
    raw_findings.extend(
        analyze_security_headers(
            response,
            probe_cors=probe_cors,
            timeout=timeout,
            verify=verify,
        )
    )

    if check_tls:
        raw_findings.extend(analyze_tls(response.url, timeout=timeout, verify=verify))

    if check_html:
        raw_findings.extend(analyze_html_security(response))

    if discover:
        raw_findings.extend(analyze_discovery(response.url, timeout=timeout, verify=verify))

    findings = [
        replace(finding, url=finding.url or response.url) for finding in raw_findings
    ]
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    redirects = [resp.url for resp in response.history]

    return ScanResult(
        target=target,
        final_url=response.url,
        status_code=response.status_code,
        elapsed_ms=elapsed_ms,
        redirects=redirects,
        findings=findings,
    )


def scan_targets(
    targets: Iterable[str],
    probe_cors: bool = False,
    check_tls: bool = True,
    check_html: bool = True,
    discover: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    verify: bool = True,
    max_workers: int = 5,
    on_result: Callable[[ScanResult], None] | None = None,
) -> list[ScanResult]:
    """Birden fazla hedef URL'yi paralel olarak tarar ve sirayi koruyarak dondurur."""
    cleaned_targets = [
        t.strip() for t in targets if t.strip() and not t.strip().startswith("#")
    ]
    if not cleaned_targets:
        return []

    worker_count = max(1, min(max_workers, len(cleaned_targets)))
    if worker_count == 1:
        results: list[ScanResult] = []
        for target in cleaned_targets:
            res = scan_target(
                target,
                probe_cors=probe_cors,
                check_tls=check_tls,
                check_html=check_html,
                discover=discover,
                timeout=timeout,
                verify=verify,
            )
            if on_result:
                on_result(res)
            results.append(res)
        return results

    ordered_results: list[ScanResult | None] = [None] * len(cleaned_targets)
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        future_to_idx = {
            executor.submit(
                scan_target,
                target,
                probe_cors=probe_cors,
                check_tls=check_tls,
                check_html=check_html,
                discover=discover,
                timeout=timeout,
                verify=verify,
            ): idx
            for idx, target in enumerate(cleaned_targets)
        }
        for future in as_completed(future_to_idx):
            idx = future_to_idx[future]
            res = future.result()
            ordered_results[idx] = res
            if on_result:
                on_result(res)

    return [r for r in ordered_results if r is not None]
