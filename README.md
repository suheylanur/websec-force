# WebSec Forge

[Türkçe Dokümantasyon (Turkish)](README.tr.md)

**WebSec Forge** is a modular, Python-based HTTP security header, TLS, HTML, and configuration analyzer. It performs passive and optional active checks, supports parallel multi-target scanning, renders rich terminal tables, and exports reports to **JSON**, **Markdown**, or interactive **HTML**.

![WebSec Forge CLI Preview](docs/images/cli-preview.png)

---

## 1. High-Level Architecture

The project follows a clean, layered `src/` package layout where each module has a single responsibility:

```mermaid
flowchart TD
    User["User / CLI"] --> Main["main.py"]
    Main --> CLI["cli.py\n(Argument Parsing & Exit Codes)"]
    CLI --> Scanner["scanner.py\n(ThreadPoolExecutor & Orchestration)"]
    Scanner --> Client["http_client.py\n(URL Validation & HTTP GET)"]
    Client -->|"requests.Response"| Scanner
    Scanner --> Headers["analyzers/headers.py\n(Headers, Cookies, CORS)"]
    Scanner --> TLS["analyzers/tls.py\n(SSL/TLS Cert & Protocol)"]
    Scanner --> HTML["analyzers/html_checks.py\n(SRI, Mixed Content, Forms)"]
    Scanner --> Disc["analyzers/discovery.py\n(security.txt, .git, .env)"]
    Headers & TLS & HTML & Disc -->|"list[Finding]"| Scanner
    Scanner -->|"list[ScanResult]"| CLI
    CLI --> Reporter["reporting/reporter.py\n(Rich Console / JSON / MD / HTML)"]
    Reporter --> Output["Terminal / reports/*.json / *.md / *.html"]
```

---

## 2. Scan Lifecycle (Sequence Diagram)

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant CLI as cli.py
    participant SC as scanner.py
    participant HC as http_client.py
    participant AN as analyzers/*
    participant RP as reporting/reporter.py

    U->>CLI: python -m websecforge.cli -u https://example.com --discover
    CLI->>SC: scan_targets(targets, ..., max_workers=5)
    SC->>HC: fetch_url(target, timeout, verify)
    HC->>HC: validate_url(target)
    HC-->>SC: requests.Response (or raises RuntimeError/ValueError)
    alt Request succeeded
        SC->>AN: analyze_security_headers + analyze_tls + analyze_html_security + analyze_discovery
        AN-->>SC: list[Finding] (sorted by severity)
        SC-->>CLI: ScanResult(ok=True, findings=...)
    else Request failed
        SC-->>CLI: ScanResult(ok=False, error=...)
    end
    CLI->>RP: print_console_report(results)
    RP-->>U: Prints Rich table & summary panel
    opt --output provided
        CLI->>RP: save_report(results, path, fmt)
    end
```

---

## 3. Data Models

```mermaid
classDiagram
    class Finding {
        +str title
        +str severity
        +str description
        +str evidence
        +str recommendation
        +str url
        +__post_init__() None
        +to_dict() dict
    }

    class ScanResult {
        +str target
        +str final_url
        +Optional~int~ status_code
        +Optional~int~ elapsed_ms
        +list~str~ redirects
        +list~Finding~ findings
        +Optional~str~ error
        +ok() bool
        +count_by_severity() dict~str, int~
        +highest_severity() Optional~str~
        +to_dict() dict
    }

    ScanResult "1" o-- "*" Finding : contains
```

- **`Finding` (`src/websecforge/models/finding.py`)**: An immutable (`frozen=True`) dataclass representing a single security observation. `__post_init__` validates that `severity` is one of `("info", "low", "medium", "high")` and `title` is non-empty.
- **`ScanResult` (`src/websecforge/models/results.py`)**: Holds the outcome of scanning a single target. Errors are captured in `error` (`ok == False`) so a single unreachable target does not crash batch scans.

---

## 4. Module-by-Module Breakdown

| File | Responsibility |
| :--- | :--- |
| `pyproject.toml` | Package metadata, dependencies (`requests`, `rich`), and `websecforge` CLI entry point. |
| `src/websecforge/main.py` | Entry point that delegates to `cli.main()` and exits with its status code. |
| `src/websecforge/cli.py` | Parses CLI flags (`-u/--url`, `-f/--file`, `--probe-cors`, `--discover`, `--no-tls`, `--no-html`, `--workers`, `--timeout`, `--insecure`, `-o/--output`, `--format`). |
| `src/websecforge/scanner.py` | Measures response time (`elapsed_ms`), orchestrates all analyzers, and runs parallel multi-target scans via `ThreadPoolExecutor`. |
| `src/websecforge/http_client.py` | Validates URLs (`http`/`https`, valid hostname, no whitespace), sends `GET` requests, and normalizes network/SSL errors into `RuntimeError`. |
| `src/websecforge/analyzers/headers.py` | HTTP security headers, HSTS, CSP, info disclosure, deprecated headers, passive/active CORS, cookie security, and HTTPS downgrade checks. |
| `src/websecforge/analyzers/tls.py` | Direct SSL/TLS socket inspection for certificate validity, expiration (< 30 days / expired), and deprecated protocols (`TLSv1.0`, `TLSv1.1`, `SSLv3`). |
| `src/websecforge/analyzers/html_checks.py` | Passive HTML checks for mixed content scripts, missing Subresource Integrity (`integrity`), and insecure `http://` form/password submissions. |
| `src/websecforge/analyzers/discovery.py` | Optional active checks (`--discover`) for `/.well-known/security.txt`, exposed `/.git/HEAD`, and `/.env` files. |
| `src/websecforge/reporting/reporter.py` | Rich terminal output (`print_console_report`) and file exports (`json`, `md`, interactive `html`). |
| `tests/test_headers.py` | Unit tests for header, HSTS, CSP, cookie, and transport checks. |
| `tests/test_new_analyzers.py` | Unit tests for TLS, HTML, discovery analyzers, and parallel scan ordering. |
| `tests/test_scanner.py` | Unit tests for `scan_target`, JSON/MD/HTML report saving, and CLI exit codes. |

---

## 5. Security Checks Overview

```mermaid
flowchart LR
    Target["Target URL"] --> H["headers.py\n(Headers, HSTS, CSP, Cookies, CORS, Transport)"]
    Target --> T["tls.py\n(Cert Expiry, Trust, Deprecated TLS)"]
    Target --> HC["html_checks.py\n(Mixed Content, SRI, Insecure Forms)"]
    Target -. "if --discover" .-> D["discovery.py\n(security.txt, .git/HEAD, .env)"]
    H -. "if --probe-cors" .-> CA["check_cors_reflection\n(Active Origin Reflection)"]
```

### Design Principles
1. **Absence != Automatic Vulnerability**: Missing headers are reported as configuration review items (`info`/`low`/`medium`), not `high`.
2. **Value Inspection**: Having a header is not enough — `max-age=0` in HSTS or `'unsafe-inline'` in CSP are flagged.
3. **Context & Noise Reduction**:
   - `html_only` headers are skipped on non-HTML responses (e.g., `application/json`).
   - If CSP defines `frame-ancestors`, missing `X-Frame-Options` is not reported.
   - HSTS and TLS checks only run on `https://` URLs.
4. **Sensitive Data Redaction**: Cookie values (`<redacted>`) and `.env` contents are never written to `evidence`.

---

## 6. Installation & Usage

```bash
# Activate virtual environment and install dependencies
source .venv/bin/activate
pip install -r requirements.txt

# Scan a single URL (Rich terminal output)
PYTHONPATH=src python -m websecforge.cli -u https://example.com

# Scan with active CORS & discovery checks and save interactive HTML report
PYTHONPATH=src python -m websecforge.cli -u https://example.com --probe-cors --discover -o reports/scan.html --format html

# Parallel batch scan from a file (10 workers) and save JSON report
PYTHONPATH=src python -m websecforge.cli -f targets.txt --workers 10 -o reports/scan.json --format json
```

### Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```
