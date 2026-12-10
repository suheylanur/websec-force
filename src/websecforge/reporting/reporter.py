"""Tarama sonuclarini Rich konsoluna ve JSON/Markdown/HTML dosyalarina aktarir."""

from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Sequence

from websecforge.models.finding import SEVERITIES
from websecforge.models.results import ScanResult

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    HAS_RICH = True
except ImportError:  # pragma: no cover
    HAS_RICH = False

SEVERITY_STYLES = {
    "high": "bold red",
    "medium": "bold yellow",
    "low": "bold cyan",
    "info": "dim white",
}

BANNER_ART = r"""
 __        __   _     ____               _____
 \ \      / /__| |__ / ___|  ___  ___   |  ___|__  _ __ __ _  ___
  \ \ /\ / / _ \ '_ \\___ \ / _ \/ __|  | |_ / _ \| '__/ _` |/ _ \
   \ V  V /  __/ |_) |___) |  __/ (__   |  _| (_) | | | (_| |  __/
    \_/\_/ \___|_.__/|____/ \___|\___|  |_|  \___/|_|  \__, |\___|
                                                       |___/
"""


def print_banner(
    target_count: int,
    probe_cors: bool = False,
    discover: bool = False,
    check_tls: bool = True,
    check_html: bool = True,
) -> None:
    """Baslangic banner'ini ve aktif tarama modlarini yazdirir."""
    modes = ["Headers"]
    if check_tls:
        modes.append("TLS")
    if check_html:
        modes.append("HTML")
    if probe_cors:
        modes.append("CORS-Probe")
    if discover:
        modes.append("Discovery")
    mode_str = " | ".join(modes)

    if not HAS_RICH:
        print(BANNER_ART)
        print(f"WebSec Forge v0.2.0 | Targets: {target_count} | Modules: {mode_str}\n")
        return

    console = Console()
    banner_text = Text(BANNER_ART.strip("\n"), style="bold cyan")
    banner_text.append(f"\n\n  v0.2.0  |  Targets: {target_count}  |  Modules: ", style="dim")
    banner_text.append(mode_str, style="bold green")
    console.print(Panel(banner_text, border_style="cyan", expand=False))


def print_summary(results: Sequence[ScanResult]) -> None:
    """Tum hedefler icin genel ozet cubugu yazdirir."""
    total_counts = {sev: 0 for sev in SEVERITIES}
    errors = 0
    for res in results:
        if not res.ok:
            errors += 1
        for sev, val in res.count_by_severity().items():
            total_counts[sev] += val

    if not HAS_RICH:
        summary = ", ".join(f"{s.upper()}={total_counts[s]}" for s in reversed(SEVERITIES))
        print(f"Summary -> Targets: {len(results)}, Errors: {errors}, {summary}")
        return

    console = Console()
    summary = Text()
    summary.append(f"Targets: {len(results)}  |  ", style="bold")
    summary.append(f"Errors: {errors}  |  ", style="bold red" if errors else "bold green")
    for idx, sev in enumerate(reversed(SEVERITIES)):
        if idx > 0:
            summary.append("  ")
        summary.append(f"{sev.upper()}: {total_counts[sev]}", style=SEVERITY_STYLES[sev])
    console.print(Panel(summary, title="[bold]Scan Summary[/bold]", border_style="blue"))


def format_console_report(results: Sequence[ScanResult]) -> str:
    """Tarama sonuclarini duz metin raporu olarak bicimlendirir."""
    lines: list[str] = []
    for result in results:
        lines.append("=" * 60)
        lines.append(f"Target      : {result.target}")
        if not result.ok:
            lines.append(f"Status      : ERROR ({result.error})")
            continue

        lines.append(f"Final URL   : {result.final_url}")
        lines.append(f"HTTP Status : {result.status_code}")
        lines.append(f"Elapsed     : {result.elapsed_ms} ms")

        counts = result.count_by_severity()
        summary = ", ".join(f"{sev}={counts[sev]}" for sev in reversed(SEVERITIES))
        lines.append(f"Findings    : {len(result.findings)} ({summary})")

        if not result.findings:
            lines.append("No security findings detected.")
            continue

        lines.append("")
        for idx, finding in enumerate(result.findings, start=1):
            lines.append(f"  [{finding.severity.upper()}] #{idx} {finding.title}")
            lines.append(f"    Description   : {finding.description}")
            lines.append(f"    Evidence      : {finding.evidence}")
            lines.append(f"    Recommendation: {finding.recommendation}")
    lines.append("=" * 60)
    return "\n".join(lines)


def print_console_report(results: Sequence[ScanResult]) -> None:
    """Rich varsa renkli tablo ve panellerle, yoksa duz metin olarak yazdirir."""
    if not HAS_RICH:
        print(format_console_report(results))
        return

    console = Console()
    for result in results:
        if not result.ok:
            console.print(
                Panel(
                    f"[bold red]ERROR:[/bold red] {result.error}",
                    title=f"[bold]{result.target}[/bold]",
                    border_style="red",
                )
            )
            continue

        counts = result.count_by_severity()
        summary_text = Text()
        summary_text.append(f"Final URL: {result.final_url}\n")
        summary_text.append(
            f"HTTP {result.status_code} | Elapsed: {result.elapsed_ms} ms | "
            f"Findings: {len(result.findings)} ("
        )
        for idx, sev in enumerate(reversed(SEVERITIES)):
            if idx > 0:
                summary_text.append(", ")
            summary_text.append(f"{sev}={counts[sev]}", style=SEVERITY_STYLES[sev])
        summary_text.append(")")

        console.print(Panel(summary_text, title=f"[bold cyan]{result.target}[/bold cyan]"))

        if not result.findings:
            console.print("[green]No security findings detected.[/green]\n")
            continue

        table = Table(show_header=True, header_style="bold magenta", expand=True)
        table.add_column("#", width=4, justify="right")
        table.add_column("Severity", width=10)
        table.add_column("Finding", ratio=2)
        table.add_column("Evidence", ratio=2)
        table.add_column("Recommendation", ratio=3)

        for idx, finding in enumerate(result.findings, start=1):
            sev_badge = Text(finding.severity.upper(), style=SEVERITY_STYLES[finding.severity])
            table.add_row(
                str(idx),
                sev_badge,
                f"[bold]{finding.title}[/bold]\n[dim]{finding.description}[/dim]",
                finding.evidence,
                finding.recommendation,
            )

        console.print(table)
        console.print()


def format_markdown_report(results: Sequence[ScanResult]) -> str:
    """Tarama sonuclarini Markdown raporu olarak uretir."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = ["# WebSec Forge Scan Report", "", f"Generated: `{timestamp}`", ""]

    for result in results:
        lines.append(f"## Target: `{result.target}`")
        if not result.ok:
            lines.append(f"- **Status:** Error — `{result.error}`")
            lines.append("")
            continue

        counts = result.count_by_severity()
        lines.append(f"- **Final URL:** `{result.final_url}`")
        lines.append(f"- **HTTP Status:** `{result.status_code}`")
        lines.append(f"- **Elapsed:** `{result.elapsed_ms} ms`")
        lines.append(
            "- **Summary:** "
            + ", ".join(f"**{sev.upper()}**: {counts[sev]}" for sev in reversed(SEVERITIES))
        )
        lines.append("")

        if not result.findings:
            lines.append("_No security findings detected._")
            lines.append("")
            continue

        for finding in result.findings:
            lines.append(f"### [{finding.severity.upper()}] {finding.title}")
            lines.append(f"- **Description:** {finding.description}")
            lines.append(f"- **Evidence:** `{finding.evidence}`")
            lines.append(f"- **Recommendation:** {finding.recommendation}")
            lines.append("")

    return "\n".join(lines)


def format_html_report(results: Sequence[ScanResult]) -> str:
    """Tarama sonuclarini tek dosyalik interaktif HTML raporu olarak uretir."""
    timestamp = html.escape(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
    total_counts = {sev: 0 for sev in SEVERITIES}
    for res in results:
        for sev, val in res.count_by_severity().items():
            total_counts[sev] += val

    sections: list[str] = []
    for res in results:
        target_esc = html.escape(res.target)
        if not res.ok:
            err_esc = html.escape(res.error or "Unknown error")
            sections.append(
                f'<section class="card error"><h2>{target_esc}</h2>'
                f'<p class="err">Error: {err_esc}</p></section>'
            )
            continue

        rows: list[str] = []
        for f in res.findings:
            sev = html.escape(f.severity)
            rows.append(
                f'<tr data-sev="{sev}">'
                f'<td><span class="badge {sev}">{sev.upper()}</span></td>'
                f"<td><strong>{html.escape(f.title)}</strong><br>"
                f"<small>{html.escape(f.description)}</small></td>"
                f"<td><code>{html.escape(f.evidence)}</code></td>"
                f"<td>{html.escape(f.recommendation)}</td>"
                f"</tr>"
            )
        table_html = (
            "<table><thead><tr><th>Severity</th><th>Finding</th>"
            "<th>Evidence</th><th>Recommendation</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
            if rows
            else "<p>No security findings detected.</p>"
        )
        sections.append(
            f'<section class="card"><h2>{target_esc}</h2>'
            f'<p class="meta">Final URL: <code>{html.escape(res.final_url)}</code> | '
            f"HTTP {res.status_code} | {res.elapsed_ms} ms</p>"
            f"{table_html}</section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebSec Forge Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }}
  h1, h2 {{ margin-top: 0; }}
  .stats {{ display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.5rem; }}
  .stat {{ background: #1e293b; padding: 0.75rem 1.25rem; border-radius: 8px; border: 1px solid #334155; }}
  .filters {{ margin-bottom: 1.5rem; display: flex; gap: 0.5rem; flex-wrap: wrap; }}
  button {{ background: #1e293b; color: #e2e8f0; border: 1px solid #475569; padding: 0.4rem 0.9rem; border-radius: 6px; cursor: pointer; }}
  button.active {{ background: #3b82f6; border-color: #3b82f6; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1.25rem; margin-bottom: 1.5rem; }}
  .meta {{ color: #94a3b8; font-size: 0.9rem; }}
  .err {{ color: #f87171; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
  th, td {{ text-align: left; padding: 0.65rem; border-bottom: 1px solid #334155; vertical-align: top; }}
  th {{ color: #94a3b8; font-size: 0.85rem; text-transform: uppercase; }}
  code {{ background: #0f172a; padding: 0.15rem 0.35rem; border-radius: 4px; font-size: 0.85rem; word-break: break-all; }}
  .badge {{ padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 700; }}
  .high {{ background: #7f1d1d; color: #fecaca; }}
  .medium {{ background: #78350f; color: #fde68a; }}
  .low {{ background: #164e63; color: #a5f3fc; }}
  .info {{ background: #334155; color: #cbd5e1; }}
</style>
</head>
<body>
  <h1>WebSec Forge Scan Report</h1>
  <p class="meta">Generated: {timestamp} | Targets: {len(results)}</p>
  <div class="stats">
    <div class="stat">HIGH: <strong>{total_counts['high']}</strong></div>
    <div class="stat">MEDIUM: <strong>{total_counts['medium']}</strong></div>
    <div class="stat">LOW: <strong>{total_counts['low']}</strong></div>
    <div class="stat">INFO: <strong>{total_counts['info']}</strong></div>
  </div>
  <div class="filters">
    <button class="active" onclick="filterSev('all', this)">All</button>
    <button onclick="filterSev('high', this)">High</button>
    <button onclick="filterSev('medium', this)">Medium</button>
    <button onclick="filterSev('low', this)">Low</button>
    <button onclick="filterSev('info', this)">Info</button>
  </div>
  {''.join(sections)}
  <script>
    function filterSev(sev, btn) {{
      document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('tbody tr').forEach(tr => {{
        tr.style.display = (sev === 'all' || tr.dataset.sev === sev) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>"""


def to_json_payload(results: Sequence[ScanResult]) -> dict:
    """JSON serilestirme icin sozluk yapisi olusturur."""
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_targets": len(results),
        "results": [result.to_dict() for result in results],
    }


def save_report(
    results: Sequence[ScanResult],
    output_path: str | Path,
    fmt: str = "json",
) -> Path:
    """Raporu belirtilen formatta (json, md veya html) dosyaya yazar."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        content = json.dumps(to_json_payload(results), indent=2, ensure_ascii=False)
    elif fmt_lower in ("md", "markdown"):
        content = format_markdown_report(results)
    elif fmt_lower == "html":
        content = format_html_report(results)
    else:
        raise ValueError(f"Unsupported report format: {fmt!r}")

    path.write_text(content, encoding="utf-8")
    return path
