"""Typer-powered command-line interface for Sentinel."""

from __future__ import annotations

import typer

from sentinel.reporter import load_latest_report, render_report_json, render_status, render_summary, save_report
from sentinel.scanner import run_scan
from sentinel.utils import get_latest_report_path

__all__ = ["app"]

app = typer.Typer()


@app.command()
def scan() -> None:
    """Run all security audit modules and save a report."""

    report = run_scan(progress_callback=lambda message: typer.echo(f"[+] {message}"))
    saved = save_report(report)

    typer.echo()
    typer.echo(render_summary(report))
    typer.echo()

    if saved:
        typer.echo(f"Report saved to {get_latest_report_path()}")
    else:
        typer.echo("Unable to save the latest report to disk")


@app.command()
def status() -> None:
    """Show the latest saved score and summary."""

    report = load_latest_report()
    if report is None:
        typer.echo(
            "No scan report is available yet. Run `sentinel scan` or "
            "`python -m sentinel.cli scan` from the project root."
        )
        raise typer.Exit(code=1)

    typer.echo(render_status(report))


@app.command()
def report() -> None:
    """Print the latest saved report as formatted JSON."""

    latest_report = load_latest_report()
    if latest_report is None:
        typer.echo(
            "No scan report is available yet. Run `sentinel scan` or "
            "`python -m sentinel.cli scan` from the project root."
        )
        raise typer.Exit(code=1)

    typer.echo(render_report_json(latest_report))


if __name__ == "__main__":
    app()
