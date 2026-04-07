"""Typer-powered command-line interface for Sentinel."""

from __future__ import annotations

import typer

from sentinel.reporter import (
    load_latest_report,
    render_detailed_modules,
    render_report_json,
    render_status,
    render_summary,
    save_report,
)
from sentinel.scanner import run_scan
from sentinel.utils import get_latest_report_path

__all__ = ["app", "main"]

app = typer.Typer(no_args_is_help=True)


def _no_report_message() -> str:
    return "No scan report is available yet. Run `sentinel scan` or `python -m sentinel scan`."


@app.command()
def scan(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show detailed per-module results."),
    json_output: bool = typer.Option(False, "--json", help="Print the scan report as JSON."),
) -> None:
    """Run all security audit modules and save a report."""

    if verbose and json_output:
        raise typer.BadParameter("--verbose cannot be used with --json")

    progress_callback = None if json_output else lambda message: typer.echo(f"[+] {message}")
    report = run_scan(progress_callback=progress_callback)
    saved = save_report(report)

    if json_output:
        typer.echo(render_report_json(report))
        if not saved:
            typer.echo("Unable to save the latest report to disk", err=True)
        return

    typer.echo()
    if verbose:
        typer.echo(render_detailed_modules(report))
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
        typer.echo(_no_report_message())
        raise typer.Exit(code=1)

    typer.echo(render_status(report))


@app.command()
def report() -> None:
    """Print the latest saved report as formatted JSON."""

    latest_report = load_latest_report()
    if latest_report is None:
        typer.echo(_no_report_message())
        raise typer.Exit(code=1)

    typer.echo(render_report_json(latest_report))


def main() -> None:
    """Console-script entry point."""

    app()


if __name__ == "__main__":
    main()
