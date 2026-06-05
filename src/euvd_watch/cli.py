"""Command-line entry point for euvd-watch.

The CLI surface mirrors the pipeline stages / project milestones:

    scan     M1  ingest + normalize an SBOM
    match    M2  match components against the EUVD (exploited flag, EPSS)
    vex      M3  generate OpenVEX statements
    report   M4  draft a CRA Article 14 notification + start the 24h clock
    watch        run the full pipeline continuously (CI / scheduled)
"""
from __future__ import annotations

import typer

from euvd_watch import __version__

app = typer.Typer(add_completion=False, help="EUVD-native supply-chain watch + CRA reporting.")


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(f"euvd-watch {__version__}")


@app.command()
def scan(
    sbom: str = typer.Argument(..., help="Path to a CycloneDX or SPDX JSON SBOM"),
    json_output: bool = typer.Option(False, "--json", help="Emit the normalized SBOM as JSON"),
) -> None:
    """[M1] Ingest, validate, and normalize an SBOM into the internal component model."""
    from euvd_watch.errors import EuvdWatchError
    from euvd_watch.sbom import ingest

    try:
        result = ingest.load(sbom)
    except FileNotFoundError:
        typer.echo(f"error: file not found: {sbom}", err=True)
        raise typer.Exit(2)
    except EuvdWatchError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2)

    if json_output:
        typer.echo(result.model_dump_json(indent=2))
        return

    n = len(result.components)
    with_purl = sum(1 for c in result.components if c.package_identity is not None)
    with_cpe = sum(1 for c in result.components if c.cpe_identity is not None)
    typer.echo(
        f"Parsed {result.format} {result.spec_version or '?'}: "
        f"{n} components ({with_purl} with purl, {with_cpe} with cpe)"
    )


@app.command()
def match(sbom: str, exploited_only: bool = typer.Option(False, help="Only actively-exploited")) -> None:
    """[M2] Match SBOM components against the EUVD."""
    typer.echo(f"[M2] match: {sbom} exploited_only={exploited_only}  (not implemented yet)")


@app.command()
def vex(sbom: str) -> None:
    """[M3] Generate OpenVEX statements for matched components."""
    typer.echo(f"[M3] vex: {sbom}  (not implemented yet)")


@app.command()
def report(sbom: str) -> None:
    """[M4] Draft a CRA Article 14 notification for exploited components."""
    typer.echo(f"[M4] report: {sbom}  (not implemented yet)")


@app.command()
def watch(sbom: str) -> None:
    """Run the full pipeline (scan -> match -> vex -> report) once."""
    typer.echo(f"watch: {sbom}  (not implemented yet)")


if __name__ == "__main__":
    app()
