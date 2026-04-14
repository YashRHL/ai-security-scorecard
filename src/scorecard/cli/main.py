"""Typer CLI for the AI Security Scorecard v2 (YAML-driven)."""

from __future__ import annotations

import asyncio
from enum import Enum

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from scorecard import __version__
from scorecard.models.asset import AssetType
from scorecard.models.score import Grade

app = typer.Typer(
    name="scorecard",
    help="AI Security Scorecard v2 — YAML-driven scoring for MCP servers, models, agents, and GenAI apps.",
    add_completion=False,
    no_args_is_help=True,
)
console = Console()


class OutputFormat(str, Enum):
    json = "json"
    table = "table"
    markdown = "markdown"


_GRADE_COLOURS = {
    Grade.A_PLUS: "bold green", Grade.A: "bold green", Grade.B: "green",
    Grade.C: "yellow", Grade.D: "red", Grade.F: "bold red",
    Grade.INSUFFICIENT: "dim",
}


def _bar(pct: float, width: int = 20) -> Text:
    filled = int(pct / 100 * width)
    colour = "green" if pct >= 80 else ("yellow" if pct >= 60 else "red")
    t = Text()
    t.append("█" * filled, style=colour)
    t.append("░" * (width - filled), style="dim")
    t.append(f" {pct:.0f}%")
    return t


def _display_table(report) -> None:
    c = report.composite
    grade_style = _GRADE_COLOURS.get(c.grade, "white")
    header = Text.assemble(
        ("AI Security Scorecard", "bold cyan"), "  |  ",
        (report.identifier, "bold white"), "  |  Grade: ",
        (c.grade.value, grade_style), "  |  Score: ",
        (f"{c.score:.1f}", "bold"), "/10",
    )
    console.print(Panel(header, border_style="cyan"))

    if c.auto_fail:
        for r in c.auto_fail_reasons:
            console.print(Panel(f"[bold red]AUTO FAIL:[/] {r}", border_style="red"))
    if c.suppressed:
        console.print(Panel(
            f"[yellow]Evidence coverage {c.evidence_coverage:.0f}% | grade suppressed[/]",
            border_style="yellow",
        ))

    tbl = Table(title="Pillar Breakdown", show_header=True, header_style="bold magenta", border_style="dim")
    tbl.add_column("Pillar", style="cyan", min_width=26)
    tbl.add_column("Weight", justify="right", style="dim")
    tbl.add_column("Score", justify="right")
    tbl.add_column("Progress", min_width=25)
    tbl.add_column("Checks", justify="center", style="dim")
    for ps in c.pillar_scores:
        tbl.add_row(ps.display_name, f"{ps.weight:.0%}",
                     f"{ps.raw_total:.0f}/{ps.max_total:.0f}", _bar(ps.percentage),
                     str(len(ps.parameter_scores)))
    console.print(tbl)

    cov_c = "green" if c.evidence_coverage >= 80 else ("yellow" if c.evidence_coverage >= 50 else "red")
    console.print(f"\n  Evidence coverage: [{cov_c}]{c.evidence_coverage:.0f}%[/{cov_c}]")

    if c.top_negative:
        console.print("\n[bold red]Failed / Missing Checks:[/]")
        for rc in c.top_negative[:5]:
            console.print(f"  [red]x[/] {rc.parameter_name} ({rc.pillar}): {rc.explanation}")
    console.print()


def _display_json(report) -> None:
    console.print_json(report.model_dump_json(indent=2))


def _display_markdown(report) -> None:
    c = report.composite
    lines = [
        f"# AI Security Scorecard: {report.identifier}", "",
        f"**Grade:** {c.grade.value}  ", f"**Score:** {c.score:.1f}/10  ",
        f"**Evidence Coverage:** {c.evidence_coverage:.0f}%  ", "",
    ]
    if c.auto_fail:
        lines.append(f"> **AUTO FAIL:** {'; '.join(c.auto_fail_reasons)}\n")
    lines += ["## Pillar Breakdown", "", "| Pillar | Weight | Score | % |", "|--------|--------|-------|---|"]
    for ps in c.pillar_scores:
        lines.append(f"| {ps.display_name} | {ps.weight:.0%} | {ps.raw_total:.0f}/{ps.max_total:.0f} | {ps.percentage:.0f}% |")
    console.print("\n".join(lines))


@app.command()
def score(
    asset_type: AssetType = typer.Argument(help="Type of asset to score"),
    identifier: str = typer.Argument(help="Package name, model ID, repo URL, or app URL"),
    fmt: OutputFormat = typer.Option(OutputFormat.table, "--format", "-f"),
) -> None:
    """Score an AI asset and display the security scorecard."""
    from scorecard.engine.yaml_runner import run_scorecard

    with console.status("[bold cyan]Collecting evidence and scoring...", spinner="dots"):
        report = asyncio.run(run_scorecard(asset_type, identifier))

    async def _save():
        from scorecard.storage.sqlite import save_report
        await save_report(report)
    try:
        asyncio.run(_save())
    except Exception:
        pass

    if fmt == OutputFormat.json:
        _display_json(report)
    elif fmt == OutputFormat.markdown:
        _display_markdown(report)
    else:
        _display_table(report)


@app.command("list-types")
def list_types() -> None:
    """List supported asset types."""
    for at in AssetType:
        console.print(f"  [green]{at.value}[/]")


@app.command()
def info(asset_type: AssetType = typer.Argument(help="Asset type to inspect")) -> None:
    """Show check configuration for an asset type."""
    from scorecard.engine.yaml_runner import load_check_config
    config = load_check_config(asset_type.value)

    console.print(Panel(f"[bold cyan]{asset_type.value}[/] v{config.get('version', '?')}", border_style="cyan"))

    checks = config.get("checks", [])
    enabled = [c for c in checks if c.get("enabled", True)]
    pillars = config.get("pillars", {})

    tbl = Table(title="Pillars", show_header=True, header_style="bold magenta", border_style="dim")
    tbl.add_column("Pillar", style="cyan")
    tbl.add_column("Weight", justify="right")
    tbl.add_column("Checks", justify="center")
    tbl.add_column("Max Points", justify="right")

    for pid, pdef in pillars.items():
        p_checks = [c for c in enabled if c.get("pillar") == pid]
        pts = sum(c.get("scoring", {}).get("max_points", 0) for c in p_checks)
        tbl.add_row(pdef.get("display_name", pid), f"{pdef.get('weight', 0):.0%}", str(len(p_checks)), f"{pts:.0f}")
    console.print(tbl)
    console.print(f"\n  Total checks: [bold]{len(enabled)}[/] enabled / {len(checks)} defined")


@app.command()
def version() -> None:
    """Print version."""
    console.print(f"ai-security-scorecard [bold cyan]{__version__}[/]")


if __name__ == "__main__":
    app()
