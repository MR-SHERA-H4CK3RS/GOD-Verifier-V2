
# ============================================================
# SHERU LINK VERIFICATION
# CYBER TERMINAL INTERFACE
# ============================================================

import os
import sys
import time
import random

from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.table import Table
from rich.progress import (
    Progress,
    BarColumn,
    TextColumn,
    SpinnerColumn
)
from rich.align import Align
from rich import box

from config import APP_NAME, VERSION


console = Console()

GREEN = "bold bright_green"
RED = "bold bright_red"
YELLOW = "bold bright_yellow"
CYAN = "bold bright_cyan"
WHITE = "bold white"
DIM = "dim white"


BANNER = r"""
   ███████╗██╗  ██╗███████╗██████╗ ██╗   ██╗
   ██╔════╝██║  ██║██╔════╝██╔══██╗██║   ██║
   ███████╗███████║█████╗  ██████╔╝██║   ██║
   ╚════██║██╔══██║██╔══╝  ██╔══██╗╚██╗ ██╔╝
   ███████║██║  ██║███████╗██║  ██║ ╚████╔╝
   ╚══════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝  ╚═══╝

        L I N K   V E R I F I C A T I O N
"""


def clear_screen():

    if sys.stdout.isatty():
        os.system("clear" if os.name != "nt" else "cls")


def show_banner():

    clear_screen()

    console.print(
        Panel(
            Align.center(
                Text(BANNER, style=GREEN)
            ),
            border_style="bright_green",
            box=box.DOUBLE,
            padding=(1, 2)
        )
    )

    console.print(
        Align.center(
            f"[{CYAN}]{APP_NAME}[/] [{DIM}]v{VERSION}[/]"
        )
    )

    console.print(
        Align.center(
            f"[{GREEN}]THE LINK ENDS HERE. VERIFY EVERYTHING.[/]"
        )
    )

    console.print()


def loading_animation():

    messages = [
        "Initializing SHERU intelligence",
        "Loading URL analysis engine",
        "Preparing phishing detection",
        "Connecting AI interface",
        "Activating threat assessment"
    ]

    with Progress(
        SpinnerColumn(style="bright_green"),
        TextColumn("[bold green]{task.description}"),
        BarColumn(complete_style="green"),
        TextColumn("[dim]{task.percentage:>3.0f}%"),
        console=console
    ) as progress:

        for message in messages:

            task = progress.add_task(message, total=100)

            for _ in range(10):
                progress.update(task, advance=10)
                time.sleep(0.025)

            progress.update(task, description=message + " [green]READY[/]")


def show_menu():

    console.print(
        Panel(
            "[bold bright_green]MAIN COMMAND CENTER[/]\n\n"
            "[1] Scan a URL\n"
            "[2] View scan history\n"
            "[3] Exit",
            border_style="bright_green",
            title="[bold white]SHERU CONTROL PANEL[/]",
            box=box.DOUBLE
        )
    )


def get_url():

    console.print("\n[bold bright_green][+] Enter target URL[/]")

    return console.input("[bold cyan]SHERU > [/]").strip()


def show_scan_results(ai_result):

    status = ai_result.get("status", "UNKNOWN")

    colors = {
        "SAFE": GREEN,
        "LOWRISK": CYAN,
        "MODERATE": YELLOW,
        "HIGHRISK": RED,
        "MALICIOUS": RED
    }

    color = colors.get(status, WHITE)

    table = Table(
        title="SHERU THREAT ASSESSMENT",
        box=box.DOUBLE,
        border_style="bright_green",
        show_header=True
    )

    table.add_column("METRIC", style=CYAN)
    table.add_column("RESULT", style=WHITE)

    table.add_row("STATUS", f"[{color}]{status}[/]")
    table.add_row(
        "RISK SCORE",
        f"{ai_result.get('risk_score', 'UNKNOWN')}/100"
    )
    table.add_row(
        "CONFIDENCE",
        str(ai_result.get("confidence", "UNKNOWN"))
    )

    console.print()
    console.print(table)

    console.print(
        Panel(
            str(ai_result.get("reason", "No explanation available.")),
            title="[bold yellow]ANALYSIS REASON[/]",
            border_style="yellow"
        )
    )

    console.print(
        Panel(
            str(
                ai_result.get(
                    "recommendation",
                    "Use caution."
                )
            ),
            title="[bold cyan]RECOMMENDATION[/]",
            border_style="cyan"
        )
    )

    if not ai_result.get("verified_detection", False):

        console.print(
            "[dim yellow]AI assessment only — not a verified threat detection.[/]"
        )


def show_error(message):

    console.print(
        Panel(
            str(message),
            title="[bold red]SHERU ERROR[/]",
            border_style="red"
        )
    )


def pause():

    console.input("\n[dim]Press ENTER to continue...[/]")


if __name__ == "__main__":

    show_banner()
    loading_animation()
    show_menu()
