
# ============================================================
# SHERU LINK VERIFICATION
# MAIN APPLICATION / COMMAND CENTER
# ============================================================

import json
import sys
import time

from config import (
    APP_NAME,
    VERSION,
    OPENAI_API_KEY,
    validate_config
)

from scanner import scan_url
from ai_engine import analyze_with_ai
from report_engine import process_report, show_history

from terminal_ui import (
    console,
    show_banner,
    loading_animation,
    show_menu,
    get_url,
    show_scan_results,
    show_error,
    pause
)


def print_startup():

    show_banner()
    loading_animation()

    console.print(
        f"\n[bold green]{APP_NAME} v{VERSION} INITIALIZED[/]\n"
    )


def perform_scan():

    target = get_url()

    if not target:
        show_error("No URL entered.")
        return

    try:

        console.print("\n[bold green]PHASE 1: TECHNICAL SCANNING[/]")

        with console.status(
            "[bold green]Analyzing URL, DNS, SSL and domain intelligence..."
        ):
            technical_report = scan_url(target)

        console.print(
            "[bold green]Technical scan completed.[/]"
        )

        console.print("\n[bold green]PHASE 2: AI THREAT ANALYSIS[/]")

        with console.status(
            "[bold cyan]SHERU AI is analyzing the evidence..."
        ):
            ai_result = analyze_with_ai(technical_report)

        console.print(
            "[bold green]AI analysis completed.[/]"
        )

        # Display final assessment.
        show_scan_results(ai_result)

        # Generate and save reports.
        console.print("\n[bold green]PHASE 3: REPORT GENERATION[/]")

        saved = process_report(
            technical_report,
            ai_result
        )

        for filename in saved["exported_files"]:
            console.print(
                f"[green][+] Report saved:[/] {filename}"
            )

        console.print(
            "\n[bold bright_green]SCAN COMPLETE.[/]\n"
        )

    except KeyboardInterrupt:

        console.print("\n[yellow]Scan cancelled by user.[/]")

    except Exception as error:

        show_error(error)


def show_technical_info():

    console.print(
        "\n[bold cyan]SHERU SYSTEM INFORMATION[/]"
    )

    console.print(f"Application: {APP_NAME}")
    console.print(f"Version: {VERSION}")
    console.print("Scanner: Unified Threat Scanner")
    console.print("AI Engine: OpenAI")
    console.print("Report Engine: Active")
    console.print("Terminal UI: Active")

    valid, message = validate_config()

    if valid:
        console.print(f"[green]AI configuration: {message}[/]")
    else:
        console.print(f"[yellow]AI configuration: {message}[/]")


def main():

    try:

        print_startup()

        show_technical_info()

        while True:

            show_menu()

            choice = console.input(
                "\n[bold bright_green]SHERU COMMAND > [/]"
            ).strip()

            if choice == "1":

                perform_scan()
                pause()

            elif choice == "2":

                show_history()
                pause()

            elif choice == "3":

                console.print(
                    "\n[bold bright_green]SHERU SHUTTING DOWN...[/]"
                )

                time.sleep(0.5)

                console.print(
                    "[bold green]STAY ALERT. VERIFY EVERYTHING.[/]\n"
                )

                break

            else:

                show_error("Invalid option. Choose 1, 2 or 3.")
                pause()

    except KeyboardInterrupt:

        console.print("\n[yellow]SHERU terminated.[/]")

    except Exception as error:

        show_error(error)
        sys.exit(1)


if __name__ == "__main__":
    main()
  
