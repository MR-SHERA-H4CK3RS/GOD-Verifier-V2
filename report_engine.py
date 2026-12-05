
# ============================================================
# SHERU LINK VERIFICATION
# ADVANCED REPORT ENGINE
# ============================================================

import json
from datetime import datetime, timezone
from pathlib import Path

from config import APP_NAME, VERSION, SAVE_REPORTS


BASE_DIR = Path(__file__).resolve().parent

REPORT_DIR = BASE_DIR / "reports"
HISTORY_FILE = BASE_DIR / "scan_history.json"


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def load_history():
    """Load previous scan history."""

    if not HISTORY_FILE.exists():
        return []

    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)

        return data if isinstance(data, list) else []

    except (json.JSONDecodeError, OSError):
        return []


def save_history(report):
    """Save a scan result to local history."""

    history = load_history()

    history.append({
        "timestamp": current_timestamp(),
        "target": report.get("target", "UNKNOWN"),
        "status": report.get("status", "UNKNOWN"),
        "risk_score": report.get("risk_score", 0),
        "reason": report.get("reason", "")
    })

    # Keep the most recent 500 scans.
    history = history[-500:]

    temporary_file = HISTORY_FILE.with_suffix(".tmp")

    with open(temporary_file, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=4, ensure_ascii=False)

    temporary_file.replace(HISTORY_FILE)


def build_report(scan_data, ai_data):
    """Combine scanner and AI results."""

    return {
        "application": APP_NAME,
        "version": VERSION,
        "generated_at": current_timestamp(),
        "target": scan_data.get("target"),
        "status": ai_data.get("status"),
        "risk_score": ai_data.get("risk_score"),
        "reason": ai_data.get("reason"),
        "confidence": ai_data.get("confidence"),
        "threats": ai_data.get("threats", []),
        "positive_signals": ai_data.get("positive_signals", []),
        "recommendation": ai_data.get("recommendation"),
        "limitations": ai_data.get("limitations", []),
        "analysis_source": ai_data.get("analysis_source"),
        "verified_detection": ai_data.get("verified_detection", False),
        "technical_evidence": scan_data
    }


def generate_txt(report):
    """Generate a readable TXT report."""

    lines = [
        "=" * 65,
        APP_NAME,
        "ADVANCED URL SECURITY REPORT",
        "=" * 65,
        "",
        f"Generated: {report['generated_at']}",
        f"Target: {report['target']}",
        "",
        "THREAT ASSESSMENT",
        "-" * 65,
        f"Status: {report['status']}",
        f"Risk Score: {report['risk_score']}/100",
        f"Confidence: {report['confidence']}",
        "",
        "REASON",
        "-" * 65,
        str(report["reason"]),
        "",
        "THREATS"
    ]

    for item in report["threats"]:
        lines.append(f"- {item}")

    lines.extend(["", "POSITIVE SIGNALS"])

    for item in report["positive_signals"]:
        lines.append(f"- {item}")

    lines.extend([
        "",
        "RECOMMENDATION",
        "-" * 65,
        str(report["recommendation"]),
        "",
        "LIMITATIONS"
    ])

    for item in report["limitations"]:
        lines.append(f"- {item}")

    lines.extend([
        "",
        "IMPORTANT",
        "AI assessment is not verified threat intelligence.",
        "A low-risk result does not guarantee website safety.",
        "",
        "=" * 65,
        "SHERU LINK VERIFICATION",
        "VERIFY EVERYTHING. TRUST NOTHING.",
        "=" * 65
    ])

    return "\n".join(lines)


def export_report(report, formats=None):
    """Export TXT and JSON reports."""

    if not SAVE_REPORTS:
        return []

    formats = formats or ["TXT", "JSON"]

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    saved_files = []

    for file_format in formats:

        file_format = file_format.upper()

        if file_format not in ("TXT", "JSON"):
            continue

        output_file = REPORT_DIR / (
            f"SHERU_REPORT_{timestamp}.{file_format.lower()}"
        )

        if file_format == "JSON":

            with open(output_file, "w", encoding="utf-8") as file:
                json.dump(
                    report,
                    file,
                    indent=4,
                    ensure_ascii=False
                )

        elif file_format == "TXT":

            with open(output_file, "w", encoding="utf-8") as file:
                file.write(generate_txt(report))

        saved_files.append(str(output_file))

    return saved_files


def process_report(scan_data, ai_data):
    """Build, save and export a complete report."""

    report = build_report(scan_data, ai_data)

    save_history(report)

    exported = export_report(report)

    return {
        "report": report,
        "exported_files": exported
    }


def show_history():
    """Display recent scans."""

    history = load_history()

    if not history:
        print("\nNo previous scans found.")
        return

    print("\n========== SHERU SCAN HISTORY ==========\n")

    for item in reversed(history[-20:]):

        print("Target:", item["target"])
        print("Status:", item["status"])
        print("Risk:", item["risk_score"], "/100")
        print("Date:", item["timestamp"])
        print("-" * 45)


if __name__ == "__main__":

    print("\n=== SHERU REPORT ENGINE ===")

    show_history()

    print("\nReport engine loaded successfully.")
  
