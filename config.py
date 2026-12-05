
# ============================================================
# SHERU LINK VERIFICATION
# CENTRAL CONFIGURATION SYSTEM
# ============================================================

APP_NAME = "SHERU LINK VERIFICATION"
VERSION = "2.0.0"
CODENAME = "SUPER SAIYAN"

# ---------------- OPENAI CONFIGURATION ----------------

OPENAI_API_KEY = "PASTE_YOUR_OPENAI_API_KEY_HERE"
OPENAI_MODEL = "gpt-5"

OPENAI_TIMEOUT = 40
OPENAI_MAX_RETRIES = 2

# ---------------- OPTIONAL INTELLIGENCE APIS ----------------

VIRUSTOTAL_API_KEY = ""
GOOGLE_SAFE_BROWSING_API_KEY = ""

# ---------------- FEATURE CONTROLS ----------------

ENABLE_AI_ANALYSIS = True
ENABLE_DNS_ANALYSIS = True
ENABLE_SSL_ANALYSIS = True
ENABLE_WHOIS_ANALYSIS = True
ENABLE_PHISHING_DETECTION = True
ENABLE_REPUTATION_CHECK = True

# ---------------- RISK CLASSIFICATION ----------------

RISK_LEVELS = [
    "SAFE",
    "LOWRISK",
    "MODERATE",
    "HIGHRISK",
    "MALICIOUS"
]

RISK_THRESHOLDS = {
    "SAFE": (0, 19),
    "LOWRISK": (20, 39),
    "MODERATE": (40, 59),
    "HIGHRISK": (60, 79),
    "MALICIOUS": (80, 100)
}

# ---------------- SCAN LIMITS ----------------

MAX_URL_LENGTH = 4096
MAX_REDIRECTS = 5
MAX_BATCH_URLS = 50
REQUEST_TIMEOUT = 12

# ---------------- SECURITY SETTINGS ----------------

VERIFY_SSL = True
FOLLOW_REDIRECTS = False
ALLOW_PRIVATE_NETWORKS = False

EXECUTE_REMOTE_CODE = False
DOWNLOAD_REMOTE_FILES = False

# ---------------- TERMINAL SETTINGS ----------------

SHOW_BANNER = True
ENABLE_COLORS = True
ENABLE_ANIMATION = True

TERMINAL_THEME = "CYBER_GREEN"

# ---------------- REPORT SETTINGS ----------------

SAVE_REPORTS = True
REPORT_FORMATS = ["TXT", "JSON"]

# ---------------- VALIDATION ----------------

def validate_config():

    if (
        not OPENAI_API_KEY
        or OPENAI_API_KEY == "PASTE_YOUR_OPENAI_API_KEY_HERE"
    ):
        return False, "OpenAI API key is missing."

    if not OPENAI_MODEL:
        return False, "OpenAI model is not configured."

    if MAX_URL_LENGTH <= 0:
        return False, "Invalid URL length."

    if REQUEST_TIMEOUT <= 0:
        return False, "Invalid request timeout."

    return True, "Configuration loaded successfully."


def get_config_status():

    return {
        "application": APP_NAME,
        "version": VERSION,
        "codename": CODENAME,
        "ai_enabled": ENABLE_AI_ANALYSIS,
        "dns_enabled": ENABLE_DNS_ANALYSIS,
        "ssl_enabled": ENABLE_SSL_ANALYSIS,
        "whois_enabled": ENABLE_WHOIS_ANALYSIS,
        "phishing_enabled": ENABLE_PHISHING_DETECTION,
        "reputation_enabled": ENABLE_REPUTATION_CHECK,
        "reports_enabled": SAVE_REPORTS
    }


if __name__ == "__main__":

    print("=== SHERU CONFIGURATION ===")

    status = get_config_status()

    for key, value in status.items():
        print(f"{key}: {value}")

    valid, message = validate_config()

    print("\nConfiguration:", message)
