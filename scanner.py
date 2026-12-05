
# ============================================================
# SHERU LINK VERIFICATION
# UNIFIED THREAT SCANNER
# ============================================================

import re
import ipaddress
import socket
import ssl
import whois
import dns.resolver
import tldextract
import idna

from urllib.parse import urlsplit, parse_qsl
from difflib import SequenceMatcher

from config import (
    MAX_URL_LENGTH,
    REQUEST_TIMEOUT,
    ENABLE_DNS_ANALYSIS,
    ENABLE_SSL_ANALYSIS,
    ENABLE_WHOIS_ANALYSIS,
    ENABLE_PHISHING_DETECTION
)


BRANDS = [
    "google", "microsoft", "apple", "amazon",
    "paypal", "facebook", "instagram", "netflix",
    "telegram", "whatsapp", "binance", "steam"
]

SUSPICIOUS_WORDS = [
    "login", "verify", "account", "password",
    "wallet", "secure", "update", "signin",
    "payment", "bank", "confirm", "free"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy"
]


def normalize_url(url):

    if not isinstance(url, str):
        raise ValueError("URL must be text.")

    url = url.strip()

    if not url or len(url) > MAX_URL_LENGTH:
        raise ValueError("Invalid URL length.")

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("URL contains control characters.")

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlsplit(url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Unsupported URL scheme.")

    if not parsed.hostname:
        raise ValueError("Hostname missing.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are rejected.")

    try:
        parsed.port
        hostname = idna.encode(
            parsed.hostname,
            uts46=True
        ).decode("ascii").lower()
    except (ValueError, idna.IDNAError):
        raise ValueError("Invalid hostname or port.")

    if not hostname:
        raise ValueError("Invalid hostname.")

    netloc = hostname

    if parsed.port:
        netloc += f":{parsed.port}"

    return parsed._replace(netloc=netloc).geturl()


def get_domain(hostname):

    extracted = tldextract.extract(
        hostname,
        include_psl_private_domains=True
    )

    if not extracted.suffix:
        return hostname

    return f"{extracted.domain}.{extracted.suffix}"


def inspect_url(url):

    parsed = urlsplit(url)
    hostname = parsed.hostname or ""
    domain = get_domain(hostname)

    findings = []

    if len(url) > 150:
        findings.append("UNUSUALLY_LONG_URL")

    if hostname.count(".") >= 4:
        findings.append("EXCESSIVE_SUBDOMAINS")

    if "@" in url:
        findings.append("AT_SYMBOL_IN_URL")

    if hostname.startswith("xn--") or ".xn--" in hostname:
        findings.append("PUNYCODE_DOMAIN")

    if hostname in SHORTENERS:
        findings.append("URL_SHORTENER")

    for word in SUSPICIOUS_WORDS:
        if word in url.lower():
            findings.append(f"SUSPICIOUS_KEYWORD:{word}")

    for brand in BRANDS:

        root = domain.split(".")[0]

        if brand in root and root != brand:
            findings.append(f"POSSIBLE_BRAND_IMPERSONATION:{brand}")

        elif (
            SequenceMatcher(None, root, brand).ratio() >= 0.85
            and root != brand
        ):
            findings.append(f"POSSIBLE_LOOKALIKE_DOMAIN:{brand}")

    try:
        ip = ipaddress.ip_address(hostname)

        if not ip.is_global:
            findings.append("NON_PUBLIC_IP_ADDRESS")
        else:
            findings.append("IP_ADDRESS_HOST")
    except ValueError:
        pass

    return {
        "hostname": hostname,
        "registered_domain": domain,
        "scheme": parsed.scheme,
        "path": parsed.path,
        "query_parameters": len(
            parse_qsl(parsed.query, keep_blank_values=True)
        ),
        "findings": sorted(set(findings))
    }



def inspect_dns(hostname):

    result = {}

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.timeout = 3
    resolver.lifetime = REQUEST_TIMEOUT

    for record_type in ["A", "AAAA", "MX", "NS", "TXT"]:
        try:
            answers = resolver.resolve(hostname, record_type)

            result[record_type] = [
                answer.to_text() for answer in answers
            ]

        except Exception as error:
            result[record_type] = []
            result[f"{record_type}_error"] = str(error)

    return result



def inspect_ssl(hostname, port=443):

    context = ssl.create_default_context()

    try:
        with socket.create_connection(
            (hostname, port),
            timeout=REQUEST_TIMEOUT
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secured:

                certificate = secured.getpeercert()

                return {
                    "status": "VALID",
                    "tls_version": secured.version(),
                    "subject": str(certificate.get("subject")),
                    "issuer": str(certificate.get("issuer")),
                    "expires": certificate.get("notAfter")
                }

    except Exception as error:

        return {
            "status": "UNAVAILABLE_OR_INVALID",
            "error": str(error)
        }


def inspect_whois(domain):

    try:
        data = whois.whois(domain)

        creation_date = data.creation_date

        if isinstance(creation_date, list):
            creation_date = next(
                (item for item in creation_date if item),
                None
            )

        age_days = None

        if creation_date:
            from datetime import datetime, timezone

            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(
                    tzinfo=timezone.utc
                )

            age_days = (
                datetime.now(timezone.utc) - creation_date
            ).days

        return {
            "status": "SUCCESS",
            "registrar": data.registrar,
            "creation_date": str(creation_date),
            "age_days": age_days,
            "nameservers": list(data.name_servers or [])
            if isinstance(data.name_servers, (list, tuple, set))
            else data.name_servers
        }

    except Exception as error:

        return {
            "status": "UNAVAILABLE",
            "error": str(error)
        }


def scan_url(target):

    url = normalize_url(target)
    parsed = urlsplit(url)

    hostname = parsed.hostname
    domain = get_domain(hostname)

    report = {
        "target": url,
        "url_analysis": inspect_url(url),
        "dns": None,
        "ssl": None,
        "whois": None,
        "status": "COMPLETED"
    }

    if ENABLE_DNS_ANALYSIS:
        report["dns"] = inspect_dns(domain)

    if ENABLE_SSL_ANALYSIS and parsed.scheme == "https":
        report["ssl"] = inspect_ssl(hostname)

    if ENABLE_WHOIS_ANALYSIS:
        report["whois"] = inspect_whois(domain)

    return report


if __name__ == "__main__":

    print("\nSHERU UNIFIED THREAT SCANNER")
    print("=" * 40)

    target = input("\n[+] Enter URL: ")

    try:
        result = scan_url(target)

        import json

        print(json.dumps(
            result,
            indent=4,
            default=str
        ))

    except Exception as error:
        print("\n[!] SCAN FAILED:", error)
