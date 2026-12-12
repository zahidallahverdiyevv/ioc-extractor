#!/usr/bin/env python3
"""
IOC Extractor - pull Indicators of Compromise out of threat reports, emails and logs.

Extracts: IPv4 addresses, domains, URLs, email addresses, MD5 / SHA1 / SHA256 hashes, CVE IDs.
Handles defanged indicators (hxxp://, example[.]com, 1.2.3[.]4) and can defang output for safe sharing.
"""
import argparse
import csv
import ipaddress
import json
import re
import sys

PATTERNS = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>()]+", re.I),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b"),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "domain": re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"),
}

# Common file extensions that look like TLDs and would create false-positive domains
FAKE_TLDS = {"exe", "dll", "txt", "log", "pdf", "doc", "docx", "xls", "xlsx", "zip", "rar",
             "png", "jpg", "jpeg", "gif", "py", "js", "json", "csv", "html", "php", "bat", "ps1", "sh"}


def refang(text: str) -> str:
    """Turn defanged indicators back into their normal form so they can be matched."""
    replacements = [
        (r"hxxps", "https"), (r"hxxp", "http"), (r"fxp", "ftp"),
        (r"\[\.\]", "."), (r"\(\.\)", "."), (r"\{\.\}", "."), (r"\[dot\]", "."),
        (r"\[:\]", ":"), (r"\[at\]", "@"), (r"\[@\]", "@"),
    ]
    for pattern, repl in replacements:
        text = re.sub(pattern, repl, text, flags=re.I)
    return text


def defang(value: str) -> str:
    """Make an indicator non-clickable for safe sharing in reports and tickets."""
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    return value.replace(".", "[.]").replace("@", "[@]")


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def is_private_ip(value: str) -> bool:
    ip = ipaddress.IPv4Address(value)
    return ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast


def extract(text: str, include_private: bool = False) -> dict:
    text = refang(text)
    found = {key: set() for key in PATTERNS}

    for key, pattern in PATTERNS.items():
        for match in pattern.findall(text):
            found[key].add(match.rstrip(".,;:"))

    # Validate IPs and drop private ranges unless asked
    found["ipv4"] = {ip for ip in found["ipv4"]
                     if is_valid_ip(ip) and (include_private or not is_private_ip(ip))}

    # Hash lengths overlap with nothing, but a SHA256 contains no shorter match because of \b
    # Domains: remove ones that are really file names, IPs or parts of emails/URLs
    email_domains = {e.split("@", 1)[1].lower() for e in found["email"]}
    cleaned = set()
    for d in found["domain"]:
        tld = d.rsplit(".", 1)[-1].lower()
        if tld in FAKE_TLDS or tld.isdigit():
            continue
        cleaned.add(d.lower())
    found["domain"] = cleaned | email_domains
    found["cve"] = {c.upper() for c in found["cve"]}

    return {k: sorted(v) for k, v in found.items() if v}


def main():
    parser = argparse.ArgumentParser(description="Extract IOCs from text, reports and logs.")
    parser.add_argument("input", nargs="?", help="Input file (reads stdin if omitted)")
    parser.add_argument("-f", "--format", choices=["table", "json", "csv"], default="table")
    parser.add_argument("-o", "--output", help="Write result to a file")
    parser.add_argument("--defang", action="store_true", help="Defang indicators in the output")
    parser.add_argument("--include-private", action="store_true", help="Keep private/internal IPs")
    args = parser.parse_args()

    text = open(args.input, encoding="utf-8", errors="ignore").read() if args.input else sys.stdin.read()
    iocs = extract(text, args.include_private)
    if args.defang:
        iocs = {k: [defang(v) if k in ("url", "domain", "ipv4", "email") else v for v in vals]
                for k, vals in iocs.items()}

    out = open(args.output, "w", newline="", encoding="utf-8") if args.output else sys.stdout
    if args.format == "json":
        json.dump(iocs, out, indent=2)
        out.write("\n")
    elif args.format == "csv":
        writer = csv.writer(out)
        writer.writerow(["type", "value"])
        for kind, values in iocs.items():
            for v in values:
                writer.writerow([kind, v])
    else:
        total = sum(len(v) for v in iocs.values())
        out.write(f"Found {total} indicators\n")
        for kind, values in iocs.items():
            out.write(f"\n[{kind.upper()}] ({len(values)})\n")
            for v in values:
                out.write(f"  {v}\n")
    if args.output:
        out.close()


if __name__ == "__main__":
    main()
