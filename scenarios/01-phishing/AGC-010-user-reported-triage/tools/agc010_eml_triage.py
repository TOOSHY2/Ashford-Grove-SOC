#!/usr/bin/env python3
"""
AGC-010 Blue Team EML Forensic Triage Analyzer
Safely inspects a user-reported RFC 822 (.eml) file offline without fetching URLs.
Computes SHA-256, audits SPF/DKIM/DMARC headers, detects lookalike domains,
defangs URLs/IPs, correlates against Ashford Grove campaign IOCs, and exports
a structured JSON IOC bundle for containment.
"""

import argparse
import email
import hashlib
import json
import re
import sys
from email import policy
from pathlib import Path
from urllib.parse import urlparse

LEGIT_DOMAINS = {"ashfordgrove.local", "ashfordgrove.com"}
KNOWN_CAMPAIGN_IPS = {"10.10.40.10"}
URL_REGEX = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def defang_url(url: str) -> str:
    return (
        url.replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace(".", "[.]")
    )


def defang_ip(ip: str) -> str:
    return ip.replace(".", "[.]")


def normalize_homoglyphs(domain: str) -> str:
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})
    return domain.lower().translate(table)


def extract_domain(addr_header: str) -> str:
    match = re.search(r"@([A-Za-z0-9.-]+)", addr_header or "")
    return match.group(1).lower() if match else ""


def analyze_eml(eml_path: Path) -> dict:
    raw_bytes = eml_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    sender = str(msg.get("From", ""))
    return_path = str(msg.get("Return-Path", ""))
    reply_to = str(msg.get("Reply-To", ""))
    recipient = str(msg.get("To", ""))
    subject = str(msg.get("Subject", ""))
    message_id = str(msg.get("Message-ID", ""))
    auth_results = str(msg.get("Authentication-Results", ""))
    x_orig_ip = str(msg.get("X-Originating-IP", ""))
    user_note = str(msg.get("X-User-Report-Note", ""))

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body += part.get_content() or ""
    else:
        body = msg.get_content() or ""

    sender_domain = extract_domain(sender)
    return_domain = extract_domain(return_path)

    findings = []
    score = 0

    # 1. Authentication header checks
    auth_lower = auth_results.lower()
    if "spf=fail" in auth_lower or "spf=softfail" in auth_lower:
        findings.append("SPF FAILED — Sending IP is unauthorized for sender domain.")
        score += 25
    if "dkim=none" in auth_lower or "dkim=fail" in auth_lower:
        findings.append("DKIM MISSING/FAILED — Message lacks cryptographic signature.")
        score += 15
    if "dmarc=fail" in auth_lower:
        findings.append("DMARC FAILED — Alignment check failed for From domain.")
        score += 20

    # 2. Lookalike / Homoglyph domain detection
    if sender_domain and sender_domain not in LEGIT_DOMAINS:
        norm = normalize_homoglyphs(sender_domain)
        if norm in LEGIT_DOMAINS:
            findings.append(
                f"HOMOGLYPH LOOKALIKE DETECTED — '{sender_domain}' mimics '{norm}'."
            )
            score += 30

    # 3. Return-Path / From mismatch check
    if return_domain and sender_domain and return_domain != sender_domain:
        findings.append(
            f"HEADER MISMATCH — Return-Path ({return_domain}) != From ({sender_domain})."
        )
        score += 10

    # 4. Extract URLs & originating IPs safely (offline)
    raw_urls = URL_REGEX.findall(body)
    defanged_urls = [defang_url(u) for u in raw_urls]
    ips_found = sorted(set(IP_REGEX.findall(x_orig_ip + " " + body)))

    for u in raw_urls:
        host = urlparse(u).hostname or ""
        if IP_REGEX.fullmatch(host):
            findings.append(
                f"RAW IP PHISHING URL — Embedded link points to raw IP {defang_ip(host)}."
            )
            score += 20

    correlated_ips = [ip for ip in ips_found if ip in KNOWN_CAMPAIGN_IPS]
    if correlated_ips:
        findings.append(
            "CAMPAIGN CORRELATION — Matches active Ashford Grove threat actor "
            f"infrastructure ({', '.join(defang_ip(i) for i in correlated_ips)}) "
            "seen in AGC-001 through AGC-009."
        )
        score += 15

    risk_score = min(score, 100)
    verdict = "CONFIRMED PHISHING (HIGH RISK)" if risk_score >= 70 else "SUSPICIOUS"

    return {
        "file": str(eml_path.name),
        "sha256": sha256,
        "size_bytes": len(raw_bytes),
        "headers": {
            "from": sender,
            "return_path": return_path,
            "reply_to": reply_to,
            "to": recipient,
            "subject": subject,
            "message_id": message_id,
            "x_originating_ip": x_orig_ip,
            "user_report_note": user_note,
        },
        "iocs_defanged": {
            "sender_domain": sender_domain.replace(".", "[.]"),
            "ips": [defang_ip(i) for i in ips_found],
            "urls": defanged_urls,
        },
        "findings": findings,
        "risk_score": risk_score,
        "verdict": verdict,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Ashford Grove SOC — Offline EML Forensic Triage Analyzer"
    )
    parser.add_argument("eml_file", type=Path, help="Path to user-reported .eml file")
    parser.add_argument(
        "--export-json",
        type=Path,
        default=None,
        help="Optional path to export IOC bundle JSON",
    )
    args = parser.parse_args()

    if not args.eml_file.exists():
        print(f"[ERROR] File not found: {args.eml_file}", file=sys.stderr)
        return 1

    report = analyze_eml(args.eml_file)

    print("=" * 68)
    print("  ASHFORD GROVE SOC — OFFLINE PHISHING EML FORENSIC TRIAGE (AGC-010)")
    print("=" * 68)
    print(f"  File       : {report['file']} ({report['size_bytes']} bytes)")
    print(f"  SHA-256    : {report['sha256']}")
    print(f"  From       : {report['headers']['from']}")
    print(f"  To         : {report['headers']['to']}")
    print(f"  Subject    : {report['headers']['subject']}")
    print(f"  Orig IP    : {report['headers']['x_originating_ip']}")
    print("-" * 68)
    print("  [DEFANGED IOCs]")
    print(f"  Domain     : {report['iocs_defanged']['sender_domain']}")
    print(f"  IPs        : {', '.join(report['iocs_defanged']['ips'])}")
    for u in report["iocs_defanged"]["urls"]:
        print(f"  URL        : {u}")
    print("-" * 68)
    print("  [FORENSIC FINDINGS]")
    for idx, item in enumerate(report["findings"], 1):
        print(f"  {idx}. {item}")
    print("-" * 68)
    print(f"  RISK SCORE : {report['risk_score']} / 100")
    print(f"  VERDICT    : {report['verdict']}")
    print("=" * 68)

    if args.export_json:
        args.export_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[+] IOC bundle exported to: {args.export_json}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
