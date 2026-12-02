#!/usr/bin/env python3
"""
Tool Name   : ioc_extractor.py
Category    : IOC Extractor (S&A Phase 1 - Task 2)
Description : Extracts, classifies, deduplicates, and optionally defangs
              Indicators of Compromise (IPv4, Domains, URLs, Emails,
              MD5/SHA1/SHA256 Hashes, and CVEs) from log files or raw text.
Usage       : python3 ioc_extractor.py -f <input_file> [--defang] [--exclude-private] [-o <output.json>]
"""

import argparse
import ipaddress
import json
import os
import re
import sys
from typing import Dict, List


# --- Regular Expression Patterns for Common IOCs ---
IOC_PATTERNS = {
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"),
    "url": re.compile(r"\bhttps?://[^\s\"'<>\]\)]+", re.IGNORECASE),
    "email": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|local|xyz|top|info|biz|co|uk|eg)\b", re.IGNORECASE),
}


def read_input_text(file_path: str = None) -> str:
    """Reads text either from a provided file path or interactive user input."""
    if file_path:
        if not os.path.isfile(file_path):
            raise FileNotFoundError(f"Input file does not exist: {file_path}")
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()

    print("No input file specified. Paste text/logs below (type 'END' on a new line when finished):")
    lines = []
    while True:
        try:
            line = input()
            if line.strip() == "END":
                break
            lines.append(line)
        except EOFError:
            break
    return "\n".join(lines)


def is_private_ip(ip_str: str) -> bool:
    """Checks whether an IPv4 address is private, loopback, or reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
    except ValueError:
        return False


def defang_indicator(value: str) -> str:
    """Defangs URLs, domains, emails, and IPs to prevent accidental clicks."""
    defanged = value.replace("http://", "hxxp://").replace("https://", "hxxps://")
    defanged = defanged.replace(".", "[.]").replace("@", "[@]")
    return defanged


def extract_iocs(text: str, exclude_private: bool = False, defang: bool = False) -> Dict[str, List[str]]:
    """Extracts and deduplicates all IOC categories from raw text."""
    results: Dict[str, List[str]] = {}

    for ioc_type, pattern in IOC_PATTERNS.items():
        raw_matches = pattern.findall(text)
        unique_sorted = sorted(set(m.upper() if ioc_type == "cve" else m for m in raw_matches))

        # Filter out private/loopback IPs if requested
        if ioc_type == "ipv4" and exclude_private:
            unique_sorted = [ip for ip in unique_sorted if not is_private_ip(ip)]

        # Apply defanging if requested
        if defang and ioc_type in {"ipv4", "url", "email", "domain"}:
            unique_sorted = [defang_indicator(item) for item in unique_sorted]

        results[ioc_type] = unique_sorted

    return results


def display_report(iocs: Dict[str, List[str]]) -> None:
    """Prints a clean, human-readable summary of extracted IOCs."""
    total_count = sum(len(items) for items in iocs.values())
    print("\n" + "=" * 60)
    print(f"  IOC EXTRACTION REPORT (Total Unique Indicators: {total_count})")
    print("=" * 60)

    if total_count == 0:
        print("  No Indicators of Compromise were found in the provided input.")
        return

    for category, items in iocs.items():
        print(f"\n[{category.upper()}] ({len(items)} found):")
        if items:
            for item in items:
                print(f"  - {item}")
        else:
            print("  - None")
    print("\n" + "=" * 60)


def save_json_report(iocs: Dict[str, List[str]], output_path: str) -> None:
    """Exports extracted IOCs to a structured JSON file."""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(iocs, f, indent=4)
    print(f"[INFO] JSON report successfully saved to: {output_path}")


def parse_arguments() -> argparse.Namespace:
    """Configures and parses command-line arguments."""
    parser = argparse.ArgumentParser(
        description="IOC Extractor - Extract and defang threat indicators from logs or text.",
        epilog="Example: python3 ioc_extractor.py -f access.log --exclude-private --defang -o iocs.json",
    )
    parser.add_argument("-f", "--file", help="Path to input log or text file")
    parser.add_argument("-o", "--output", help="Path to save extracted IOCs as JSON")
    parser.add_argument("--defang", action="store_true", help="Defang IPs, URLs, domains, and emails for safe reporting")
    parser.add_argument("--exclude-private", action="store_true", help="Exclude private/loopback IPv4 addresses")
    return parser.parse_args()


def main() -> None:
    args = parse_arguments()
    try:
        raw_text = read_input_text(args.file)
        if not raw_text.strip():
            print("[ERROR] Input content is empty. Nothing to analyze.", file=sys.stderr)
            sys.exit(1)

        extracted = extract_iocs(
            text=raw_text,
            exclude_private=args.exclude_private,
            defang=args.defang,
        )
        display_report(extracted)

        if args.output:
            save_json_report(extracted, args.output)

    except FileNotFoundError as fnf_err:
        print(f"[ERROR] {fnf_err}", file=sys.stderr)
        sys.exit(1)
    except PermissionError as perm_err:
        print(f"[ERROR] Permission denied: {perm_err}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(f"[ERROR] Unexpected error occurred: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()