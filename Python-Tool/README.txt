
```markdown
# Python IOC Extractor Tool (`tool.py`)

## Tool Name
IOC Extractor & Threat Indicator Analyzer (`tool.py`)

## Objective
Extract, normalize, deduplicate, filter, and safely defang Indicators of Compromise (IPv4 addresses, URLs, domains, email addresses, MD5/SHA1/SHA256 hashes, and CVEs) from log files or pasted text for faster incident triage and reporting.

## Features
* Extracts IPv4 addresses, URLs, domains, emails, MD5/SHA1/SHA256 hashes, and CVE identifiers using regular expressions.
* Deduplicates and sorts extracted indicators per category.
* Supports `--exclude-private` to filter out private, loopback, and reserved IPv4 addresses.
* Supports `--defang` (`hxxp://`, `[.]`, `[@]`) for safe inclusion in reports and tickets.
* Exports structured results to JSON (`-o`) and supports interactive input when `-f` is omitted.

## Requirements
* Python 3.8+ (uses standard library modules only: `argparse`, `ipaddress`, `json`, `os`, `re`, `sys`, `typing`)

## How to Run
```bash
python3 tool.py -h
python3 tool.py -f sample.log --exclude-private --defang -o extracted_iocs.json


Example Usage

python3 tool.py -f sample.log --exclude-private --defang -o extracted_iocs.json

Example Output

============================================================
  IOC EXTRACTION REPORT (Total Unique Indicators: 15)
============================================================

[IPV4] (2 found):
  - 185[.]220[.]101[.]4
  - 91[.]198[.]174[.]192

[CVE] (1 found):
  - CVE-2024-3094
...
[INFO] JSON report successfully saved to: extracted_iocs.json




Challenges Faced
Preventing false positives in IPv4 matching and separating internal/private IPs (10.x.x.x, 192.168.x.x) from external threat indicators.

Ensuring clean error handling for missing files, empty inputs, and permission issues.

Future Improvements
Add reputation/threat-intelligence lookup integration (via optional API keys) for flagged IPs, domains, and hashes.

Add support for additional log formats (such as Syslog, Apache/Nginx combined logs, and CSV).