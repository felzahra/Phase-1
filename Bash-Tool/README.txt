# Bash Recon Automation Tool (`tool.sh`)

## Tool Name
Recon Automation & Endpoint Discovery Tool (`tool.sh`)

## Objective
Automate initial web reconnaissance tasks—including DNS resolution, HTTP/HTTPS response header inspection, security header checks, `robots.txt` retrieval, and common endpoint/directory enumeration—in a structured and repeatable way.

## Features
* Accepts target URL via CLI (`-u`), custom wordlist (`-w`), and output report path (`-o`), with an interactive prompt fallback.
* Resolves target domain DNS records and inspects HTTP response headers.
* Audits common HTTP security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`).
* Checks `robots.txt` and enumerates common or custom paths while classifying status codes (`200`, `301/302`, `401/403`).
* Includes `-h` help menu and input/dependency validation.

## Requirements
* Linux / Unix-like shell environment (`bash`)
* `curl` installed
* Optional: `host` or `getent` for DNS resolution, and a custom wordlist file

## How to Run
```bash
chmod +x tool.sh
./tool.sh -h
./tool.sh -u [http://testphp.vulnweb.com](http://testphp.vulnweb.com) -o recon_output.txt



Example Usage

./tool.sh -u [https://example.com](https://example.com) -w /usr/share/wordlists/dirb/common.txt -o recon_output.txt

Example Output

============================================================
  RECON AUTOMATION REPORT - 2026-12-02 10:00:00
  Target: [http://testphp.vulnweb.com](http://testphp.vulnweb.com)
============================================================

[1] DNS Resolution for testphp.vulnweb.com:
...
[2] HTTP Response & Technology Headers:
...
[3] Security Header Audit:
  [MISSING] Strict-Transport-Security
...



Challenges Faced
Handling URLs passed without an explicit http:// or https:// scheme and trailing slashes consistently during endpoint requests.

Avoiding false noise from unreachable hosts or missing optional utilities by adding timeout and dependency checks.

Future Improvements
Add multi-threaded / parallel path scanning to speed up large wordlists.

Add support for exporting results in JSON or CSV format alongside plain text.

Add optional SSL/TLS certificate expiry and cipher inspection.


