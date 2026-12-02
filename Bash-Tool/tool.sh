#!/usr/bin/env bash
# ==============================================================================
# Tool Name   : recon_tool.sh
# Category    : Recon Automation Tool (S&A Phase 1 - Task 1)
# Description : Automates basic web reconnaissance including DNS resolution,
#               HTTP response header inspection, security header checks,
#               robots.txt retrieval, and common endpoint enumeration.
# Usage       : ./recon_tool.sh -u <target_url> [-w <wordlist>] [-o <output_file>]
# ==============================================================================

set -o pipefail

# --- Terminal Color Codes for Clear Output ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# --- Default Variables ---
TARGET_URL=""
WORDLIST=""
OUTPUT_FILE=""

# --- Help / Usage Function ---
show_help() {
    cat << EOF
Usage: $(basename "$0") [OPTIONS]

Automated Web Reconnaissance & Endpoint Discovery Tool

Options:
  -u <url>        Target URL (e.g., http://example.com or https://target.local)
  -w <wordlist>   Optional path to a custom directory/endpoint wordlist
  -o <file>       Optional output file path to save the recon report
  -h              Display this help message and exit

Examples:
  $(basename "$0") -u http://testphp.vulnweb.com
  $(basename "$0") -u https://example.com -w /usr/share/wordlists/dirb/common.txt -o recon_report.txt
EOF
}

# --- Logging Helper (prints to console and optionally appends to file) ---
log_msg() {
    local plain_text
    echo -e "$1"
    if [[ -n "$OUTPUT_FILE" ]]; then
        plain_text=$(echo -e "$1" | sed 's/\x1b\[[0-9;]*m//g')
        echo "$plain_text" >> "$OUTPUT_FILE"
    fi
}

# --- Dependency Check ---
check_dependencies() {
    if ! command -v curl &> /dev/null; then
        echo -e "${RED}[ERROR] 'curl' is required but not installed. Install it using: sudo apt install curl${NC}" >&2
        exit 1
    fi
}

# --- Parse Command-Line Arguments ---
while getopts ":u:w:o:h" opt; do
    case ${opt} in
        u) TARGET_URL="$OPTARG" ;;
        w) WORDLIST="$OPTARG" ;;
        o) OUTPUT_FILE="$OPTARG" ;;
        h) show_help; exit 0 ;;
        \?)
            echo -e "${RED}[ERROR] Invalid option: -$OPTARG${NC}" >&2
            show_help
            exit 1
            ;;
        :)
            echo -e "${RED}[ERROR] Option -$OPTARG requires an argument.${NC}" >&2
            show_help
            exit 1
            ;;
    esac
done

# --- Check Required Tools ---
check_dependencies

# --- Interactive Fallback if Target URL Not Provided via CLI ---
if [[ -z "$TARGET_URL" ]]; then
    read -rp "Enter target URL (e.g., http://example.com): " TARGET_URL
fi

# --- Validate Target URL ---
if [[ -z "$TARGET_URL" ]]; then
    echo -e "${RED}[ERROR] Target URL cannot be empty.${NC}" >&2
    exit 1
fi

if [[ ! "$TARGET_URL" =~ ^https?:// ]]; then
    echo -e "${YELLOW}[WARN] Missing scheme. Prepending 'http://' to target.${NC}"
    TARGET_URL="http://${TARGET_URL}"
fi

# Strip trailing slash for consistent path joining
TARGET_URL="${TARGET_URL%/}"

# --- Validate Custom Wordlist if Specified ---
if [[ -n "$WORDLIST" && ! -f "$WORDLIST" ]]; then
    echo -e "${RED}[ERROR] Wordlist file not found: $WORDLIST${NC}" >&2
    exit 1
fi

# --- Initialize Output File if Requested ---
if [[ -n "$OUTPUT_FILE" ]]; then
    if ! : > "$OUTPUT_FILE" 2>/dev/null; then
        echo -e "${RED}[ERROR] Cannot write to output file: $OUTPUT_FILE${NC}" >&2
        exit 1
    fi
fi

# Extract hostname from URL for DNS lookup
DOMAIN=$(echo "$TARGET_URL" | awk -F[/:] '{print $4}')

log_msg "${BLUE}============================================================${NC}"
log_msg "${BLUE}  RECON AUTOMATION REPORT - $(date '+%Y-%m-%d %H:%M:%S')${NC}"
log_msg "${BLUE}  Target: ${TARGET_URL}${NC}"
log_msg "${BLUE}============================================================${NC}\n"

# --- Step 1: DNS Resolution ---
log_msg "${YELLOW}[1] DNS Resolution for ${DOMAIN}:${NC}"
if command -v host &> /dev/null; then
    DNS_INFO=$(host "$DOMAIN" 2>/dev/null)
    if [[ $? -eq 0 ]]; then
        log_msg "$DNS_INFO\n"
    else
        log_msg "${RED}  Could not resolve domain via 'host'.${NC}\n"
    fi
elif command -v getent &> /dev/null; then
    DNS_INFO=$(getent hosts "$DOMAIN" 2>/dev/null)
    log_msg "${DNS_INFO:-  No DNS records found.}\n"
else
    log_msg "  DNS lookup utilities unavailable; skipping.\n"
fi

# --- Step 2: HTTP Response & Server Header Analysis ---
log_msg "${YELLOW}[2] HTTP Response & Technology Headers:${NC}"
HEADERS=$(curl -s -I -L --max-time 10 "$TARGET_URL")
if [[ -z "$HEADERS" ]]; then
    log_msg "${RED}[ERROR] Failed to connect to ${TARGET_URL}. Host may be unreachable.${NC}"
    exit 1
fi
log_msg "$HEADERS"

# --- Step 3: Security Headers Check ---
log_msg "${YELLOW}[3] Security Header Audit:${NC}"
SEC_HEADERS=("Strict-Transport-Security" "Content-Security-Policy" "X-Frame-Options" "X-Content-Type-Options" "Referrer-Policy")
for hdr in "${SEC_HEADERS[@]}"; do
    if echo "$HEADERS" | grep -qi "^${hdr}:"; then
        log_msg "  ${GREEN}[PRESENT]${NC} $hdr"
    else
        log_msg "  ${RED}[MISSING]${NC} $hdr"
    fi
done
log_msg ""

# --- Step 4: Check robots.txt ---
log_msg "${YELLOW}[4] Checking robots.txt:${NC}"
ROBOTS_CODE=$(curl -s -o /tmp/recon_robots.tmp -w "%{http_code}" --max-time 8 "${TARGET_URL}/robots.txt")
if [[ "$ROBOTS_CODE" == "200" ]]; then
    log_msg "  ${GREEN}[FOUND - HTTP 200]${NC} ${TARGET_URL}/robots.txt"
    head -n 20 /tmp/recon_robots.tmp | while IFS= read -r line; do
        log_msg "    $line"
    done
else
    log_msg "  Not found (HTTP $ROBOTS_CODE)"
fi
rm -f /tmp/recon_robots.tmp
log_msg ""

# --- Step 5: Directory & Endpoint Enumeration ---
log_msg "${YELLOW}[5] Endpoint & Directory Enumeration:${NC}"
DEFAULT_PATHS=("admin" "login" "dashboard" "api" "api/v1" "backup" "config" "uploads" "sitemap.xml" ".env" ".git/HEAD" "server-status")

enumerate_path() {
    local path="$1"
    path="${path#/}" # remove leading slash if present
    local code
    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 6 "${TARGET_URL}/${path}")
    case "$code" in
        200)
            log_msg "  ${GREEN}[200 OK]${NC}        /${path}"
            ;;
        301|302)
            log_msg "  ${BLUE}[$code REDIRECT]${NC}  /${path}"
            ;;
        401|403)
            log_msg "  ${YELLOW}[$code RESTRICTED]${NC}/${path}"
            ;;
    esac
}

if [[ -n "$WORDLIST" ]]; then
    log_msg "  Using wordlist: $WORDLIST"
    while IFS= read -r word || [[ -n "$word" ]]; do
        # Skip empty lines and comments
        [[ -z "$word" || "$word" =~ ^# ]] && continue
        enumerate_path "$word"
    done < "$WORDLIST"
else
    log_msg "  Using built-in common endpoint list (${#DEFAULT_PATHS[@]} paths):"
    for item in "${DEFAULT_PATHS[@]}"; do
        enumerate_path "$item"
    done
fi

log_msg "\n${GREEN}[DONE] Recon scan completed.${NC}"
[[ -n "$OUTPUT_FILE" ]] && echo -e "${BLUE}[INFO] Report saved to: ${OUTPUT_FILE}${NC}"