#!/bin/bash

# Linux Log Analyzer - Mini Project

if [[ $EUID -ne 0 ]]; then
    echo "Please run with administrator privileges:"
    echo "sudo ./loganalyzer.sh"
    exit 1
fi

mkdir -p reports

LOG_FILE="reports/todays-logs.txt"
REPORT="reports/latest-report.txt"

clear

echo "=========================================="
echo "          LINUX LOG ANALYZER"
echo "=========================================="
echo
echo "[1/4] Collecting today's system logs..."

if ! journalctl --since today --no-pager -o short-iso > "$LOG_FILE"; then
    echo "Log collection failed."
    exit 1
fi

TOTAL=$(wc -l < "$LOG_FILE")

read -r -p "Enter a custom keyword to search for (press Enter to skip): " CUSTOM_KEYWORD
CUSTOM_MATCHES=0
if [[ -n "$CUSTOM_KEYWORD" ]]; then
    CUSTOM_MATCHES=$(grep -oiF -- "$CUSTOM_KEYWORD" "$LOG_FILE" | wc -l | tr -d '[:space:]')
fi

echo "[2/4] Analyzing log entries..."

ERRORS=$(grep -ciE '\*ERROR\*|(^|[[:space:]])(error|critical|fatal)([[:space:]:]|$)' "$LOG_FILE" || true)

# Find the 10 most frequent error messages.
mapfile -t TOP_ERRORS < <(
    grep -iE '\*ERROR\*|(^|[[:space:]])(error|critical|fatal)([[:space:]:]|$)' "$LOG_FILE" |
    sed -E 's/^[^ ]+ [^ ]+ [^:]+: //' |
    sort | uniq -c | sort -nr | head -10
)

WARNINGS=$(grep -ciE '\*WARNING\*|(^|[[:space:]])(warning|warn)([[:space:]:]|$)' "$LOG_FILE" || true)

AUTH_FAILURES=$(grep -ciE 'failed password|authentication failure|failed login|invalid user' "$LOG_FILE" || true)

# Group SSH failed-password attempts by username and IP address.
declare -A LOGIN_GROUPS

while IFS= read -r line; do
    if [[ "$line" =~ Failed\ password\ for\ (invalid\ user\ )?([^[:space:]]+)\ from\ ([0-9.]+) ]]; then
        username="${BASH_REMATCH[2]}"
        ip="${BASH_REMATCH[3]}"
        key="$username|$ip"
        LOGIN_GROUPS["$key"]=$(( ${LOGIN_GROUPS["$key"]:-0} + 1 ))
    fi
done < <(grep -i 'Failed password for' "$LOG_FILE")

echo "[3/4] Examining network-related events..."

mapfile -t IPS < <(
    grep -iE 'sshd|authentication|failed password|invalid user|accepted password|connection from|remote address' "$LOG_FILE" |
    grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' |
    grep -vE '^(0\.0\.0\.0|127\.)' |
    sort -u
)

echo "[4/4] Generating report..."

{
    echo "=========================================="
    echo "          LINUX LOG ANALYZER"
    echo "=========================================="
    echo "Generated: $(date)"
    echo "Analysis period: Today (local system time)"
    echo
    echo "SYSTEM SUMMARY"
    echo "------------------------------------------"
    echo "Total log entries: $TOTAL"
    echo "Error-related matches: $ERRORS"
    echo "Warning-related matches: $WARNINGS"
    echo "Authentication failures: $AUTH_FAILURES"
    echo "Custom keyword occurrences: $CUSTOM_MATCHES"
    echo "Custom keyword: ${CUSTOM_KEYWORD:-Not specified}"
    echo "Unique relevant IP addresses: ${#IPS[@]}"
    echo
    echo "RELEVANT IP ADDRESSES"
    echo "------------------------------------------"

    if [[ ${#IPS[@]} -gt 0 ]]; then
        printf '%s\n' "${IPS[@]}"
    else
        echo "No relevant IP addresses found."
    fi

    echo
    echo "ERROR-RELATED LOG ENTRIES"
    echo "------------------------------------------"
    grep -inE '\*ERROR\*|(^|[[:space:]])(error|critical|fatal)([[:space:]:]|$)' "$LOG_FILE" || echo "No matching entries."

    echo
    echo "TOP 10 MOST FREQUENT ERROR MESSAGES"
    echo "------------------------------------------"
    if [[ ${#TOP_ERRORS[@]} -gt 0 ]]; then
        printf '%s\n' "${TOP_ERRORS[@]}"
    else
        echo "No error messages found."
    fi

    echo
    echo "AUTHENTICATION FAILURE ENTRIES"
    echo "------------------------------------------"
    grep -inE 'failed password|authentication failure|failed login|invalid user' "$LOG_FILE" || echo "No matching entries."

    echo
    echo "REPEATED LOGIN FAILURES (USERNAME + IP)"
    echo "------------------------------------------"
    if [[ ${#LOGIN_GROUPS[@]} -gt 0 ]]; then
        for key in "\${!LOGIN_GROUPS[@]}"; do
            IFS='|' read -r username ip <<< "$key"
            printf "Username: %-20s IP: %-16s Attempts: %s\n" "$username" "$ip" "\${LOGIN_GROUPS[$key]}"
        done | sort -t ':' -k 4,4nr
    else
        echo "No SSH failed-password attempts found."
    fi

    echo
    echo "CUSTOM KEYWORD MATCHES"
    echo "------------------------------------------"
    if [[ -n "$CUSTOM_KEYWORD" ]]; then
        grep -inF -- "$CUSTOM_KEYWORD" "$LOG_FILE" || echo "No matching entries."
    else
        echo "Custom search skipped."
    fi

    echo
    echo "=========================================="
    echo "             END OF REPORT"
    echo "=========================================="

} > "$REPORT"

echo
echo "=========================================="
echo "          ANALYSIS SUMMARY"
echo "=========================================="
echo "Total entries:             $TOTAL"
echo "Error-related matches:     $ERRORS"
echo "Warning-related matches:   $WARNINGS"
echo "Authentication failures:   $AUTH_FAILURES"
echo "Custom keyword occurrences: $CUSTOM_MATCHES"
echo "Relevant unique IPs:       ${#IPS[@]}"
echo "=========================================="
echo
python3 visualizer.py
echo "Report saved to: $REPORT"
echo "=========================================="
