# Linux Log Analyzer and System Health Monitor

A lightweight Linux command-line application that collects and analyzes daily system logs, identifies common error patterns, examines authentication and network-related events, and generates text and graphical HTML reports.

The application uses Bash for log collection and analysis and Python 3 for system health information and dashboard generation.

## Features

- Collects daily system logs using `journalctl`.
- Counts total log entries.
- Detects error-related and warning-related messages.
- Identifies authentication-failure entries.
- Groups supported SSH failed-password attempts by username and IP address.
- Searches logs for a user-provided custom keyword.
- Identifies up to 10 frequently occurring error messages.
- Extracts relevant IP addresses from selected network-related entries.
- Generates a terminal summary and detailed text report.
- Generates an HTML dashboard with CPU, RAM, disk usage and high-memory process information.

## Technologies Used

- Bash
- Python 3
- Linux `journalctl`
- `grep`, `sed`, `sort` and other standard Linux utilities
- HTML and CSS

## Requirements

- Linux with systemd and `journalctl`.
- Bash with associative-array support.
- Python 3.
- Administrator privileges for access to protected system logs.
- A web browser to view the HTML dashboard.

No external Python packages are required.

## Installation and Execution

Clone or download this repository and navigate into its directory:

    cd linux-log-analyzer

Make the main script executable:

    chmod +x loganalyzer.sh

Run the application:

    sudo ./loganalyzer.sh

When prompted, enter a custom keyword such as `error`, or press Enter to skip the search.

## Viewing Reports

Open the HTML dashboard:

    xdg-open reports/latest-report.html

Generated reports are saved in the `reports/` directory:

| File | Description |
|---|---|
| `todays-logs.txt` | Collected system logs |
| `latest-report.txt` | Text-based analysis report |
| `latest-report.html` | Graphical HTML dashboard |

## How It Works

1. **Collection:** Bash retrieves today's available system logs using `journalctl`.
2. **Analysis:** The script counts error-related, warning-related and authentication-failure matches.
3. **Custom search:** It searches for the keyword supplied by the user.
4. **Network examination:** It extracts relevant IP addresses from selected log entries.
5. **Frequency analysis:** It groups supported SSH failed-password attempts and identifies frequently occurring error messages.
6. **Reporting:** It generates a detailed text report.
7. **Visualization:** Python collects system health information and generates the HTML dashboard.

## Current Limitations

- Uses keyword and pattern matching rather than intelligent diagnosis.
- Results depend on available system logs and permissions.
- Authentication analysis depends on the log formats and events available on the system.
- Repeated login grouping currently supports OpenSSH `Failed password` entries.
- IP extraction is limited to selected network-related entries.
- Frequent error grouping does not normalize every changing value within messages.
- CPU, memory, disk and process information represents a snapshot, not continuous monitoring.
- The current log collector requires systemd and `journalctl`.
- Automated tests have not yet been implemented.

## Running on Other Linux Systems

This is a local Linux application, not a hosted web service.

Other users can clone or download the repository and run it on compatible Linux systems with the required tools and permissions. Each execution analyzes logs from the machine on which it is run.

## Academic Project

Developed as a Software Engineering academic project to demonstrate Linux system log collection, shell scripting, log analysis, automation and report generation.
