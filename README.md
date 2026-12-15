# Syntecxhub_Port_Scanner

A fast, multithreaded **TCP Port Scanner** built in Python for **Week 1 (Project 1)** of the **Syntecxhub Cybersecurity Internship**.

## Features
- **TCP Connect Scanning:** Uses Python's standard `socket` library (`AF_INET`, `SOCK_STREAM`) to probe TCP ports and identify common services.
- **Multithreaded Concurrency:** Uses `concurrent.futures.ThreadPoolExecutor` with thread-safe output locking for rapid scanning across large port ranges.
- **Flexible Port Selection:** Supports scanning a single port (`80`), comma-separated ports (`22,80,443`), or port ranges (`1-1024`).
- **Comprehensive Status & Logging:** Tracks **OPEN**, **CLOSED**, and **TIMEOUT** statuses, displaying results in the terminal and writing full logs to `scan_results.log`.
- **Dual Mode (CLI & Interactive):** Run directly with command-line flags or launch without arguments for guided interactive prompts.
- **Robust Exception Handling:** Gracefully handles invalid hostnames, out-of-range port inputs, connection timeouts, and `Ctrl+C` (`KeyboardInterrupt`).

## Requirements
- **Python 3.7+** (Uses only Python standard libraries — no third-party packages required).

## Usage

### 1. Command-Line Mode
```bash
# Scan default ports (1-1024) on localhost
python port_scanner.py -t 127.0.0.1

# Scan a custom port range with 150 threads and 1.5s timeout
python port_scanner.py -t scanme.nmap.org -p 1-1000 --threads 150 --timeout 1.5

# Scan specific ports and print CLOSED/TIMEOUT statuses to console as well
python port_scanner.py -t 127.0.0.1 -p 22,80,443,8080 -a -o custom_scan.log
