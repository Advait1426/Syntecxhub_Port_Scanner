import argparse
import errno
import logging
import socket
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Tuple

# Lock to prevent interleaved console output across worker threads
print_lock = threading.Lock()


def setup_logger(log_file: str) -> logging.Logger:
    """Configure file logging for recording all scan statuses."""
    logger = logging.getLogger("PortScanner")
    logger.setLevel(logging.INFO)

    # Avoid duplicate handlers if re-initialized
    if logger.hasHandlers():
        logger.handlers.clear()

    file_handler = logging.FileHandler(log_file, mode="w", encoding="utf-8")
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    return logger


def parse_ports(port_arg: str) -> List[int]:
    """
    Parse a port specification string into a sorted list of unique valid ports.
    Supported formats:
      - Single port: "80"
      - Comma-separated: "22,80,443"
      - Range: "1-1024"
      - Combined: "22,80,8000-8080"
    """
    ports = set()
    parts = [p.strip() for p in port_arg.split(",") if p.strip()]

    if not parts:
        raise ValueError("No ports specified.")

    for part in parts:
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise ValueError(f"Invalid port range format: '{part}'")
            start_port, end_port = int(bounds[0]), int(bounds[1])
            if start_port < 1 or end_port > 65535 or start_port > end_port:
                raise ValueError(
                    f"Port range out of bounds (1-65535) or reversed: '{part}'"
                )
            ports.update(range(start_port, end_port + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"Invalid port number: '{part}'")
            port = int(part)
            if port < 1 or port > 65535:
                raise ValueError(f"Port out of valid range (1-65535): {port}")
            ports.add(port)

    return sorted(ports)


def resolve_target(target: str) -> str:
    """Resolve a hostname or validate an IPv4 address."""
    try:
        ip_address = socket.gethostbyname(target)
        return ip_address
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve target host '{target}': {exc}") from exc


def get_service_name(port: int) -> str:
    """Return common TCP service name for a port, or 'unknown' if unmapped."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def scan_port(ip: str, port: int, timeout: float) -> Tuple[int, str, str]:
    """
    Attempt a TCP connection to (ip, port).
    Returns: (port, status, detail)
      status is one of: 'OPEN', 'CLOSED', 'TIMEOUT', 'ERROR'
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        result = sock.connect_ex((ip, port))

        if result == 0:
            service = get_service_name(port)
            return port, "OPEN", service

        # connect_ex returns OS errno values on failure instead of raising
        timeout_errnos = {errno.ETIMEDOUT, errno.EAGAIN, errno.EWOULDBLOCK}
        # Windows WSAETIMEDOUT (10060)
        if hasattr(errno, "WSAETIMEDOUT"):
            timeout_errnos.add(errno.WSAETIMEDOUT)

        if result in timeout_errnos:
            return port, "TIMEOUT", "Connection timed out"

        return port, "CLOSED", "Connection refused / closed"

    except socket.timeout:
        return port, "TIMEOUT", "Connection timed out"
    except socket.error as exc:
        return port, "ERROR", str(exc)
    finally:
        sock.close()


def run_scanner(
    target: str,
    ports: List[int],
    threads: int,
    timeout: float,
    log_file: str,
    show_all: bool,
) -> None:
    """Orchestrate multithreaded port scanning, console output, and file logging."""
    logger = setup_logger(log_file)

    try:
        target_ip = resolve_target(target)
    except ValueError as err:
        print(f"[!] Error: {err}")
        sys.exit(1)

    start_time = datetime.now()
    header = (
        f"\n{'=' * 60}\n"
        f"Syntecxhub TCP Port Scanner\n"
        f"Target Host : {target} ({target_ip})\n"
        f"Port Count  : {len(ports)} port(s) [{ports[0]} .. {ports[-1]}]\n"
        f"Threads     : {threads} | Timeout: {timeout}s\n"
        f"Started At  : {start_time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"Log File    : {log_file}\n"
        f"{'=' * 60}"
    )
    print(header)
    logger.info(f"Scan started on {target} ({target_ip}) for {len(ports)} port(s)")

    open_ports = []
    closed_count = 0
    timeout_count = 0
    error_count = 0

    try:
        with ThreadPoolExecutor(max_workers=threads) as executor:
            future_to_port = {
                executor.submit(scan_port, target_ip, port, timeout): port
                for port in ports
            }

            for future in as_completed(future_to_port):
                port, status, detail = future.result()

                if status == "OPEN":
                    open_ports.append((port, detail))
                    msg = f"Port {port:<5} | OPEN    | Service: {detail}"
                    logger.info(msg)
                    with print_lock:
                        print(f"[+] {msg}")

                elif status == "TIMEOUT":
                    timeout_count += 1
                    msg = f"Port {port:<5} | TIMEOUT | {detail}"
                    logger.info(msg)
                    if show_all:
                        with print_lock:
                            print(f"[?] {msg}")

                elif status == "CLOSED":
                    closed_count += 1
                    msg = f"Port {port:<5} | CLOSED  | {detail}"
                    logger.info(msg)
                    if show_all:
                        with print_lock:
                            print(f"[-] {msg}")

                else:
                    error_count += 1
                    msg = f"Port {port:<5} | ERROR   | {detail}"
                    logger.warning(msg)
                    if show_all:
                        with print_lock:
                            print(f"[!] {msg}")

    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user (Ctrl+C). Saving partial results...")
        logger.warning("Scan interrupted by user via KeyboardInterrupt.")

    end_time = datetime.now()
    duration = (end_time - start_time).total_seconds()

    summary = (
        f"\n{'=' * 60}\n"
        f"Scan Completed in {duration:.2f} seconds\n"
        f"Summary -> Open: {len(open_ports)} | Closed: {closed_count} | "
        f"Timeouts: {timeout_count} | Errors: {error_count}\n"
        f"Detailed log saved to: {log_file}\n"
        f"{'=' * 60}"
    )
    print(summary)
    logger.info(
        f"Scan finished in {duration:.2f}s | Open={len(open_ports)}, "
        f"Closed={closed_count}, Timeouts={timeout_count}, Errors={error_count}"
    )


def interactive_prompt() -> argparse.Namespace:
    """Fallback interactive mode if the user runs the script without CLI flags."""
    print("=== Syntecxhub TCP Port Scanner (Interactive Mode) ===")
    target = input("Enter target host (IP or domain, e.g., 127.0.0.1): ").strip()
    if not target:
        print("[!] Error: Target host cannot be empty.")
        sys.exit(1)

    port_input = input(
        "Enter port or range (default: 1-1024, e.g., 80 or 20-100): "
    ).strip()
    ports = port_input if port_input else "1-1024"

    threads_input = input("Enter number of threads (default: 100): ").strip()
    threads = int(threads_input) if threads_input.isdigit() else 100

    timeout_input = input("Enter socket timeout in seconds (default: 1.0): ").strip()
    try:
        timeout = float(timeout_input) if timeout_input else 1.0
    except ValueError:
        timeout = 1.0

    show_all_input = input("Print closed/timeout ports to console? (y/N): ").strip().lower()
    show_all = show_all_input == "y"

    return argparse.Namespace(
        target=target,
        ports=ports,
        threads=threads,
        timeout=timeout,
        output="scan_results.log",
        all=show_all,
    )


def main() -> None:
    if len(sys.argv) == 1:
        args = interactive_prompt()
    else:
        parser = argparse.ArgumentParser(
            description="Multithreaded TCP Port Scanner - Syntecxhub Week 1 Project"
        )
        parser.add_argument(
            "-t",
            "--target",
            required=True,
            help="Target IPv4 address or hostname (e.g., 127.0.0.1 or scanme.nmap.org)",
        )
        parser.add_argument(
            "-p",
            "--ports",
            default="1-1024",
            help="Single port, comma-separated list, or range (e.g., 80 or 22,80,443 or 1-1024)",
        )
        parser.add_argument(
            "--threads",
            type=int,
            default=100,
            help="Number of concurrent worker threads (default: 100)",
        )
        parser.add_argument(
            "--timeout",
            type=float,
            default=1.0,
            help="Socket connection timeout in seconds (default: 1.0)",
        )
        parser.add_argument(
            "-o",
            "--output",
            default="scan_results.log",
            help="Output log file path (default: scan_results.log)",
        )
        parser.add_argument(
            "-a",
            "--all",
            action="store_true",
            help="Also display CLOSED and TIMEOUT ports in console output (always logged to file)",
        )
        args = parser.parse_args()

    if args.threads < 1 or args.threads > 1000:
        print("[!] Error: Thread count must be between 1 and 1000.")
        sys.exit(1)

    if args.timeout <= 0:
        print("[!] Error: Timeout must be greater than 0.")
        sys.exit(1)

    try:
        parsed_ports = parse_ports(args.ports)
    except ValueError as err:
        print(f"[!] Port Input Error: {err}")
        sys.exit(1)

    run_scanner(
        target=args.target,
        ports=parsed_ports,
        threads=args.threads,
        timeout=args.timeout,
        log_file=args.output,
        show_all=args.all,
    )


if __name__ == "__main__":
    main()
