#!/usr/bin/env python3
"""
port_scanner.py — a simple multithreaded TCP port scanner.

Usage:
    python port_scanner.py <target> [-p PORTS] [-t THREADS] [--timeout SECONDS] [--banner]

Examples:
    python port_scanner.py 127.0.0.1
    python port_scanner.py 127.0.0.1 -p 1-1024
    python port_scanner.py 127.0.0.1 -p 22,80,443,8080
    python port_scanner.py scanme.example.com -p 1-65535 -t 200 --banner

IMPORTANT: Only scan hosts you own or have explicit written permission to
test. Scanning systems without authorization is illegal in many
jurisdictions (e.g. under the U.S. Computer Fraud and Abuse Act and
similar laws elsewhere) and can trigger abuse alerts from ISPs/hosting
providers even when unintentional.
"""

import argparse
import socket
import sys
import threading
import queue
import time
from datetime import datetime

# Common port -> service name, used for readable output when a match is found
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

print_lock = threading.Lock()


def parse_ports(port_spec: str):
    """Parse '80', '1-1024', or '22,80,443' into a sorted list of ints."""
    ports = set()
    for part in port_spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        elif part:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


def grab_banner(sock: socket.socket) -> str:
    try:
        sock.settimeout(1.0)
        data = sock.recv(128)
        return data.decode(errors="replace").strip().replace("\r\n", " | ")
    except Exception:
        return ""


def scan_port(target: str, port: int, timeout: float, show_banner: bool, results: list):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((target, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner = grab_banner(sock) if show_banner else ""
            with print_lock:
                line = f"[OPEN]  {port:>5}/tcp  {service}"
                if banner:
                    line += f"  — {banner}"
                print(line)
            results.append((port, service, banner))
    except Exception:
        pass
    finally:
        sock.close()


def worker(target: str, timeout: float, show_banner: bool, port_queue: queue.Queue, results: list):
    while True:
        try:
            port = port_queue.get_nowait()
        except queue.Empty:
            return
        scan_port(target, port, timeout, show_banner, results)
        port_queue.task_done()


def resolve_target(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"Could not resolve host: {target}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Simple multithreaded TCP port scanner.")
    parser.add_argument("target", help="Hostname or IP address to scan")
    parser.add_argument("-p", "--ports", default="1-1024",
                         help="Ports to scan, e.g. '1-1024', '22,80,443' (default: 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                         help="Number of worker threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=0.5,
                         help="Per-connection timeout in seconds (default: 0.5)")
    parser.add_argument("--banner", action="store_true",
                         help="Attempt to grab a service banner on open ports")
    args = parser.parse_args()

    ip = resolve_target(args.target)
    ports = parse_ports(args.ports)

    print(f"Scanning {args.target} ({ip}) — {len(ports)} port(s), {args.threads} threads")
    print(f"Started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 60)

    port_queue = queue.Queue()
    for p in ports:
        port_queue.put(p)

    results = []
    start = time.time()
    threads = []
    for _ in range(min(args.threads, len(ports) or 1)):
        t = threading.Thread(target=worker, args=(ip, args.timeout, args.banner, port_queue, results))
        t.daemon = True
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    elapsed = time.time() - start
    print("-" * 60)
    print(f"Scan complete: {len(results)} open port(s) found in {elapsed:.2f}s")
    if results:
        for port, service, _ in sorted(results):
            print(f"  {port}/tcp  {service}")


if __name__ == "__main__":
    main()
