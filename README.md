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


Intern Id - CITS2932
