#!/usr/bin/env python3
"""tls_analyzer.py — TLS certificate inspection for a host (single connection, no scanning).

Usage: tls_analyzer.py host [port]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import socket, ssl

def inspect(host, port=443):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
            return {"host": host, "port": port, "tls_version": tls.version(),
                    "cipher": tls.cipher()[0], "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"), "not_after": cert.get("notAfter"),
                    "san": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("host")
    ap.add_argument("port", nargs="?", type=int, default=443)
    args = ap.parse_args()
    print(json.dumps(inspect(args.host, args.port), indent=2, default=str))
    return 0
if __name__ == "__main__":
    sys.exit(main())
