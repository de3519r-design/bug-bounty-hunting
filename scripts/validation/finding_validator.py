#!/usr/bin/env python3
"""finding_validator.py — lifecycle gatekeeper CLI (wraps lib/validate.py).

Usage: finding_validator.py check|transition|add|list ... (see lib/validate.py)
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import subprocess
LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "lib", "validate.py")
if __name__ == "__main__":
    sys.exit(subprocess.call([sys.executable, LIB] + sys.argv[1:]))
