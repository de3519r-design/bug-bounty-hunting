#!/usr/bin/env python3
"""task_manager.py — run a batch of commands through the orchestrator with checkpoints.

Usage: task_manager.py --checkpoint data/tasks.json -- cmd1args... (one task per line from --file)
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.orchestrator import Orchestrator

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--file", required=True, help="one command per line (shlex-split)")
    ap.add_argument("--checkpoint", default="data/tasks.json")
    ap.add_argument("--workers", type=int, default=2)
    args = ap.parse_args()
    import shlex
    orch = Orchestrator(max_workers=args.workers, checkpoint_file=args.checkpoint)
    with open(args.file, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                orch.submit(shlex.split(line))
    print(json.dumps(orch.run_all(), indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
