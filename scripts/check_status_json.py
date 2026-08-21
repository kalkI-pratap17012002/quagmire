#!/usr/bin/env python3
"""Phase 10 test helper: validate /api/status's JSON shape from stdin."""
import json
import sys


def main():
    data = json.load(sys.stdin)
    if len(data["nodes"]) != 4:
        print(f"FAIL: expected 4 nodes, got {len(data['nodes'])}")
        sys.exit(1)
    if "events" not in data or "rates" not in data:
        print("FAIL: missing 'events' or 'rates' key")
        sys.exit(1)
    print("status OK: 4 nodes present, events/rates keys present")


if __name__ == "__main__":
    main()
