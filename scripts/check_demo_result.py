#!/usr/bin/env python3
"""Phase 10 test helper: validate a /run-demo JSON result file."""
import argparse
import json
import sys

REQUIRED_KEYS = ("baseline", "intervention", "time_to_detection_s", "time_to_containment_s", "node_protected")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("demo_json_path")
    args = parser.parse_args()

    with open(args.demo_json_path) as f:
        data = json.load(f)

    missing = [key for key in REQUIRED_KEYS if key not in data]
    if missing:
        print(f"FAIL: missing keys: {missing}")
        sys.exit(1)

    if data["node_protected"] is not True:
        print(f"FAIL: expected node_protected == True, got {data['node_protected']!r}")
        sys.exit(1)

    print("run-demo result well-formed and node_protected == True")


if __name__ == "__main__":
    main()
