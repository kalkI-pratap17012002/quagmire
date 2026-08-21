#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 9: Marker Extraction (simulated)

We are not analyzing real malware here. This simulates the concept of
extracting a self-check marker some real malware uses -- most famously
WannaCry's kill-switch domain check, and various families that check for
a specific named mutex/semaphore before infecting a host (to avoid
re-infecting, or to detect a sandbox). If defenders pre-create that exact
marker, such malware's own self-check "succeeds" and it backs off,
treating an un-infected host as already infected -- a "vaccine."

This script just writes a fixed, made-up marker string to a JSON file so
vaccine_agent.py has something concrete to deploy. Real marker
extraction would come from reverse-engineering an actual sample; this
lab has no real malware, so the marker is simply invented here.

`mock_scanner.py` optionally "announces" this marker via
--announce-marker, simulating that a real scanner-style malware would
check for it before proceeding -- see that flag's implementation for the
narrow, documented limitation of this technique.
"""
import argparse
import json

DEFAULT_MARKER = "/sim_marker_v1"


def parse_args():
    parser = argparse.ArgumentParser(description="Risk-aware simulated marker extractor.")
    parser.add_argument("--marker", default=DEFAULT_MARKER, help=f"Marker string to write (default: {DEFAULT_MARKER})")
    parser.add_argument("--out", default="marker.json", help="Output JSON path (default: marker.json)")
    return parser.parse_args()


def main():
    args = parse_args()
    with open(args.out, "w") as f:
        json.dump({"marker": args.marker}, f, indent=2)
    print(f"[marker_extractor] wrote marker '{args.marker}' -> {args.out}")


if __name__ == "__main__":
    main()
