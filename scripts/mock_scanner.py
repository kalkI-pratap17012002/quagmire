#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 3: Mock Scanner (Simulated Attacker Traffic)

Run inside rw_infected_ns using the venv at ~/riskengine-env:
    sudo ip netns exec rw_infected_ns ~/riskengine-env/bin/python3 mock_scanner.py [options]

Sends TCP SYN packets only (no connection completion, no exploitation) to
simulate scanning behavior, logging every packet sent to a CSV log.
"""
import argparse
import csv
import json
import os
import time

from scapy.all import IP, TCP, RandShort, conf

# Default target: rw_critical_ns in the risk-aware topology.
DEFAULT_TARGET_IP = "10.0.3.2"


def parse_args():
    parser = argparse.ArgumentParser(description="Mock SYN scanner (simulated attacker traffic).")
    parser.add_argument("--target-ip", default=DEFAULT_TARGET_IP, help=f"Target IP address (default: {DEFAULT_TARGET_IP})")
    parser.add_argument("--target-port", type=int, default=445, help="Target port (default: 445)")
    parser.add_argument("--rate", type=float, default=20.0, help="SYN packets per second (default: 20)")
    parser.add_argument("--duration", type=float, default=None, help="Auto-stop after N seconds (default: run until Ctrl+C)")
    parser.add_argument("--log-file", default="scanner_log.csv", help="CSV log path (default: scanner_log.csv)")
    parser.add_argument("--announce-marker", default=None,
                         help="Phase 9: path to marker.json. If given, prints the marker this "
                              "scanner 'would' self-check for before proceeding -- simulating the narrow "
                              "real technique some malware uses (see marker_extractor.py's "
                              "docstring). Purely illustrative: doesn't change scan behavior, since this "
                              "mock scanner has no real self-check logic to skip.")
    return parser.parse_args()


def main():
    args = parse_args()
    interval = 1.0 / args.rate if args.rate > 0 else 0

    log_is_new = not os.path.exists(args.log_file)
    log_fh = open(args.log_file, "a", newline="")
    # lineterminator="\n": csv.writer defaults to "\r\n" even on Linux,
    # which embeds a trailing \r into the last field of every row and
    # breaks exact-match parsing by shell tools (awk/cut) downstream.
    writer = csv.writer(log_fh, lineterminator="\n")
    if log_is_new:
        writer.writerow(["timestamp", "target_ip", "target_port"])
        log_fh.flush()

    print(f"[mock_scanner] target={args.target_ip}:{args.target_port} rate={args.rate}/s "
          f"duration={args.duration if args.duration else 'unbounded'}")

    if args.announce_marker:
        try:
            with open(args.announce_marker) as f:
                marker = json.load(f)["marker"]
            print(f"[mock_scanner] (simulated) self-check marker this scanner would look for: '{marker}'")
        except FileNotFoundError:
            print(f"[mock_scanner] --announce-marker given but {args.announce_marker} not found")

    # scapy's send() opens and tears down a socket on every call; at
    # anything above a few packets/sec that per-call overhead eats into the
    # target interval and the achieved rate undershoots badly. Build one
    # socket and reuse it for the whole run instead.
    sock = conf.L3socket()

    start = time.time()
    sent = 0
    try:
        while True:
            now = time.time()
            if args.duration is not None and (now - start) >= args.duration:
                break

            pkt = IP(dst=args.target_ip) / TCP(sport=RandShort(), dport=args.target_port, flags="S")
            sock.send(pkt)
            sent += 1
            writer.writerow([now, args.target_ip, args.target_port])
            log_fh.flush()

            if interval:
                # Schedule against the absolute start time rather than
                # sleeping a fixed interval after each send, so per-packet
                # overhead doesn't accumulate into rate drift over the run.
                next_send_at = start + sent * interval
                sleep_for = next_send_at - time.time()
                if sleep_for > 0:
                    time.sleep(sleep_for)
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        log_fh.close()
        elapsed = time.time() - start
        print(f"[mock_scanner] sent {sent} SYN packets in {elapsed:.1f}s -> {args.log_file}")


if __name__ == "__main__":
    main()
