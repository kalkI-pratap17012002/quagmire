#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 4: SYN-Rate Anomaly Detector

Run inside rw_gateway_ns:
    sudo ip netns exec rw_gateway_ns ~/riskengine-env/bin/python3 syn_monitor.py [options]

Sniffs SYN packets across all three of rw_gateway_ns's spoke-facing
interfaces (default: rw-gw-inf, rw-gw-crit, rw-gw-low -- passed to
scapy's sniff() as a list, which it supports natively; scapy has no
"any"/all-interfaces pseudo-value like tcpdump does, and passing the
literal string "any" raises ValueError since it tries to resolve it as
a real interface name). Sniffing all three means an attack targeting
either rw_critical_ns or rw_lowvalue_ns is caught regardless of which
spoke it's aimed at. Tracks each source IP's SYN rate over a sliding
window, and flags IPs that exceed a threshold. Flag events are logged
to a CSV and pushed onto an in-process queue (SynMonitor.flagged_queue)
so a separate enforcement component (Phase 4's tarpit engine, later
Phase 7's risk-tiered response) can consume them without this module
knowing anything about iptables. Detection and enforcement are
intentionally kept separate.
"""
import argparse
import csv
import os
import queue
import threading
import time
from collections import defaultdict, deque

from scapy.all import sniff, TCP, IP

DEFAULT_GATEWAY_IFACES = ["rw-gw-inf", "rw-gw-crit", "rw-gw-low"]


class SynMonitor:
    def __init__(self, iface=None, threshold=10.0, window=1.0, log_file="detections.csv", reflag_cooldown=5.0):
        self.iface = iface if iface is not None else list(DEFAULT_GATEWAY_IFACES)
        self.threshold = threshold
        self.window = window
        self.reflag_cooldown = reflag_cooldown
        # Keyed by (src_ip, dst_ip), not src_ip alone: the same attacker
        # can be flooding two different targets concurrently, and each
        # needs its own independent rate window and reflag cooldown. If
        # keyed by src_ip only, whichever target's packet happens to
        # trigger the flag first "uses up" the cooldown for that source
        # entirely, silently suppressing detection of its other,
        # simultaneous target.
        self._timestamps = defaultdict(deque)  # (src_ip, dst_ip) -> deque[timestamps]
        self._last_flag_time = {}  # (src_ip, dst_ip) -> last flag time
        self.flagged_queue = queue.Queue()
        self._lock = threading.Lock()

        log_is_new = not os.path.exists(log_file)
        self._log_fh = open(log_file, "a", newline="")
        # lineterminator="\n": avoid the default "\r\n", which embeds a
        # trailing \r into the last field and breaks exact-match shell parsing.
        self._writer = csv.writer(self._log_fh, lineterminator="\n")
        if log_is_new:
            self._writer.writerow(["timestamp", "source_ip", "target_ip", "measured_rate"])
            self._log_fh.flush()

    def _handle_packet(self, pkt):
        if not pkt.haslayer(TCP) or not pkt.haslayer(IP):
            return
        tcp = pkt[TCP]
        if tcp.flags != "S":
            return

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        now = time.time()

        key = (src_ip, dst_ip)
        with self._lock:
            dq = self._timestamps[key]
            dq.append(now)
            cutoff = now - self.window
            while dq and dq[0] < cutoff:
                dq.popleft()
            rate = len(dq) / self.window

            if rate >= self.threshold:
                last_flag = self._last_flag_time.get(key, 0)
                if now - last_flag >= self.reflag_cooldown:
                    self._last_flag_time[key] = now
                    self._writer.writerow([now, src_ip, dst_ip, round(rate, 2)])
                    self._log_fh.flush()
                    self.flagged_queue.put((src_ip, dst_ip, rate, now))
                    print(f"[syn_monitor] FLAGGED {src_ip} -> {dst_ip} rate={rate:.1f}/s (threshold={self.threshold})")

    def start(self):
        print(f"[syn_monitor] sniffing on {self.iface}, threshold={self.threshold} SYN/s, window={self.window}s")
        sniff(iface=self.iface, prn=self._handle_packet, filter="tcp", store=False)

    def start_in_thread(self):
        t = threading.Thread(target=self.start, daemon=True)
        t.start()
        return t

    def close(self):
        self._log_fh.close()


def parse_args():
    parser = argparse.ArgumentParser(description="Risk-aware SYN-rate anomaly detector.")
    parser.add_argument("--iface", nargs="+", default=None,
                         help=f"One or more interfaces to sniff on, space-separated (default: {' '.join(DEFAULT_GATEWAY_IFACES)})")
    parser.add_argument("--threshold", type=float, default=10.0, help="SYN/sec threshold to flag as suspicious (default: 10)")
    parser.add_argument("--window", type=float, default=1.0, help="Sliding window in seconds (default: 1.0)")
    parser.add_argument("--log-file", default="detections.csv", help="CSV log path (default: detections.csv)")
    parser.add_argument("--reflag-cooldown", type=float, default=5.0, help="Seconds before re-flagging the same IP (default: 5)")
    return parser.parse_args()


def main():
    args = parse_args()
    monitor = SynMonitor(
        iface=args.iface,
        threshold=args.threshold,
        window=args.window,
        log_file=args.log_file,
        reflag_cooldown=args.reflag_cooldown,
    )
    try:
        monitor.start()
    except KeyboardInterrupt:
        pass
    finally:
        monitor.close()


if __name__ == "__main__":
    main()
