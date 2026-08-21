#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 4: Baseline Tarpit Enforcement Engine

This is the BASELINE flat response -- Phase 7 of the risk-aware plan will
later replace this with a risk-tiered version (rate-limit / tarpit /
tarpit+isolate). This phase's engine always applies the full TARPIT rule
to any flagged IP, with no tiering.

Run inside rw_gateway_ns, as root (the namespace exec already provides
root, so no extra sudo is needed inside this process):
    sudo ip netns exec rw_gateway_ns ~/riskengine-env/bin/python3 tarpit_engine.py [options]

Consumes flagged IPs from Phase 4's SynMonitor and applies a TARPIT
iptables rule to each newly flagged source IP. Logs every rule applied
(IP, timestamp, exact command) to a CSV. Supports --dry-run to log
intended actions without touching iptables, and a cleanup function that
removes only the specific rules this engine added -- it never issues a
blanket `iptables -F`.

CHAIN NOTE: this uses the FORWARD chain, per the plan's literal spec --
and unlike the standalone (non-risk-aware) tarpit project, that's
actually correct here: rw_gateway_ns genuinely routes between distinct
subnets (rw_infected_ns <-> rw_critical_ns / rw_lowvalue_ns), so it is
never itself the connection endpoint. Traffic between spokes therefore
traverses FORWARD, not INPUT (contrast with the standalone project,
where gateway_ns WAS the endpoint and had to use INPUT instead).
"""
import argparse
import csv
import os
import queue
import subprocess
import time

from syn_monitor import SynMonitor, DEFAULT_GATEWAY_IFACES


class TarpitEngine:
    def __init__(self, port=445, log_file="tarpit_actions.csv", dry_run=False):
        self.port = port
        self.dry_run = dry_run
        self.applied_ips = set()

        log_is_new = not os.path.exists(log_file)
        self._log_fh = open(log_file, "a", newline="")
        # lineterminator="\n": avoid the default "\r\n", which embeds a
        # trailing \r into the last field and breaks exact-match shell parsing.
        self._writer = csv.writer(self._log_fh, lineterminator="\n")
        if log_is_new:
            self._writer.writerow(["timestamp", "source_ip", "action", "command"])
            self._log_fh.flush()

    def _rule_args(self, ip, flag):
        return ["iptables", flag, "FORWARD", "-s", ip, "-p", "tcp", "--dport", str(self.port), "-j", "TARPIT"]

    def _run(self, ip, cmd, action_label, success_label, failure_label):
        cmd_str = " ".join(cmd)
        now = time.time()

        if self.dry_run:
            print(f"[tarpit_engine] DRY-RUN would run: {cmd_str}")
            self._writer.writerow([now, ip, f"dry-run-{action_label}", cmd_str])
            self._log_fh.flush()
            return True

        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"[tarpit_engine] {success_label}: {cmd_str}")
            self._writer.writerow([now, ip, action_label, cmd_str])
            ok = True
        else:
            print(f"[tarpit_engine] FAILED ({failure_label}) for {ip}: {result.stderr.strip()}")
            self._writer.writerow([now, ip, f"{action_label}-failed", cmd_str])
            ok = False
        self._log_fh.flush()
        return ok

    def apply(self, ip):
        """Apply a TARPIT rule to a newly flagged IP. No-op if already applied."""
        if ip in self.applied_ips:
            return
        cmd = self._rule_args(ip, "-A")
        if self._run(ip, cmd, "apply", "APPLIED", "apply"):
            self.applied_ips.add(ip)

    def cleanup(self):
        """Remove only the specific TARPIT rules this engine added -- never a
        blanket iptables -F."""
        for ip in list(self.applied_ips):
            cmd = self._rule_args(ip, "-D")
            if self._run(ip, cmd, "cleanup", "REMOVED", "cleanup"):
                self.applied_ips.discard(ip)

    def close(self):
        self._log_fh.close()


def parse_args():
    parser = argparse.ArgumentParser(description="Risk-aware baseline tarpit enforcement engine.")
    parser.add_argument("--iface", nargs="+", default=None,
                         help=f"One or more interfaces for syn_monitor to sniff on (default: {' '.join(DEFAULT_GATEWAY_IFACES)})")
    parser.add_argument("--threshold", type=float, default=10.0, help="SYN/sec threshold (default: 10)")
    parser.add_argument("--port", type=int, default=445, help="Port to apply the TARPIT rule to (default: 445)")
    parser.add_argument("--dry-run", action="store_true", help="Log intended actions without touching iptables")
    parser.add_argument("--detections-log", default="detections.csv", help="syn_monitor detections CSV path")
    parser.add_argument("--actions-log", default="tarpit_actions.csv", help="tarpit_engine actions CSV path")
    parser.add_argument("--duration", type=float, default=None, help="Auto-stop and cleanup after N seconds (default: run until Ctrl+C)")
    return parser.parse_args()


def main():
    args = parse_args()
    monitor = SynMonitor(iface=args.iface, threshold=args.threshold, log_file=args.detections_log)
    engine = TarpitEngine(port=args.port, log_file=args.actions_log, dry_run=args.dry_run)

    monitor.start_in_thread()
    print(f"[tarpit_engine] running (dry_run={args.dry_run}), waiting for flagged IPs...")

    start = time.time()
    try:
        while True:
            if args.duration is not None and (time.time() - start) >= args.duration:
                break
            try:
                ip, dst_ip, rate, ts = monitor.flagged_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            engine.apply(ip)
    except KeyboardInterrupt:
        pass
    finally:
        engine.cleanup()
        engine.close()
        monitor.close()


if __name__ == "__main__":
    main()
