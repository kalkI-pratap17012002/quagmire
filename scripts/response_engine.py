#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 7: Risk-Based Graduated Response Engine

Supersedes Phase 4's flat tarpit_engine.py (kept as-is for its
own already-passing tests, but this is the engine later phases build on).
Replaces "always fully TARPIT" with a 3-tier response keyed to each
attack's live risk score (Phase 6's composite risk = centrality*0.4 +
criticality*0.6, doubled while the target is under active attack):

  Tier 1 (risk < --tier2-threshold, default 0.3): rate-limit the source --
    `-m limit --limit 5/sec -j ACCEPT` then a DROP for anything over that
    rate. Throttle, don't fully tarpit -- for low-risk targets (e.g. a
    low-criticality node getting scanned).
  Tier 2 (--tier2-threshold <= risk < --tier3-threshold): the full TARPIT
    rule, same as Phase 4's baseline.
  Tier 3 (risk >= --tier3-threshold): TARPIT the source AND fully isolate
    the targeted node from the gateway (`-A FORWARD -d <target_IP> -j
    DROP`, dropping ALL forwarded traffic to that node, not just from
    this attacker) -- for a high-criticality node under active attack.

Run inside rw_gateway_ns, as root:
    sudo ip netns exec rw_gateway_ns ~/riskengine-env/bin/python3 response_engine.py [options]

Tier decision is based on the TARGET node's current risk score (how
risky is it that *this* node is under attack), recomputed on every new
detection event from a static centrality ranking (assumed already built
by Phase 5, passed in via --centrality-ranking) plus the live detections
log -- reusing risk_ranking's own functions rather than
duplicating that logic.

SIMPLIFICATION (documented, not hidden): the plan describes Tier 1 as
"low risk target / low confidence detection" -- two possible conditions.
This engine only implements the first (target risk score); it doesn't
introduce a separate "detection confidence" dimension, since the plan
gives no concrete formula for one and a second scoring axis would add
complexity without clear benefit here.

Logs every tier decision and the reasoning (target's risk score, which
threshold it crossed) to a CSV. Supports --dry-run and per-tier scoped
cleanup -- removing exactly the rules a given (attacker, tier) added,
never a blanket flush.
"""
import argparse
import csv
import queue
import subprocess
import time

from syn_monitor import SynMonitor, DEFAULT_GATEWAY_IFACES
from risk_ranking import (
    compute_risk,
    load_active_attack_nodes,
    load_centrality_ranking,
    load_ip_to_node_map,
)


class ResponseEngine:
    TIER1 = 1
    TIER2 = 2
    TIER3 = 3

    def __init__(self, port=445, log_file="response_actions.csv", dry_run=False,
                 tier2_threshold=0.3, tier3_threshold=0.8, vaccine_agent=None):
        self.port = port
        self.dry_run = dry_run
        self.tier2_threshold = tier2_threshold
        self.tier3_threshold = tier3_threshold
        # Phase 9's vaccine deception, wired in as an ADDITIONAL Tier 3
        # action -- deliberately optional/caller-supplied rather than
        # imported here, so Phase 7/8's tests never need posix_ipc
        # installed just because this module got imported.
        self.vaccine_agent = vaccine_agent
        self.state = {}  # (source_ip, target_ip) -> {"tier": int, "risk_score": float}

        log_is_new = True
        try:
            with open(log_file):
                log_is_new = False
        except FileNotFoundError:
            pass
        self._log_fh = open(log_file, "a", newline="")
        # lineterminator="\n": avoid the default "\r\n", which embeds a
        # trailing \r into the last field and breaks exact-match shell parsing.
        self._writer = csv.writer(self._log_fh, lineterminator="\n")
        if log_is_new:
            self._writer.writerow(["timestamp", "source_ip", "target_ip", "risk_score", "tier", "action", "command"])
            self._log_fh.flush()

    def decide_tier(self, risk_score):
        if risk_score >= self.tier3_threshold:
            return self.TIER3
        if risk_score >= self.tier2_threshold:
            return self.TIER2
        return self.TIER1

    def _tier1_rules(self, ip, target_ip, flag):
        # Scoped by BOTH source and destination: the same attacker IP can
        # simultaneously be at a different tier against a different
        # target (e.g. Tier 1 against a low-criticality node while
        # simultaneously Tier 3 against a high-criticality one). Without
        # -d here, an unscoped Tier 1 ACCEPT/DROP pair for this source
        # would also match its traffic toward an unrelated target.
        return [
            ["iptables", flag, "FORWARD", "-s", ip, "-d", target_ip, "-p", "tcp", "--dport", str(self.port),
             "-m", "limit", "--limit", "5/sec", "-j", "ACCEPT"],
            ["iptables", flag, "FORWARD", "-s", ip, "-d", target_ip, "-p", "tcp", "--dport", str(self.port), "-j", "DROP"],
        ]

    def _tier2_rules(self, ip, target_ip, flag):
        return [
            ["iptables", flag, "FORWARD", "-s", ip, "-d", target_ip, "-p", "tcp", "--dport", str(self.port), "-j", "TARPIT"],
        ]

    def _tier3_rules(self, ip, target_ip, flag):
        return [
            ["iptables", flag, "FORWARD", "-s", ip, "-d", target_ip, "-p", "tcp", "--dport", str(self.port), "-j", "TARPIT"],
            # Deliberately NOT scoped by source: this is a full isolation
            # of the target node from all forwarded traffic, per the
            # plan's literal spec -- not just from this one attacker.
            ["iptables", flag, "FORWARD", "-d", target_ip, "-j", "DROP"],
        ]

    def _rules_for_tier(self, tier, ip, target_ip, flag):
        if tier == self.TIER1:
            return self._tier1_rules(ip, target_ip, flag)
        if tier == self.TIER2:
            return self._tier2_rules(ip, target_ip, flag)
        if tier == self.TIER3:
            return self._tier3_rules(ip, target_ip, flag)
        return []

    def _run_cmd(self, cmd, source_ip, target_ip, risk_score, tier, action_label):
        cmd_str = " ".join(cmd)
        now = time.time()

        if self.dry_run:
            print(f"[response_engine] DRY-RUN would run: {cmd_str}")
            self._writer.writerow([now, source_ip, target_ip, round(risk_score, 3), tier, f"dry-run-{action_label}", cmd_str])
            self._log_fh.flush()
            return True

        result = subprocess.run(cmd, capture_output=True, text=True)
        ok = result.returncode == 0
        if ok:
            print(f"[response_engine] {action_label.upper()} (tier {tier}): {cmd_str}")
            self._writer.writerow([now, source_ip, target_ip, round(risk_score, 3), tier, action_label, cmd_str])
        else:
            print(f"[response_engine] FAILED ({action_label}, tier {tier}) for {source_ip}: {result.stderr.strip()}")
            self._writer.writerow([now, source_ip, target_ip, round(risk_score, 3), tier, f"{action_label}-failed", cmd_str])
        self._log_fh.flush()
        return ok

    def _remove_current(self, key):
        entry = self.state.get(key)
        if not entry:
            return
        source_ip, target_ip = key
        tier, risk_score = entry["tier"], entry.get("risk_score", 0.0)
        for cmd in self._rules_for_tier(tier, source_ip, target_ip, "-D"):
            self._run_cmd(cmd, source_ip, target_ip, risk_score, tier, "cleanup")
        if tier == self.TIER3 and self.vaccine_agent is not None:
            self.vaccine_agent.remove(target_ip)
        del self.state[key]

    def apply(self, source_ip, target_ip, risk_score, tier):
        """Escalate/de-escalate (source_ip, target_ip) to the given tier,
        removing any previously-applied tier's rules for that exact pair
        first. No-op if already correct. Keyed by (source_ip, target_ip)
        rather than source_ip alone, since the same attacker can
        simultaneously warrant a different tier against a different
        target (e.g. Tier 1 against a low-criticality node while Tier 3
        against a high-criticality one, at the same time).

        Tier 3 additionally deploys Phase 9's vaccine (if a vaccine_agent
        was supplied) -- gated on tier==TIER3 alone, which already means
        this target was flagged high-risk by risk_ranking (that's the
        only way a Tier 3 decision happens), so this never broadcasts
        the vaccine to a node that isn't currently flagged high-risk."""
        key = (source_ip, target_ip)
        current = self.state.get(key)
        if current and current["tier"] == tier:
            return
        if current:
            self._remove_current(key)
        for cmd in self._rules_for_tier(tier, source_ip, target_ip, "-A"):
            self._run_cmd(cmd, source_ip, target_ip, risk_score, tier, "apply")
        self.state[key] = {"tier": tier, "risk_score": risk_score}
        if tier == self.TIER3 and self.vaccine_agent is not None:
            self.vaccine_agent.deploy(target_ip)

    def cleanup(self):
        """Remove every rule this engine currently has applied -- never a
        blanket iptables -F."""
        for key in list(self.state.keys()):
            self._remove_current(key)

    def force_remove(self, source_ip, target_ip, tier, risk_score=0.0):
        """Remove a specific tier's rules for (source_ip, target_ip)
        without relying on in-memory state -- for a test helper invoked
        as a fresh process that never saw the original apply() call, so
        self.state is empty regardless of what an earlier process
        actually applied."""
        for cmd in self._rules_for_tier(tier, source_ip, target_ip, "-D"):
            self._run_cmd(cmd, source_ip, target_ip, risk_score, tier, "cleanup")
        self.state.pop((source_ip, target_ip), None)

    def close(self):
        self._log_fh.close()


def parse_args():
    parser = argparse.ArgumentParser(description="Risk-aware tiered response engine.")
    parser.add_argument("--iface", nargs="+", default=None,
                         help=f"Interfaces for syn_monitor to sniff on (default: {' '.join(DEFAULT_GATEWAY_IFACES)})")
    parser.add_argument("--threshold", type=float, default=10.0, help="SYN/sec threshold (default: 10)")
    parser.add_argument("--port", type=int, default=445, help="Port these rules apply to (default: 445)")
    parser.add_argument("--dry-run", action="store_true", help="Log intended actions without touching iptables")
    parser.add_argument("--centrality-ranking", default="centrality_ranking.csv",
                         help="Phase 5 centrality ranking CSV (must already exist)")
    parser.add_argument("--topology", default="topology.json", help="Phase 5 topology JSON (for IP->node lookup)")
    parser.add_argument("--detections-log", default="detections.csv")
    parser.add_argument("--actions-log", default="response_actions.csv")
    parser.add_argument("--active-window", type=float, default=30.0, help="Seconds a detection counts as 'active' (default: 30)")
    parser.add_argument("--tier2-threshold", type=float, default=0.3, help="Risk score at/above which Tier 2 applies (default: 0.3)")
    parser.add_argument("--tier3-threshold", type=float, default=0.8, help="Risk score at/above which Tier 3 applies (default: 0.8)")
    parser.add_argument("--duration", type=float, default=None, help="Auto-stop and cleanup after N seconds")
    parser.add_argument("--enable-vaccine", action="store_true",
                         help="Wire in Phase 9's vaccine deception as an additional Tier 3 action (requires posix_ipc)")
    parser.add_argument("--marker-file", default="marker.json", help="Phase 9 marker JSON (only used with --enable-vaccine)")
    parser.add_argument("--vaccine-actions-log", default="vaccine_actions.csv")
    return parser.parse_args()


def main():
    args = parse_args()
    monitor = SynMonitor(iface=args.iface, threshold=args.threshold, log_file=args.detections_log)

    # Lazy import: posix_ipc is only needed at all if --enable-vaccine is
    # passed, so Phase 7/8 usage never needs it installed.
    vaccine_agent = None
    if args.enable_vaccine:
        from vaccine_agent import VaccineAgent
        vaccine_agent = VaccineAgent(marker_path=args.marker_file, log_file=args.vaccine_actions_log)

    engine = ResponseEngine(port=args.port, log_file=args.actions_log, dry_run=args.dry_run,
                             tier2_threshold=args.tier2_threshold, tier3_threshold=args.tier3_threshold,
                             vaccine_agent=vaccine_agent)

    centrality_rows = load_centrality_ranking(args.centrality_ranking)
    ip_to_node = load_ip_to_node_map(args.topology)

    monitor.start_in_thread()
    print(f"[response_engine] running (dry_run={args.dry_run}), waiting for flagged IPs...")

    start = time.time()
    try:
        while True:
            if args.duration is not None and (time.time() - start) >= args.duration:
                break
            try:
                source_ip, target_ip, rate, ts = monitor.flagged_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            active_attack_nodes = load_active_attack_nodes(args.detections_log, args.active_window, ip_to_node)
            risk_rows = compute_risk(centrality_rows, active_attack_nodes)
            target_node = ip_to_node.get(target_ip)
            target_risk = next((r["risk"] for r in risk_rows if r["node"] == target_node), 0.0)

            tier = engine.decide_tier(target_risk)
            print(f"[response_engine] {source_ip} -> {target_ip} ({target_node}) risk={target_risk:.3f} -> TIER{tier}")
            engine.apply(source_ip, target_ip, target_risk, tier)
    except KeyboardInterrupt:
        pass
    finally:
        engine.cleanup()
        if vaccine_agent is not None:
            vaccine_agent.close()
        engine.close()
        monitor.close()


if __name__ == "__main__":
    main()
