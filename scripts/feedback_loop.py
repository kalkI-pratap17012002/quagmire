#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 8: Live Feedback Loop

Wraps Phase 7's SynMonitor + ResponseEngine in one live process and adds
what Phase 7 alone doesn't do: continuous re-ranking over time, not just
reacting to brand-new detection events. Phase 7's engine escalates a
(source, target) pair the instant a detection arrives, but never checks
again afterwards -- so if an attack stops, its tier's rules stay applied
forever. A detection's "active" window expiring should let risk drop
back down, and the response should de-escalate to match.

Adds a periodic re-rank loop (every --recheck-interval seconds):
  1. Recompute the full risk ranking (same functions as Phase 6/7).
  2. Diff it against the previous cycle's ranking; log every node whose
     risk changed to a feedback CSV, with a readable before/after -- this
     is the evidence the system actually adapts live, not a one-time
     snapshot.
  3. For every (source, target) pair the response engine currently has a
     tier applied for, recompute what tier the target's CURRENT risk
     would produce and escalate/de-escalate to match if it changed.
     Because this runs in the same process as the engine, it can inspect
     and mutate the SAME ResponseEngine.state directly -- no need to
     reconstruct applied state from a log file across process boundaries.

New (not-yet-tracked) pairs only ever get a tier applied via the
reactive path (a real detection event arriving on SynMonitor's queue),
same as Phase 7 -- the periodic loop's job is re-evaluating and
de-escalating/re-escalating pairs already being enforced, not inventing
enforcement for pairs that were never actually detected.

Run inside rw_gateway_ns, as root:
    sudo ip netns exec rw_gateway_ns ~/riskengine-env/bin/python3 feedback_loop.py [options]
"""
import argparse
import csv
import queue
import time

from syn_monitor import SynMonitor, DEFAULT_GATEWAY_IFACES
from response_engine import ResponseEngine
from risk_ranking import (
    compute_risk,
    load_active_attack_nodes,
    load_centrality_ranking,
    load_ip_to_node_map,
)


def open_feedback_log(path):
    log_is_new = True
    try:
        with open(path):
            log_is_new = False
    except FileNotFoundError:
        pass
    fh = open(path, "a", newline="")
    # lineterminator="\n": avoid the default "\r\n", which embeds a
    # trailing \r into the last field and breaks exact-match shell parsing.
    writer = csv.writer(fh, lineterminator="\n")
    if log_is_new:
        writer.writerow(["timestamp", "node", "risk_before", "risk_after", "tier_before", "tier_after"])
        fh.flush()
    return fh, writer


def recompute_and_log(engine, centrality_rows, ip_to_node, detections_log, active_window,
                       previous_ranking, feedback_writer, feedback_fh):
    active_attack_nodes = load_active_attack_nodes(detections_log, active_window, ip_to_node)
    ranking = compute_risk(centrality_rows, active_attack_nodes)
    ranking_by_node = {row["node"]: row for row in ranking}

    now = time.time()
    changed = False
    for node, row in ranking_by_node.items():
        prev = previous_ranking.get(node)
        risk_before = prev["risk"] if prev is not None else 0.0
        risk_after = row["risk"]
        tier_before = engine.decide_tier(risk_before) if prev is not None else "n/a"
        tier_after = engine.decide_tier(risk_after)
        if prev is None or abs(risk_after - risk_before) > 1e-9:
            changed = True
            feedback_writer.writerow([now, node, round(risk_before, 3), round(risk_after, 3), tier_before, tier_after])
    if changed:
        feedback_fh.flush()

    return ranking_by_node


def rebalance_applied_tiers(engine, ranking_by_node, ip_to_node):
    """For every (source, target) pair the engine currently has a tier
    applied for, recompute the target's current risk/tier and
    escalate/de-escalate to match if it's changed."""
    for (source_ip, target_ip), entry in list(engine.state.items()):
        target_node = ip_to_node.get(target_ip)
        row = ranking_by_node.get(target_node)
        if row is None:
            continue
        new_tier = engine.decide_tier(row["risk"])
        if new_tier != entry["tier"]:
            print(f"[feedback_loop] re-ranking {source_ip} -> {target_ip} ({target_node}): "
                  f"tier {entry['tier']} -> {new_tier} (risk now {row['risk']:.3f})")
            engine.apply(source_ip, target_ip, row["risk"], new_tier)


def parse_args():
    parser = argparse.ArgumentParser(description="Risk-aware live feedback loop.")
    parser.add_argument("--iface", nargs="+", default=None,
                         help=f"Interfaces for syn_monitor to sniff on (default: {' '.join(DEFAULT_GATEWAY_IFACES)})")
    parser.add_argument("--threshold", type=float, default=10.0)
    parser.add_argument("--port", type=int, default=445)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--centrality-ranking", default="centrality_ranking.csv")
    parser.add_argument("--topology", default="topology.json")
    parser.add_argument("--detections-log", default="detections.csv")
    parser.add_argument("--actions-log", default="response_actions.csv")
    parser.add_argument("--feedback-log", default="feedback_log.csv")
    parser.add_argument("--active-window", type=float, default=30.0)
    parser.add_argument("--tier2-threshold", type=float, default=0.3)
    parser.add_argument("--tier3-threshold", type=float, default=0.8)
    parser.add_argument("--recheck-interval", type=float, default=5.0, help="Seconds between periodic re-ranks (default: 5)")
    parser.add_argument("--duration", type=float, default=None)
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

    feedback_fh, feedback_writer = open_feedback_log(args.feedback_log)
    previous_ranking = {}

    monitor.start_in_thread()
    print(f"[feedback_loop] running (dry_run={args.dry_run}), recheck every {args.recheck_interval}s...")

    start = time.time()
    last_recheck = 0.0
    try:
        while True:
            now = time.time()
            if args.duration is not None and (now - start) >= args.duration:
                break

            try:
                source_ip, target_ip, rate, ts = monitor.flagged_queue.get(timeout=0.5)
                active_attack_nodes = load_active_attack_nodes(args.detections_log, args.active_window, ip_to_node)
                risk_rows = compute_risk(centrality_rows, active_attack_nodes)
                target_node = ip_to_node.get(target_ip)
                target_risk = next((r["risk"] for r in risk_rows if r["node"] == target_node), 0.0)
                tier = engine.decide_tier(target_risk)
                print(f"[feedback_loop] {source_ip} -> {target_ip} ({target_node}) risk={target_risk:.3f} -> TIER{tier}")
                engine.apply(source_ip, target_ip, target_risk, tier)
            except queue.Empty:
                pass

            if now - last_recheck >= args.recheck_interval:
                last_recheck = now
                ranking_by_node = recompute_and_log(
                    engine, centrality_rows, ip_to_node, args.detections_log, args.active_window,
                    previous_ranking, feedback_writer, feedback_fh,
                )
                rebalance_applied_tiers(engine, ranking_by_node, ip_to_node)
                previous_ranking = ranking_by_node
    except KeyboardInterrupt:
        pass
    finally:
        engine.cleanup()
        if vaccine_agent is not None:
            vaccine_agent.close()
        engine.close()
        monitor.close()
        feedback_fh.close()


if __name__ == "__main__":
    main()
