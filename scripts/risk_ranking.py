#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 6: Risk Ranking Engine

Combines three signals into one composite risk score per node:

    risk = (CENTRALITY_WEIGHT * normalized(centrality)
            + CRITICALITY_WEIGHT * normalized(criticality)) * attack_multiplier

  - normalized(centrality): betweenness centrality from Phase 5's
    centrality ranking CSV, already in [0, 1] (networkx's
    betweenness_centrality() is normalized by default).
  - normalized(criticality): a fixed 0-1 mapping of the node's
    hand-configured criticality tier --
        high=1.0, medium=0.5, low=0.2, n/a=0.0
  - attack_multiplier: 2.0 if this node is currently the source or
    target of an active detection (Phase 4's detections CSV, within the
    last --active-window seconds), else 1.0.
  - CENTRALITY_WEIGHT=0.4, CRITICALITY_WEIGHT=0.6 (sum to 1.0 for a
    directly interpretable 0-1 composite score before the multiplier).

WHY ADDITIVE, NOT MULTIPLICATIVE (the plan doc's own example formula was
`centrality * criticality * multiplier` -- worth being able to explain
why this deliberately deviates from that): in this lab's star topology,
every leaf node (rw_critical_ns, rw_lowvalue_ns, rw_infected_ns) has
*exactly* 0.0 betweenness centrality -- no leaf ever sits on a shortest
path between two other nodes, which is correct, expected behavior for a
star graph, not a bug. A multiplicative formula means any node with
centrality=0 gets risk=0 regardless of criticality, so a high-value
leaf asset (e.g. a database server) and a low-value one would be
mathematically tied at zero risk -- centrality and criticality are
independent risk dimensions (structural importance vs. business value),
and AND-gating them zeroes out legitimate risk from valuable-but-
peripheral nodes. The additive weighted form avoids that: a node's
criticality alone can still differentiate it from another node even
when both have identical (including zero) centrality.

Output: a sorted risk ranking CSV, highest risk first.
"""
import argparse
import csv
import json
import time

CENTRALITY_WEIGHT = 0.4
CRITICALITY_WEIGHT = 0.6

CRITICALITY_WEIGHTS = {
    "high": 1.0,
    "medium": 0.5,
    "low": 0.2,
    "n/a": 0.0,
}


def load_centrality_ranking(path):
    rows = []
    with open(path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append({
                "node": row["node"],
                "centrality": float(row["centrality"]),
                "criticality": row.get("criticality", "n/a"),
            })
    return rows


def load_ip_to_node_map(topology_path):
    try:
        with open(topology_path) as f:
            inventory = json.load(f)
    except FileNotFoundError:
        return {}
    return {info["ip"]: name for name, info in inventory.items() if "ip" in info}


def load_active_attack_nodes(detections_path, active_window, ip_to_node):
    """Return the set of node names that are currently the source or
    target of a detection within the last active_window seconds."""
    active = set()
    now = time.time()
    try:
        with open(detections_path) as f:
            reader = csv.DictReader(f)
            for row in reader:
                ts = float(row["timestamp"])
                if now - ts > active_window:
                    continue
                for key in ("source_ip", "target_ip"):
                    ip = row.get(key)
                    node = ip_to_node.get(ip)
                    if node:
                        active.add(node)
    except FileNotFoundError:
        pass
    return active


def compute_risk(centrality_rows, active_attack_nodes):
    results = []
    for row in centrality_rows:
        node = row["node"]
        centrality = row["centrality"]
        criticality_label = row["criticality"]
        criticality_weight = CRITICALITY_WEIGHTS.get(criticality_label, 0.0)
        multiplier = 2.0 if node in active_attack_nodes else 1.0
        risk = (CENTRALITY_WEIGHT * centrality + CRITICALITY_WEIGHT * criticality_weight) * multiplier
        results.append({
            "node": node,
            "risk": risk,
            "centrality": centrality,
            "criticality": criticality_label,
            "under_attack": node in active_attack_nodes,
        })
    results.sort(key=lambda r: r["risk"], reverse=True)
    return results


def write_ranking(rows, path):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["node", "risk", "centrality", "criticality", "under_attack"], lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def parse_args():
    parser = argparse.ArgumentParser(description="Risk-aware composite risk ranking engine.")
    parser.add_argument("--centrality-ranking", default="centrality_ranking.csv")
    parser.add_argument("--topology", default="topology.json")
    parser.add_argument("--detections", default="detections.csv")
    parser.add_argument("--active-window", type=float, default=30.0, help="Seconds a detection counts as 'currently active' (default: 30)")
    parser.add_argument("--out", default="risk_ranking.csv")
    return parser.parse_args()


def main():
    args = parse_args()
    centrality_rows = load_centrality_ranking(args.centrality_ranking)
    ip_to_node = load_ip_to_node_map(args.topology)
    active_attack_nodes = load_active_attack_nodes(args.detections, args.active_window, ip_to_node)
    results = compute_risk(centrality_rows, active_attack_nodes)
    write_ranking(results, args.out)

    print(f"[risk_ranking] active-attack nodes: {sorted(active_attack_nodes) or 'none'}")
    for row in results:
        print(f"  {row['node']:10s} risk={row['risk']:.3f} centrality={row['centrality']:.3f} "
              f"criticality={row['criticality']} under_attack={row['under_attack']}")
    print(f"[risk_ranking] wrote ranking -> {args.out}")


if __name__ == "__main__":
    main()
