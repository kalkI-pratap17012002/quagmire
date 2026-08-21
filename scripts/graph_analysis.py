#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 5: Graph Analysis (centrality + communities)

Computes betweenness centrality for every node in the topology graph,
runs Louvain community detection, and writes a ranked
centrality_ranking.csv (highest centrality first).

Written to scale to any graph size returned by graph_model's
load_graph() -- nothing here is hardcoded to this testbed's 4 nodes.
"""
import argparse
import csv

import networkx as nx
import community as community_louvain

from graph_model import load_graph, GRAPH_PATH


def analyze(g):
    centrality = nx.betweenness_centrality(g)
    partition = community_louvain.best_partition(g)

    rows = []
    for node in g.nodes():
        rows.append({
            "node": node,
            "centrality": centrality.get(node, 0.0),
            "community": partition.get(node, -1),
            "criticality": g.nodes[node].get("criticality", "n/a"),
        })
    rows.sort(key=lambda r: r["centrality"], reverse=True)
    return rows


def write_ranking(rows, path):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["node", "centrality", "community", "criticality"], lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def parse_args():
    parser = argparse.ArgumentParser(description="Risk-aware topology graph analysis.")
    parser.add_argument("--graph", default=GRAPH_PATH, help=f"Graph JSON path (default: {GRAPH_PATH})")
    parser.add_argument("--out", default="centrality_ranking.csv", help="Output ranking CSV path")
    return parser.parse_args()


def main():
    args = parse_args()
    g = load_graph(path=args.graph)
    rows = analyze(g)
    write_ranking(rows, args.out)

    print(f"[graph_analysis] {g.number_of_nodes()} nodes, {g.number_of_edges()} edges")
    for row in rows:
        print(f"  {row['node']:10s} centrality={row['centrality']:.3f} community={row['community']} criticality={row['criticality']}")
    print(f"[graph_analysis] wrote ranking -> {args.out}")


if __name__ == "__main__":
    main()
