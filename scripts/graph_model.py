#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 5: Topology Graph Model

Builds a NetworkX graph from topology.json (Phase 5's scanner
output) plus this lab's known, fixed star topology (gateway <-> each
spoke -- this testbed's edges are direct veth adjacency, not discovered
by scanning). Node criticality is layered on from a hand-editable
criticality_config.json, created with sensible defaults the
first time this runs if it doesn't already exist.

Exposes build_graph(), load_graph(), save_graph(), get_node_criticality()
for reuse by graph_analysis.py and later phases.

Graphs are serialized as a plain {"nodes": [...], "edges": [...]} JSON
dict rather than via networkx's own node_link_data/graph helpers, to
avoid depending on which node_link schema version ("links" vs "edges"
key) happens to be installed.
"""
import argparse
import json

import networkx as nx

TOPOLOGY_PATH = "topology.json"
CRITICALITY_CONFIG_PATH = "criticality_config.json"
GRAPH_PATH = "topology_graph.json"

GATEWAY_NODE = "gateway"

DEFAULT_CRITICALITY = {
    "gateway": "n/a",
    "infected": "n/a",
    "critical": "high",
    "lowvalue": "low",
}


def _load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def _ensure_criticality_config(path):
    """Return the criticality config, writing the default one first if it
    doesn't exist yet -- so there's something on disk to hand-edit."""
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        with open(path, "w") as f:
            json.dump(DEFAULT_CRITICALITY, f, indent=2)
        return dict(DEFAULT_CRITICALITY)


def build_graph(topology_path=TOPOLOGY_PATH, criticality_path=CRITICALITY_CONFIG_PATH):
    inventory = _load_json(topology_path, {})
    criticality = _ensure_criticality_config(criticality_path)

    g = nx.Graph()
    g.add_node(GATEWAY_NODE, ip=None, open_ports=[], criticality=criticality.get(GATEWAY_NODE, "n/a"))

    for name, info in inventory.items():
        g.add_node(
            name,
            ip=info.get("ip"),
            open_ports=info.get("open_ports", []),
            criticality=criticality.get(name, "n/a"),
        )
        # Fixed lab topology: every spoke connects directly to the gateway
        # (star), regardless of what the scanner found about its open
        # ports -- this edge represents direct veth adjacency, not
        # something inferred from the service scan.
        g.add_edge(GATEWAY_NODE, name)

    return g


def load_graph(path=GRAPH_PATH, topology_path=TOPOLOGY_PATH, criticality_path=CRITICALITY_CONFIG_PATH):
    """Load a previously saved graph if present, otherwise build fresh
    from topology.json + criticality_config.json."""
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return build_graph(topology_path, criticality_path)

    g = nx.Graph()
    for node in data["nodes"]:
        node_id = node["id"]
        attrs = {k: v for k, v in node.items() if k != "id"}
        g.add_node(node_id, **attrs)
    for u, v in data["edges"]:
        g.add_edge(u, v)
    return g


def save_graph(g, path=GRAPH_PATH):
    data = {
        "nodes": [{"id": n, **g.nodes[n]} for n in g.nodes()],
        "edges": [[u, v] for u, v in g.edges()],
    }
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def get_node_criticality(g, node):
    return g.nodes[node].get("criticality", "n/a")


def parse_args():
    parser = argparse.ArgumentParser(description="Risk-aware topology graph model.")
    parser.add_argument("--topology", default=TOPOLOGY_PATH, help=f"Input topology JSON (default: {TOPOLOGY_PATH})")
    parser.add_argument("--criticality-config", default=CRITICALITY_CONFIG_PATH, help=f"Criticality config JSON (default: {CRITICALITY_CONFIG_PATH})")
    parser.add_argument("--out", default=GRAPH_PATH, help=f"Output graph JSON path (default: {GRAPH_PATH})")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    graph = build_graph(args.topology, args.criticality_config)
    save_graph(graph, args.out)
    print(f"[graph_model] built graph: {graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges -> {args.out}")
