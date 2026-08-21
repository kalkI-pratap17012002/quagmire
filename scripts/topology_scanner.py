#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 5: Topology & Service Inventory Scanner

Run inside rw_gateway_ns (it has routes to reach all three spokes):
    sudo ip netns exec rw_gateway_ns ~/riskengine-env/bin/python3 topology_scanner.py [options]

Probes each known spoke host for a small set of common ports via plain
TCP connect attempts (no packet crafting -- this is a straightforward
service-inventory sweep, unrelated to Phase 3's SYN-rate scanner). Writes
the resulting {name: {ip, open_ports}} inventory to topology.json.

The gateway itself is intentionally NOT probed here -- it's the routing
hub, added as the graph's 4th node separately by graph_model.py,
which already knows the fixed star-topology edges. This scanner only
builds the per-host service inventory, not the topology structure.
"""
import argparse
import json
import socket

# Matches this project's actual Phase 2 addressing (see
# phase2_setup_network.sh's design-note comment for why this
# differs from the plan doc's literal shared-subnet addressing).
DEFAULT_HOSTS = {
    "infected": "10.0.2.2",
    "critical": "10.0.3.2",
    "lowvalue": "10.0.4.2",
}
DEFAULT_PORTS = [22, 80, 445, 8080]


def probe_port(ip, port, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((ip, port)) == 0
    finally:
        sock.close()


def parse_args():
    parser = argparse.ArgumentParser(description="Risk-aware topology & service inventory scanner.")
    parser.add_argument("--ports", type=int, nargs="+", default=DEFAULT_PORTS,
                         help=f"Ports to probe on each host (default: {DEFAULT_PORTS})")
    parser.add_argument("--timeout", type=float, default=1.0, help="Per-port connect timeout in seconds (default: 1.0)")
    parser.add_argument("--out", default="topology.json", help="Output JSON path (default: topology.json)")
    return parser.parse_args()


def main():
    args = parse_args()
    inventory = {}

    for name, ip in DEFAULT_HOSTS.items():
        open_ports = [p for p in args.ports if probe_port(ip, p, args.timeout)]
        inventory[name] = {"ip": ip, "open_ports": open_ports}
        print(f"[topology_scanner] {name} ({ip}): open ports = {open_ports}")

    with open(args.out, "w") as f:
        json.dump(inventory, f, indent=2)
    print(f"[topology_scanner] wrote inventory for {len(inventory)} hosts -> {args.out}")


if __name__ == "__main__":
    main()
