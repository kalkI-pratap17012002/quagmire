#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 9: Vaccine Deception Agent

Reads a marker string from marker.json (Phase 9's
marker_extractor.py) and creates + holds open a named POSIX
semaphore matching it, via Python's posix_ipc module. This simulates a
narrow, REAL technique some malware (WannaCry among them) actually uses:
checking for a specific mutex/semaphore/marker before infecting, as a
self-check to avoid re-infection or detect a sandbox. If a "vaccine"
matching that exact marker is already present, such malware's own
self-check succeeds and it backs off -- deploying the marker proactively
can make an already-known malware family treat an un-infected host as if
it were already infected.

THIS IS NOT A GENERAL DEFENSE. It only works against malware using this
exact, static, already-known marker/mutex-check technique. It does
nothing against malware that doesn't check for a marker at all, or uses
one we don't already know. Documented explicitly so this is never
mistaken for broad protection -- see response_engine.py's
docstring for how this is gated to only ever fire for nodes already
flagged high-risk (Tier 3), never broadcast indiscriminately.

LAB LIMITATION: this testbed uses network namespaces only (not mount
namespaces), so /dev/shm -- where Linux backs named POSIX semaphores --
is shared across every namespace on this host, including the root one.
The semaphore isn't actually isolated "on" the targeted node the way a
real separate host would be; which node it conceptually protects is
tracked in this class's own bookkeeping/log (which node's Tier 3
decision triggered the deploy() call), not by any OS-level per-host
isolation. Documented rather than silently glossed over.
"""
import csv
import json
import time

import posix_ipc


def load_marker(marker_path="marker.json"):
    with open(marker_path) as f:
        data = json.load(f)
    return data["marker"]


class VaccineAgent:
    """Tracks deployed vaccine semaphores, keyed by node (here, target
    IP), so they can be explicitly removed later -- never left behind
    indefinitely once a Tier 3 response is lifted."""

    def __init__(self, marker_path="marker.json", log_file="vaccine_actions.csv"):
        self.marker = load_marker(marker_path)
        self._deployed = {}  # node -> posix_ipc.Semaphore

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
            self._writer.writerow(["timestamp", "node", "action", "marker"])
            self._log_fh.flush()

    def deploy(self, node):
        """Create and hold open a semaphore matching the marker for this
        node. No-op if already deployed for this node."""
        if node in self._deployed:
            return
        sem = posix_ipc.Semaphore(self.marker, flags=posix_ipc.O_CREAT, initial_value=1)
        self._deployed[node] = sem
        self._writer.writerow([time.time(), node, "deploy", self.marker])
        self._log_fh.flush()
        print(f"[vaccine_agent] deployed marker '{self.marker}' for node '{node}'")

    def is_deployed(self, node):
        return node in self._deployed

    def remove(self, node):
        sem = self._deployed.pop(node, None)
        if sem is None:
            return
        try:
            sem.close()
            sem.unlink()
        except posix_ipc.ExistentialError:
            pass
        self._writer.writerow([time.time(), node, "remove", self.marker])
        self._log_fh.flush()
        print(f"[vaccine_agent] removed marker for node '{node}'")

    def remove_all(self):
        for node in list(self._deployed.keys()):
            self.remove(node)

    def close(self):
        self._log_fh.close()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Standalone vaccine agent invocation (for direct testing).")
    parser.add_argument("--marker-file", default="marker.json")
    parser.add_argument("--log-file", default="vaccine_actions.csv")
    parser.add_argument("--node", default="critical")
    parser.add_argument("--hold-seconds", type=float, default=30.0, help="How long to hold the semaphore before removing it (default: 30)")
    args = parser.parse_args()

    agent = VaccineAgent(marker_path=args.marker_file, log_file=args.log_file)
    agent.deploy(args.node)
    print(f"[vaccine_agent] holding for {args.hold_seconds}s...")
    time.sleep(args.hold_seconds)
    agent.remove(args.node)
    agent.close()
