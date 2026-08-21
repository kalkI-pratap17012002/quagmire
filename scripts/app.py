#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 10: Application Layer (Live Dashboard + Demo)

Ties Phases 4-9 together into ONE running orchestrator process. Run
inside rw_gateway_ns, as root, AFTER Phase 2's topology and Phase 3's
listeners (on rw_critical_ns and rw_lowvalue_ns) are already up:

    sudo ip netns exec rw_gateway_ns ~/riskengine-env/bin/python3 app.py

(Run directly from an interactive shell like that, `~` expands correctly
via the invoking shell before sudo/netns even see it. If launching this
from WITHIN another script's nested `sudo ip netns exec ... bash -c
"..."` -- as phase10_test.sh does -- pass the venv's python
path explicitly via the RISKAWARE_VENV_PY environment variable instead
of relying on this module's own $SUDO_USER-based detection: a second
level of sudo nesting resets $SUDO_USER to "root" under Ubuntu's default
env_reset behavior, since the process calling that second sudo is
already root by then, not the original login user.)

Then open http://<gateway>:8000/ (or curl it) from wherever can reach
rw_gateway_ns's namespace -- in this lab, that's this same host, so
`curl http://127.0.0.1:8000/` from inside rw_gateway_ns, or port-forward
as needed.

On startup: builds the topology/graph/centrality ranking (Phase 5) once,
then starts Phase 4's SynMonitor + Phase 7's ResponseEngine (+ Phase 9's
VaccineAgent if posix_ipc is available) in a background thread running
the same reactive-detection + periodic-re-rank loop as Phase 8's
feedback loop -- reusing those exact classes/functions as a library
rather than re-implementing any of this.

Proper start/stop: FastAPI's lifespan context manager runs this setup
before the server starts accepting requests, and tears it all down
(cleanup() on the engine, closing the vaccine agent, stopping the
background thread) when the server shuts down. uvicorn already installs
SIGINT/SIGTERM handlers that trigger this shutdown sequence, so this is
not a script you kill with Ctrl+C messily -- Ctrl+C triggers the same
graceful lifespan teardown as a normal stop.

/run-demo runs a scripted before/after scenario: a baseline leg with
enforcement disabled (SynMonitor still detects and logs, but the
response engine never applies any tier), then an intervention leg with
enforcement re-enabled, comparing connection success/timing, time to
detection, time to containment, and whether the target node ended up
protected.
"""
import contextlib
import csv
import json
import os
import pwd
import subprocess
import threading
import time
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from syn_monitor import SynMonitor, DEFAULT_GATEWAY_IFACES
from response_engine import ResponseEngine
from risk_ranking import (
    compute_risk,
    load_active_attack_nodes,
    load_centrality_ranking,
    load_ip_to_node_map,
)
from topology_scanner import DEFAULT_HOSTS, probe_port, DEFAULT_PORTS
import graph_model as graph_model
import graph_analysis as graph_analysis

SCRIPT_DIR = Path(__file__).resolve().parent


def real_home():
    """This whole process runs as root (via sudo ip netns exec), so
    Path.home()/$HOME resolve to /root, not the real user's home where
    ~/riskengine-env actually lives. Resolve via $SUDO_USER instead.

    NOTE: this only works for a SINGLE level of sudo. This app is
    launched via a doubly-nested chain (outer `sudo ./phaseN_test.sh` ->
    `sudo ip netns exec rw_gateway_ns ... app.py`), and with
    Ubuntu's default env_reset sudoers behavior, that second sudo call
    recomputes $SUDO_USER based on ITS OWN invoking user -- which is
    already root by that point (not literally "dell" anymore), so
    $SUDO_USER comes back as "root", resolving to /root instead of the
    real home. See VENV_PY below for how this is actually avoided."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            pass
    return Path.home()


# Prefer an explicitly-passed path over re-deriving it here: the caller
# (e.g. phase10_test.sh) already knows the correct venv path
# from ITS OWN single-level sudo context, before any nesting has a chance
# to reset $SUDO_USER. Only fall back to real_home()'s guess -- which is
# unreliable once nested this deep -- if nothing was explicitly passed
# (e.g. when testing this module directly in a shallower context).
VENV_PY = os.environ.get("RISKAWARE_VENV_PY") or str(real_home() / "riskengine-env" / "bin" / "python3")

TOPOLOGY_PATH = str(SCRIPT_DIR / "topology.json")
GRAPH_PATH = str(SCRIPT_DIR / "topology_graph.json")
CENTRALITY_PATH = str(SCRIPT_DIR / "centrality_ranking.csv")
CRITICALITY_CONFIG_PATH = str(SCRIPT_DIR / "criticality_config.json")
DETECTIONS_PATH = str(SCRIPT_DIR / "detections.csv")
ACTIONS_PATH = str(SCRIPT_DIR / "response_actions.csv")
FEEDBACK_PATH = str(SCRIPT_DIR / "feedback_log.csv")
VACCINE_ACTIONS_PATH = str(SCRIPT_DIR / "vaccine_actions.csv")
MARKER_PATH = str(SCRIPT_DIR / "marker.json")

CRITICAL_IP = DEFAULT_HOSTS["critical"]
LOWVALUE_IP = DEFAULT_HOSTS["lowvalue"]
INFECTED_IP = DEFAULT_HOSTS["infected"]
PORT = 445
ACTIVE_WINDOW = 30.0
TIER2_THRESHOLD = 0.3
TIER3_THRESHOLD = 0.8
RECHECK_INTERVAL = 2.0


class Orchestrator:
    """Owns every live component (SynMonitor, ResponseEngine, optional
    VaccineAgent, background re-rank thread) and the shared state the
    dashboard reads. One instance per running app process."""

    def __init__(self):
        self.lock = threading.Lock()
        self.centrality_rows = []
        self.ip_to_node = {}
        self.node_to_ip = {}
        self.events = []  # list of {time, type, detail}, most recent last
        self.enforcement_enabled = True
        self.stop_event = threading.Event()
        self.thread = None

        self.monitor = None
        self.engine = None
        self.vaccine_agent = None

    def build_topology(self):
        inventory = {}
        for name, ip in DEFAULT_HOSTS.items():
            open_ports = [p for p in DEFAULT_PORTS if probe_port(ip, p, 1.0)]
            inventory[name] = {"ip": ip, "open_ports": open_ports}
        with open(TOPOLOGY_PATH, "w") as f:
            json.dump(inventory, f, indent=2)

        graph = graph_model.build_graph(TOPOLOGY_PATH, CRITICALITY_CONFIG_PATH)
        graph_model.save_graph(graph, GRAPH_PATH)
        rows = graph_analysis.analyze(graph)
        graph_analysis.write_ranking(rows, CENTRALITY_PATH)

        self.centrality_rows = load_centrality_ranking(CENTRALITY_PATH)
        self.ip_to_node = load_ip_to_node_map(TOPOLOGY_PATH)
        self.node_to_ip = {v: k for k, v in self.ip_to_node.items()}

    def start(self):
        self.build_topology()

        self.monitor = SynMonitor(iface=None, threshold=10.0, log_file=DETECTIONS_PATH)

        vaccine_agent = None
        try:
            from vaccine_agent import VaccineAgent
            if Path(MARKER_PATH).exists():
                vaccine_agent = VaccineAgent(marker_path=MARKER_PATH, log_file=VACCINE_ACTIONS_PATH)
                self.log_event("info", "vaccine deception enabled (Phase 9)")
        except (ImportError, FileNotFoundError) as e:
            self.log_event("info", f"vaccine deception disabled ({e})")
        self.vaccine_agent = vaccine_agent

        self.engine = ResponseEngine(
            port=PORT, log_file=ACTIONS_PATH, dry_run=False,
            tier2_threshold=TIER2_THRESHOLD, tier3_threshold=TIER3_THRESHOLD,
            vaccine_agent=vaccine_agent,
        )

        self.monitor.start_in_thread()
        # Every other phase in this project starts its engine, then sleeps
        # 2s before sending any traffic, because scapy's sniff() needs a
        # moment to actually attach its raw sockets after being started --
        # sending real packets before that window elapses means they're
        # sent into a sniffer that isn't listening yet. Here, HTTP
        # readiness (which the test script polls) and sniffer readiness
        # are two different things: uvicorn can start accepting requests
        # the instant this function returns, well before the sniff thread
        # has actually attached. Without this wait, a /run-demo call
        # arriving right after startup can race the sniffer entirely.
        time.sleep(2)
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        self.log_event("info", "orchestrator started")

    def stop(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=5.0)
        if self.engine is not None:
            self.engine.cleanup()
            self.engine.close()
        if self.vaccine_agent is not None:
            self.vaccine_agent.close()
        if self.monitor is not None:
            self.monitor.close()
        self.log_event("info", "orchestrator stopped, all rules cleaned up")

    def log_event(self, event_type, detail):
        with self.lock:
            self.events.append({"time": time.strftime("%H:%M:%S"), "type": event_type, "detail": detail})
            self.events = self.events[-200:]

    def _loop(self):
        last_recheck = 0.0
        while not self.stop_event.is_set():
            try:
                source_ip, target_ip, rate, ts = self.monitor.flagged_queue.get(timeout=0.5)
            except Exception:
                source_ip = None

            if source_ip is not None:
                active_attack_nodes = load_active_attack_nodes(DETECTIONS_PATH, ACTIVE_WINDOW, self.ip_to_node)
                risk_rows = compute_risk(self.centrality_rows, active_attack_nodes)
                target_node = self.ip_to_node.get(target_ip, target_ip)
                target_risk = next((r["risk"] for r in risk_rows if r["node"] == target_node), 0.0)
                tier = self.engine.decide_tier(target_risk)
                self.log_event("detection", f"{source_ip} -> {target_ip} ({target_node}) rate={rate:.1f}/s risk={target_risk:.3f} -> tier {tier}")
                if self.enforcement_enabled:
                    self.engine.apply(source_ip, target_ip, target_risk, tier)
                    self.log_event("response", f"tier {tier} applied for {source_ip} -> {target_ip}")
                else:
                    self.log_event("response", f"enforcement disabled (baseline mode) -- tier {tier} NOT applied")

            now = time.time()
            if now - last_recheck >= RECHECK_INTERVAL:
                last_recheck = now
                if self.enforcement_enabled:
                    active_attack_nodes = load_active_attack_nodes(DETECTIONS_PATH, ACTIVE_WINDOW, self.ip_to_node)
                    risk_rows = compute_risk(self.centrality_rows, active_attack_nodes)
                    ranking_by_node = {r["node"]: r for r in risk_rows}
                    for (source_ip, target_ip), entry in list(self.engine.state.items()):
                        target_node = self.ip_to_node.get(target_ip)
                        row = ranking_by_node.get(target_node)
                        if row is None:
                            continue
                        new_tier = self.engine.decide_tier(row["risk"])
                        if new_tier != entry["tier"]:
                            self.log_event("response", f"re-rank: {source_ip}->{target_ip} tier {entry['tier']} -> {new_tier}")
                            self.engine.apply(source_ip, target_ip, row["risk"], new_tier)

    def current_tiers(self):
        """node -> current tier (0 if nothing currently applied)."""
        tiers = {}
        if self.engine is not None:
            for (source_ip, target_ip), entry in self.engine.state.items():
                node = self.ip_to_node.get(target_ip)
                if node:
                    tiers[node] = max(tiers.get(node, 0), entry["tier"])
        return tiers

    def current_rates(self):
        """Best-effort live SYN rate snapshot per (source, target) pair,
        from SynMonitor's own sliding-window timestamps -- keyed by
        (src_ip, dst_ip) since the same attacker can be flooding two
        different targets concurrently, each with its own rate."""
        rates = {}
        if self.monitor is None:
            return rates
        now = time.time()
        with self.monitor._lock:
            for (src_ip, dst_ip), dq in self.monitor._timestamps.items():
                recent = [t for t in dq if now - t <= self.monitor.window]
                if recent:
                    rates[f"{src_ip}->{dst_ip}"] = {"source": src_ip, "target": dst_ip, "rate": len(recent) / self.monitor.window}
        return rates


orch = Orchestrator()


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    orch.start()
    yield
    orch.stop()


app = FastAPI(lifespan=lifespan)


@app.get("/", response_class=HTMLResponse)
async def index():
    return (SCRIPT_DIR.parent / "dashboard.html").read_text()


@app.get("/api/status")
async def status():
    tiers = orch.current_tiers()
    nodes = [{"name": "gateway", "ip": None, "tier": 0}]
    for name, ip in DEFAULT_HOSTS.items():
        nodes.append({"name": name, "ip": ip, "tier": tiers.get(name, 0)})

    with orch.lock:
        events = list(reversed(orch.events[-30:]))

    return JSONResponse({
        "nodes": nodes,
        "events": events,
        "rates": orch.current_rates(),
    })


def _attempt_connections(target_ip, count, timeout):
    successes = 0
    total_time = 0.0
    for _ in range(count):
        start = time.time()
        cmd = ["sudo", "ip", "netns", "exec", "rw_infected_ns", "bash", "-c",
               f"echo | nc -w {int(timeout)} {target_ip} {PORT}"]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
            if "riskaware-tarpit-lab listener ready" in result.stdout:
                successes += 1
        except subprocess.TimeoutExpired:
            pass
        total_time += time.time() - start
    avg_time = total_time / count if count else 0.0
    return successes, avg_time


def _run_scan(target_ip, rate, duration):
    cmd = ["sudo", "ip", "netns", "exec", "rw_infected_ns", VENV_PY, str(SCRIPT_DIR / "mock_scanner.py"),
           "--target-ip", target_ip, "--target-port", str(PORT), "--rate", str(rate),
           "--duration", str(duration), "--log-file", str(SCRIPT_DIR / "demo_scanner_log.csv")]
    print(f"[app] _run_scan command: {' '.join(cmd)}", flush=True)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 10)
    except subprocess.TimeoutExpired as e:
        print(f"[app] _run_scan TIMED OUT: {e}", flush=True)
        orch.log_event("error", f"scanner subprocess timed out: {e}")
        return
    print(f"[app] _run_scan returncode={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}", flush=True)
    if result.returncode != 0:
        orch.log_event("error", f"scanner subprocess failed (rc={result.returncode}): {result.stderr.strip()[:200]}")
    else:
        orch.log_event("scan", f"scanner completed: {result.stdout.strip().splitlines()[-1] if result.stdout.strip() else '(no output)'}")


@app.post("/run-demo")
async def run_demo():
    orch.log_event("demo", "starting scripted before/after demo")

    # --- BASELINE leg: enforcement disabled ---
    orch.enforcement_enabled = False
    orch.log_event("demo", "baseline leg: enforcement disabled")
    baseline_before_success, baseline_before_avg = _attempt_connections(CRITICAL_IP, 2, 3)

    scan_start = time.time()
    _run_scan(CRITICAL_IP, 15, 8)
    time.sleep(2)

    time_to_detection = None
    try:
        with open(DETECTIONS_PATH) as f:
            for row in csv.DictReader(f):
                ts = float(row["timestamp"])
                if ts >= scan_start:
                    time_to_detection = ts - scan_start
                    break
    except FileNotFoundError:
        pass

    baseline_success, baseline_avg = _attempt_connections(CRITICAL_IP, 3, 3)
    orch.log_event("demo", f"baseline result: {baseline_success}/3 succeeded, avg {baseline_avg:.2f}s")

    # --- INTERVENTION leg: enforcement enabled ---
    orch.enforcement_enabled = True
    orch.log_event("demo", "intervention leg: enforcement enabled")

    containment_start = time.time()
    _run_scan(CRITICAL_IP, 15, 8)

    time_to_containment = None
    for _ in range(10):
        if any(target_ip == CRITICAL_IP for (_, target_ip) in orch.engine.state.keys()):
            time_to_containment = time.time() - containment_start
            break
        time.sleep(1)

    intervention_success, intervention_avg = _attempt_connections(CRITICAL_IP, 3, 3)
    orch.log_event("demo", f"intervention result: {intervention_success}/3 succeeded, avg {intervention_avg:.2f}s")

    node_protected = intervention_success == 0 and baseline_success > 0

    result = {
        "baseline": {
            "attempts": 3,
            "success_count": baseline_success,
            "success_rate_pct": round(100 * baseline_success / 3, 1),
            "avg_time_s": round(baseline_avg, 2),
        },
        "intervention": {
            "attempts": 3,
            "success_count": intervention_success,
            "success_rate_pct": round(100 * intervention_success / 3, 1),
            "avg_time_s": round(intervention_avg, 2),
        },
        "time_to_detection_s": round(time_to_detection, 2) if time_to_detection is not None else None,
        "time_to_containment_s": round(time_to_containment, 2) if time_to_containment is not None else None,
        "node_protected": node_protected,
    }
    orch.log_event("demo", f"demo complete: node_protected={node_protected}")
    return JSONResponse(result)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
