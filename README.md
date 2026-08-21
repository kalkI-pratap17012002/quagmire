# Quagmire — Risk-Aware Adaptive Tarpit

A self-contained Linux lab that detects network scanning/worm-propagation behavior, scores how much it actually threatens your network using topology and asset-criticality data, and responds with graduated countermeasures — from a light rate-limit up to a full deception-backed isolation — instead of one blunt block rule for every attacker.

Built and tested end-to-end on a real Ubuntu host using Linux network namespaces, the `TARPIT` iptables target, and a live FastAPI dashboard. Includes a pipeline for replaying real captured worm traffic (including a real WannaCry/EternalBlue capture) against the live system to see how it actually performs against real malware, not just synthetic test traffic.

## Why "risk-aware"?

Most simple tarpit/IPS setups treat every flagged source the same way: detect a scan, block it. That's fine until the attacker is scanning your backup server and your payment database at the same rate — a flat response can't tell the difference. Quagmire builds a graph of your network, computes each node's structural importance (betweenness centrality) and community membership, combines that with a hand-configurable criticality label (`high`/`medium`/`low`/`n/a`), and uses the resulting risk score to decide **how hard to respond** — the same attack against a low-value host gets rate-limited, while the identical attack against a high-value host gets tarpitted *and* isolated.

## Features

- **SYN-rate anomaly detection** — sliding-window detector sniffing all gateway-facing interfaces, keyed per `(source, target)` pair so one attacker hitting multiple targets concurrently is tracked independently for each.
- **Topology-aware risk ranking** — builds a live graph of the network (`NetworkX`), computes betweenness centrality and Louvain community detection, and combines centrality with asset criticality into a single composite risk score, doubled while a node is under active attack.
- **3-tier graduated response** — Tier 1 (rate-limit), Tier 2 (full `TARPIT` — the classic zero-window "hang the connection forever" technique), Tier 3 (tarpit + full isolation), chosen automatically from the target's live risk score.
- **Live feedback loop** — periodically re-ranks risk and re-balances already-applied tiers as the situation changes, not just a one-shot decision at detection time.
- **Vaccine deception (optional)** — deploys a fake POSIX-semaphore "marker" on a node under Tier 3, simulating an immunization signal an attacker's reconnaissance might check for.
- **Live dashboard + scripted demo** — a FastAPI app ties detection, ranking, response, and the feedback loop into one process, with a one-click `/run-demo` endpoint that runs a baseline (no defense) vs. intervention (defense on) comparison and reports real measured before/after numbers.
- **Real worm-traffic replay & analysis** — replay actual captured malware traffic (not synthetic scans) against the live system:
  - A real WannaCry/EternalBlue capture, ready to run out of the box.
  - A generalized pipeline that takes **any pcap you provide**, auto-detects the dominant attacker↔target flow and its port, remaps it onto the lab, and replays it — see [Analyzing your own capture](#analyzing-your-own-capture) below.

## Architecture

```
                          ┌───────────────────┐
                          │   rw_gateway_ns    │
                          │  (routes + risk    │
                          │   engine live)     │
                          └─────────┬──────────┘
                    ┌────────────────┼────────────────┐
                    │                │                │
           ┌────────┴───────┐ ┌──────┴───────┐ ┌──────┴───────┐
           │ rw_infected_ns │ │ rw_critical_ns│ │ rw_lowvalue_ns│
           │  10.0.2.2      │ │  10.0.3.2     │ │  10.0.4.2     │
           │ (attacker/     │ │ (high         │ │ (low          │
           │  compromised)  │ │  criticality) │ │  criticality) │
           └────────────────┘ └───────────────┘ └────────────────┘
```

Four Linux network namespaces connected by veth pairs, with the gateway namespace acting as a real router (`FORWARD` chain, `ip_forward` enabled) between three spokes. `rw_infected_ns` plays the already-compromised attacker; `rw_critical_ns` and `rw_lowvalue_ns` are two differently-valued targets, so the risk engine has something meaningful to differentiate between.

**Pipeline:** `syn_monitor.py` sniffs the gateway's interfaces → flags a `(source, target)` pair exceeding the SYN-rate threshold → `risk_ranking.py` scores the target using live centrality + criticality + attack status → `response_engine.py` picks a tier and applies the matching `iptables` rules → `feedback_loop.py` (in the live app) keeps re-evaluating and adjusting as things change.

## Requirements

- A dedicated Ubuntu Linux host (tested on Ubuntu with kernel 7.x) — **not** a container or a machine you use for anything else. This modifies `iptables`, loads a kernel module, and creates network namespaces.
- `sudo` access.
- Internet access for the initial setup (package install, cloning `xtables-addons`, downloading the sample WannaCry capture).

Everything else (the `xtables-addons` TARPIT kernel module, the Python virtualenv, all dependencies) is installed by `phase1_setup_host.sh`.

## Quick start

```bash
git clone <this-repo-url> quagmire
cd quagmire/scripts

# Phase 1: host prep — installs the toolchain, builds the TARPIT kernel
# module from xtables-addons, creates a Python venv at ~/riskengine-env
sudo ./phase1_setup_host.sh
sudo ./phase1_test.sh

# Phases 2-10: build the topology, then verify each capability in turn
# (each script tears down and rebuilds a fresh topology, so they're safe
# to re-run individually or in sequence)
sudo ./phase2_test.sh
sudo ./phase3_test.sh
sudo ./phase4_test.sh
sudo ./phase5_test.sh
sudo ./phase6_test.sh
sudo ./phase7_test.sh
sudo ./phase8_test.sh
sudo ./phase9_setup.sh && sudo ./phase9_test.sh
sudo ./phase10_test.sh
```

Each script prints `OVERALL: PASS` (or a detailed failure) and cleans up its own namespaces on exit. Phase 10's test also writes `final_report.md` with real measured numbers from a live baseline-vs-intervention run.

## See the live dashboard yourself

```bash
sudo ./phase2_setup_network.sh
sudo ip netns exec rw_gateway_ns ~/riskengine-env/bin/python3 app.py
# then, from another terminal on the same host:
sudo ip netns exec rw_gateway_ns curl -s -X POST http://127.0.0.1:8000/run-demo
```
Or open `http://<host>:8000/` from inside `rw_gateway_ns` for the dashboard UI — colored node status by tier, a live event feed, and a "Run Demo" button.

## Replaying real worm traffic

### The built-in WannaCry capture (Phase 11)

```bash
sudo ./phase11_wannacry_replay_setup.sh   # downloads + prepares a real WannaCry/EternalBlue capture
sudo ./phase11_wannacry_replay_test.sh    # replays it at original speed against the live response engine
```
This replays [CTU-Malware-Capture-Botnet-253-1](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-253-1/) (public research dataset from the Stratosphere Lab, CTU University), remapped onto the lab's addressing. The result on this exact capture is a legitimate `NOT DETECTED` finding — this specific WannaCry sample propagates in a low-and-slow pattern (8 flows over ~442 seconds) that never crosses the default 10 SYN/s flood threshold, a real and interesting limitation, not a bug.

### Analyzing your own capture

Have a pcap of worm/malware traffic you captured yourself? Phase 12 generalizes the same pipeline to any input:

```bash
sudo ./phase12_custom_worm_replay_setup.sh /path/to/your_capture.pcap
sudo ./phase12_custom_worm_replay_test.sh
```
Setup auto-detects the busiest `(source, destination, port)` flow in your capture — no need to know the protocol/port in advance — remaps it onto the lab, and the test replays it against the live engine, reporting `DETECTED`, `NOT DETECTED (finding)`, or `INFRA FAILURE`.

> **Getting the capture safely**: never run a live malware sample on your everyday machine or connect it to a real network. Detonate it in a properly isolated sandbox instead — a VM with host-only/internal-only networking, snapshotted beforehand so you can revert it, optionally running a network simulator like INetSim or FakeNet-NG so the sample believes it has connectivity. Capture its traffic with `tcpdump -w capture.pcap` inside that sandbox, and only bring the resulting **pcap file** here — never the sample itself. This project only ever replays previously-captured packets; it never executes anything.

## How the risk score works

```
risk = (0.4 × betweenness_centrality + 0.6 × criticality_weight) × (2.0 if under active attack else 1.0)
```
where `criticality_weight` comes from a hand-editable `criticality_config.json` (`high` → 1.0, `medium` → 0.5, `low` → 0.2, `n/a` → 0.0). This is deliberately additive rather than multiplicative: centrality is mathematically `0.0` for every leaf node in a star topology (a real, provable property — betweenness centrality measures how often a node sits *between* other pairs, which a leaf never does), so a purely multiplicative formula would zero out the risk of every spoke regardless of how critical it is. The additive form lets criticality still drive the score even when centrality contributes nothing.

Tier thresholds (`response_engine.py`, both configurable via CLI flags):
- **Tier 1** (rate-limit): risk below 0.3
- **Tier 2** (full tarpit): risk 0.3–0.8
- **Tier 3** (tarpit + isolate, vaccine if enabled): risk ≥ 0.8

## Project structure

```
scripts/     All phase setup/test scripts and Python modules (flat — every script
             locates its siblings relative to its own directory).
docs/        Design specs (docs/design/) and build/debug history (progress.md,
             plus the two original project buildplans).
data/        Downloaded/generated pcap assets for Phases 11-12 (gitignored).
dashboard.html   The live dashboard's single-page UI, served by app.py.
```

## Known limitations

- **Single flat SYN-rate threshold**: tuned to catch flood-style scanning; low-and-slow propagation (like the real WannaCry capture above) won't trip it. A secondary long-window/low-rate detector would be a natural extension.
- **Vaccine deception isn't truly namespace-isolated**: the POSIX semaphore backing it lives in `/dev/shm`, which Linux doesn't isolate per network namespace — in this lab it's host-global rather than genuinely per-node. Documented in `vaccine_agent.py` and `docs/design/`.
- **Phase 11/12's flow detection assumes one dominant attacker↔target flow**: a capture with a broad multi-target scan (no single obviously dominant flow) will still pick *a* flow, just not necessarily the most representative one.
- **Lab-only as shipped**: this is a research/portfolio project, not hardened for production. See the note below.

## Using this outside a lab

This is built and tested as a self-contained lab (isolated namespaces, synthetic/replayed traffic). Pointing it at real traffic needs real changes first: it has to run on a box that actually sees your traffic (an edge gateway or transparent bridge, not a managed cloud router); the flat SYN threshold needs tuning/allowlisting against your real traffic patterns; topology/criticality should come from a real asset inventory rather than active scanning; and Tier 3 (isolation) should require human approval or run in `--dry-run` (already supported by `response_engine.py`) until you trust it against real traffic. None of that is implemented here — treat this as the detection/response engine to build that on top of, not a drop-in production tool.

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgments

The WannaCry/EternalBlue capture used in Phase 11 is from [CTU-Malware-Capture-Botnet-253-1](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-253-1/), courtesy of the Stratosphere Laboratory (CTU University, Prague).
