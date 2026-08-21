# Risk-Aware Adaptive Tarpit System — 10-Phase Build Plan

**Scope:** Builds on the standalone tarpit project by adding: network topology + centrality analysis, risk-based graduated response (replacing the flat tarpit-only rule), a live feedback loop, marker/vaccine deception targeted by risk, and a working end-to-end application layer with a demo dashboard.

**Environment:** Mac M1 = editor only (VS Code Remote-SSH). Ubuntu Dell laptop = execution host for everything. No Docker/VM.

**How to use this file:** Copy each phase's full prompt into Claude Code as-is — build and test instructions are combined in one prompt. Don't move to the next phase until both tests in that phase pass. Keep a `progress.md` log.

---

## Phase 1: Host Preparation & Toolchain

```
On my Ubuntu host, write a bash script `phase1_setup_host.sh` that:
1. Updates apt and installs: iptables, python3, python3-pip, python3-venv, net-tools, iproute2, build-essential, git, dkms, linux-headers-$(uname -r)
2. Clones and builds xtables-addons from source (github.com/xtables-addons/xtables-addons), enabling the TARPIT module, and installs it
3. Verifies TARPIT is available via `iptables -j TARPIT --help`
4. Creates a Python venv at ~/riskengine-env and installs: scapy, networkx, python-louvain, fastapi, uvicorn
5. Prints a clear PASS/FAIL summary per step, halting on failure rather than continuing silently

Then write and run a verification test that:
- Confirms `iptables -j TARPIT --help` returns TARPIT-specific options
- Activates the venv and confirms `python3 -c "import scapy, networkx, community, fastapi, uvicorn"` succeeds with no errors
- Reports PASS/FAIL clearly

Explain exactly what's missing and how to fix it if anything fails, before I move to Phase 2.
```

---

## Phase 2: Multi-Node Network Topology

```
Write `phase2_setup_network.sh` that creates FOUR network namespaces (we need more than 2 nodes now for a meaningful topology graph):
1. gateway_ns (10.0.0.1) — the controller/router
2. infected_ns (10.0.0.2) — the simulated attacker
3. critical_ns (10.0.0.3) — a "high value" clean host (e.g. simulating a database server)
4. lowvalue_ns (10.0.0.4) — a "low value" clean host (e.g. simulating a print server)
Connect all three non-gateway namespaces to gateway_ns via veth pairs, enable IP forwarding on gateway_ns, and set default routes on the other three pointing at gateway_ns.
Also write `phase2_teardown_network.sh` that fully and safely tears all four down.

Then write and run a verification test that:
- TEST A (this phase only): Runs setup, then from gateway_ns pings all three other namespaces (10.0.0.2, .3, .4) — all must succeed with 0% loss. Runs teardown, confirms `ip netns list` is empty.
- TEST B (full chain): Re-runs Phase 1's checks first, then Test A, confirming nothing broke.

Report PASS/FAIL for both before I move on.
```

---

## Phase 3: Mock Scanner & Target Listeners

```
Write `mock_scanner.py` (runs inside infected_ns, using scapy):
1. Takes target IP, port, and rate as CLI args (default: configurable rate, default port 445)
2. Sends TCP SYN packets at the configured rate, logs each to `scanner_log.csv`
3. Has a `--duration` flag; SYN packets only, no exploitation

Write `target_listener.py` (runs inside critical_ns and lowvalue_ns, one instance per node):
1. Binds a TCP socket server on port 445 (configurable), responds with a fixed banner, logs every connection attempt (source IP, timestamp) to `listener_log.csv`
2. Runs as a long-lived loop

Then write and run a verification test that:
- TEST A (this phase only): Starts listeners on both critical_ns and lowvalue_ns. Runs mock_scanner from infected_ns targeting critical_ns for 10 seconds. Confirms scanner_log.csv has the expected row count (±10%) and critical_ns's listener_log.csv shows the attempts.
- TEST B (full chain): Fresh topology (Phase 2) → both listeners started → scanner run against BOTH critical_ns and lowvalue_ns sequentially → confirm both listener logs correctly attribute attempts to the right source.

Report PASS/FAIL for both before I move on.
```

---

## Phase 4: SYN-Rate Detection + Baseline Tarpit

```
Write `syn_monitor.py` (runs inside gateway_ns):
1. Uses scapy sniff() to count SYN packets per source IP in a 1-second sliding window
2. Flags a source as suspicious above a configurable threshold (default 10/sec), logs to `detections.csv`
3. Exposes flagged IPs via an importable function/queue (keep detection and enforcement separate)

Write `tarpit_engine.py` (runs inside gateway_ns) — this is the BASELINE flat response, which Phase 7 will later upgrade to a risk-tiered version:
1. On any flagged IP, applies `iptables -A FORWARD -s <IP> -p tcp --dport 445 -j TARPIT`
2. Logs every action to `tarpit_actions.csv`, includes `--dry-run`, includes a scoped cleanup function

Then write and run a verification test that:
- TEST A (this phase only): Run monitor + engine live, run mock_scanner at 20/sec against a 10/sec threshold targeting critical_ns. Confirm detection fires within ~2 seconds and the tarpit rule is actually applied (verify via `iptables -L FORWARD -n`).
- TEST B (full chain): Fresh topology → both listeners (Phase 3) → this monitor+engine → scanner against critical_ns → confirm end-to-end: detection → tarpit applied → a manual post-tarpit connection attempt from infected_ns hangs/times out. Then clean up and confirm connectivity restores.

Report PASS/FAIL for both, plus a before/after connection-success summary, before I move on.
```

---

## Phase 5: Topology Graph & Centrality Analysis

```
Write `topology_scanner.py` (runs from gateway_ns):
1. Given the known namespace IPs (10.0.0.2, .3, .4), probes each for open ports (22, 80, 445, 8080) via socket connect attempts
2. Builds a host/service inventory dict, serializes to `topology.json`

Write `graph_model.py`:
1. Reads topology.json and builds a NetworkX graph: nodes = hosts, edges = reachability (direct veth adjacency for this testbed), node attributes = open_ports
2. Adds a `criticality` attribute per node, configurable via a hand-editable `criticality_config.json` (mark critical_ns as high, lowvalue_ns as low, infected_ns as n/a)
3. Exposes `load_graph()`, `save_graph(path)`, `get_node_criticality(ip)`

Write `graph_analysis.py`:
1. Computes betweenness centrality for every node
2. Runs Louvain community detection
3. Outputs a ranked `centrality_ranking.csv`
4. Write it to scale correctly beyond 4 nodes, not hardcoded to this testbed size

Then write and run a verification test that:
- TEST A (this phase only): Confirm the graph has exactly 4 nodes and 3 edges (gateway to each of the other three, star topology). Confirm gateway_ns has the highest centrality (hand-verifiable known answer — it's the only path between any two other nodes).
- TEST B (full chain): Fresh topology + listeners + fresh topology_scanner run + graph rebuild — confirm centrality ranking is still correct after a completely fresh run, not stale cached data.

Report PASS/FAIL for both before I move on.
```

---

## Phase 6: Risk Ranking Engine

```
Write `risk_ranking.py` that combines:
1. Centrality ranking (Phase 5's centrality_ranking.csv)
2. Node criticality (Phase 5's criticality_config.json)
3. Live infection/suspicion signal — for now, whether a node has an active detection against it (from Phase 4's detections.csv) or is the source of one
Into a single composite risk score per node. Document the exact formula clearly in code comments (you'll need to explain this in an interview) — e.g. risk = normalized(centrality) * normalized(criticality) * (2x multiplier if currently under active attack)
Output a sorted `risk_ranking.csv`, highest risk first.

Then write and run a verification test that:
- TEST A (this phase only): With no active attack, confirm critical_ns (marked high-criticality) ranks above lowvalue_ns. Then simulate an active detection against critical_ns and confirm its risk score visibly jumps and it's now clearly the top-ranked node — hand-verify the math.
- TEST B (full chain): Fresh topology + graph + centrality (Phases 2, 5) → this risk engine → confirm risk_ranking.csv regenerates consistently from freshly computed upstream files each run, not stale ones.

Report PASS/FAIL for both before I move on.
```

---

## Phase 7: Risk-Based Graduated Response Engine

```
Write `response_engine.py` (runs inside gateway_ns) that REPLACES Phase 4's flat tarpit_engine.py with a tiered response keyed to risk_ranking.py's output:
1. Tier 1 (low risk target / low confidence detection): rate-limit the source via `iptables -A FORWARD -s <IP> -m limit --limit 5/sec -j ACCEPT` followed by a DROP for excess — i.e. throttle, don't fully tarpit
2. Tier 2 (medium risk): apply the full TARPIT rule (same as Phase 4's baseline)
3. Tier 3 (high risk — e.g. attack targeting a high-criticality node): TARPIT the source AND fully isolate the targeted node from the gateway (`iptables -A FORWARD -d <target_IP> -j DROP`) to protect it, logging this as an isolation event
4. Logs every tier decision and the reasoning (which risk score triggered which tier) to `response_actions.csv`
5. Includes `--dry-run` and scoped cleanup/reversal functions for each tier

Then write and run a verification test that:
- TEST A (this phase only): Manually trigger three scenarios (force risk scores low/medium/high via test data) and confirm each produces the correct tier's iptables rules, verified via `iptables -L FORWARD -n`.
- TEST B (full chain): Fresh topology → listeners → detection (Phase 4's monitor only, not its old flat engine) → graph+risk ranking (Phases 5–6) → run scanner against critical_ns (high criticality) and confirm the system escalates to Tier 3 (tarpit + isolate), while a parallel low-rate scan against lowvalue_ns stays at Tier 1. Confirm critical_ns's own listener is still reachable from itself locally even while isolated externally (use Phase 3's listener + a local connection test).

Report PASS/FAIL for both, plus a summary table showing which tier was applied to which scenario and why, before I move on.
```

---

## Phase 8: Feedback Loop

```
Write `feedback_loop.py` that:
1. Listens for new detection events from syn_monitor.py (Phase 4)
2. On a new detection, marks the target node's "under attack" status as true in the graph model, and re-runs risk_ranking.py (Phase 6) immediately
3. Feeds the updated risk ranking back into response_engine.py (Phase 7), so tier decisions escalate or de-escalate as the situation changes in real time
4. Logs a clear before/after diff of the risk ranking on every re-rank to `feedback_log.csv` — this is your evidence the system actually adapts live

Then write and run a verification test that:
- TEST A (this phase only): Manually trigger a detection event against lowvalue_ns, confirm risk_ranking.csv updates and feedback_log.csv shows a readable before/after diff, and confirm response_engine.py's tier for that node escalates accordingly on the next check.
- TEST B (full chain): Fresh topology → listeners → detection + response (Phases 4, 7) → this feedback loop wired in live → run mock_scanner for real against critical_ns → confirm the FULL live chain: detection fires → feedback loop re-ranks → response engine escalates to the correct tier automatically, with no manual step in between.

Report PASS/FAIL for both before I move on.
```

---

## Phase 9: Marker Extraction & Vaccine Deception

```
Write `marker_extractor.py`:
1. Since we're not analyzing real malware, simulate extraction by having mock_scanner.py (Phase 3) optionally announce a mock self-check marker string it "would" use, written to `marker.json`
2. Document clearly in comments that this simulates a narrow real technique (used by malware like WannaCry) effective only against malware using static self-check markers, not a general defense

Write `vaccine_agent.py`:
1. Reads marker.json and, using Python's posix_ipc, creates and holds open a named semaphore matching that marker string
2. Wire this into response_engine.py as an ADDITIONAL Tier 3 action — but only deploy the vaccine to nodes that risk_ranking.py currently flags as high-risk, never broadcast to all nodes indiscriminately (this reuses Phase 6/8's live ranking, not a static list)

Then write and run a verification test that:
- TEST A (this phase only): Confirm the semaphore is actually held open on the targeted node (verify via `ipcs` or equivalent) and matches the exact marker string from marker.json.
- TEST B (full chain): Fresh topology → full detection/risk/response/feedback chain (Phases 4–8) live → run scanner against critical_ns until it's flagged Tier 3 → confirm the vaccine is deployed ONLY to critical_ns (the actual high-risk node in that run), and confirm lowvalue_ns (not under attack) never receives it.

Report PASS/FAIL for both before I move on.
```

---

## Phase 10: Application Layer — Live Dashboard & End-to-End Demo

```
Write a working FastAPI application (`app.py` + a minimal single-page frontend, no framework needed — plain HTML/JS is fine) that:
1. Runs on gateway_ns and ties Phases 4–9 together into ONE running orchestrator process (proper start/stop, signal handling — not a script you kill with Ctrl+C messily)
2. Exposes a live dashboard showing: the topology graph (nodes colored by current risk tier), a live event feed (detections, tier escalations, isolation/vaccine actions from the various *_log.csv / *_actions.csv files), and current SYN rates per source
3. Auto-refreshes via polling or a websocket (either is fine) so the demo is watchable in real time, not just log files after the fact
4. Includes a `/run-demo` endpoint that triggers a full scripted scenario: baseline (no intervention) run, THEN an intervention run with the full system active, and displays a before/after comparison (time-to-detection, time-to-containment, whether the targeted node was protected) directly on the dashboard

Then write and run a verification test that:
- TEST A (this phase only): Start the app, hit `/run-demo`, confirm both scenarios complete and the dashboard displays a clear, correct before/after comparison without needing to read raw CSVs.
- TEST B (full chain — final integration test): Tear down and fresh-build the ENTIRE topology from Phase 2 onward, start this application fresh, and run the full demo end-to-end with zero manual intervention anywhere in the chain. This is your final proof the system holds together and your actual demo script for interviews.

Report PASS/FAIL for both. Also write a short `final_report.md` summarizing the measured before/after result in plain language — this is what you'll reference when explaining the project.
```

---

## Notes
- Phases 1–4 are the same core tarpit foundation as the standalone project — if you already built that version, you can reuse those files directly and start fresh at Phase 5.
- Phase 9 (vaccine) stays scoped narrowly and only fires for genuinely high-risk nodes — resist the urge to make it the headline feature when explaining this project; the risk-based response and feedback loop (Phases 6–8) are the more defensible, generalizable parts of the story.
- Phase 10's dashboard is what makes this demoable live in an interview or call — don't skip it even if time is tight, since "let me show you" is worth more than a slide of CSVs.
