# Standalone Tarpit Defense System — Build Plan

**Scope:** A focused, fully-finishable fresher project demonstrating SYN-rate anomaly detection + Layer-4 tarpit enforcement, in an isolated Linux namespace testbed. No Docker/VM required.

**Environment:** Mac M1 = editor only (VS Code Remote-SSH). Ubuntu Dell laptop = execution host for everything (namespaces, iptables, Python daemons). All commands/scripts run ON the Ubuntu box.

**How to use this file:** Copy each phase's full prompt into Claude Code as-is — build instructions and test instructions are combined into one prompt, so Claude Code builds the phase AND writes/runs the tests for it in the same pass. Do not move to the next phase until Claude Code reports both tests passing. Keep a `progress.md` noting pass/fail per phase.

---

## Phase 1: Host Preparation & Toolchain

```
On my Ubuntu host, write a bash script `phase1_setup_host.sh` that:
1. Updates apt and installs: iptables, python3, python3-pip, python3-venv, net-tools, iproute2, build-essential, git, dkms, linux-headers-$(uname -r)
2. Clones and builds xtables-addons from source (github.com/xtables-addons/xtables-addons), enabling the TARPIT module specifically, and installs it
3. Verifies TARPIT is available by running `iptables -j TARPIT --help` and checking exit code
4. Creates a Python venv at ~/tarpit-env and installs: scapy
5. Prints a clear PASS/FAIL summary for each step — halt and report which step failed rather than silently continuing

Then write and run a verification test that:
- Confirms `iptables -j TARPIT --help` returns TARPIT-specific options (not "no such target")
- Activates the venv and confirms `python3 -c "import scapy"` succeeds with no errors
- Reports PASS/FAIL for both checks clearly at the end

If either check fails, explain exactly what's missing and how to fix it before I move to Phase 2.
```

---

## Phase 2: Network Namespace Topology

```
Write `phase2_setup_network.sh` for my Ubuntu host that:
1. Creates two network namespaces: infected_ns and gateway_ns (we only need attacker + gateway for a tarpit demo — no separate clean_ns required)
2. Creates a veth pair connecting infected_ns <-> gateway_ns
3. Assigns IPs: gateway_ns gets 10.0.0.1, infected_ns gets 10.0.0.2
4. Sets a default route in infected_ns pointing at gateway_ns
5. Also write `phase2_teardown_network.sh` that fully removes the namespace and veth pair, safe to re-run even if setup partially failed

Then write and run a verification test that:
- TEST A (this phase only): Runs the setup script, then `ip netns exec infected_ns ping -c 3 10.0.0.1` — must succeed with 0% packet loss. Runs teardown, then confirms `ip netns list` shows zero namespaces.
- TEST B (full chain so far): Re-runs Phase 1's TARPIT and scapy checks first, THEN runs Test A, to confirm nothing from Phase 1 broke.

Report PASS/FAIL for both tests clearly, and don't proceed to describe Phase 3 until both pass.
```

---

## Phase 3: Mock Scanner (Simulated Attacker Traffic)

```
Write `mock_scanner.py`, to run inside infected_ns, using scapy, that:
1. Takes a target IP and port as CLI args (default: 10.0.0.1, port 445)
2. Sends TCP SYN packets at a configurable rate (default 20/sec) to simulate scanning behavior
3. Logs every packet sent (timestamp, target) to `scanner_log.csv`
4. Has a `--duration` flag to auto-stop after N seconds
5. Must NOT attempt actual exploitation or connection completion — SYN packets only

Then write and run a verification test that:
- TEST A (this phase only): Runs the scanner inside infected_ns for 10 seconds at default rate. Confirms scanner_log.csv has approximately 200 rows (±10%) all targeting the correct IP:port.
- TEST B (full chain so far): Fresh-runs Phase 1 checks, then Phase 2 setup, then this scanner test, then Phase 2 teardown — confirming the scanner works correctly inside a freshly-built namespace, not a stale one left over from manual testing.

Report PASS/FAIL for both tests before I move on.
```

---

## Phase 4: Target Listener on the Gateway

```
Write `target_listener.py`, to run inside gateway_ns, that:
1. Binds a simple TCP socket server on port 445 (configurable) that accepts connections, sends back a fixed banner, then closes
2. Logs every incoming connection attempt (source IP, timestamp) to `listener_log.csv`
3. Runs as a long-lived loop so it can stay running through later phases

Then write and run a verification test that:
- TEST A (this phase only): Starts the listener inside gateway_ns. From infected_ns, manually connects with `nc 10.0.0.1 445` — confirms the banner is received and listener_log.csv records the attempt.
- TEST B (full chain so far): Fresh namespace setup (Phase 2) → start this listener → run Phase 3's mock_scanner against it for 10 seconds → confirm listener_log.csv shows the scan connection attempts arriving (note: SYN-only scanning may not always complete a full connection — note in the test output whether full connections or just SYNs were observed, both are valid outcomes to log).

Report PASS/FAIL for both tests before I move on.
```

---

## Phase 5: SYN-Rate Anomaly Detector

```
Write `syn_monitor.py`, to run inside gateway_ns, that:
1. Uses scapy's sniff() on gateway_ns's interface to count SYN packets per source IP in a sliding 1-second window
2. Flags a source IP as "suspicious" if it exceeds a configurable threshold (default 10 SYN/sec)
3. Logs every flag event (source IP, measured rate, timestamp) to `detections.csv`
4. Exposes flagged IPs through a simple importable function/queue so Phase 6 can consume them without me having to hardcode iptables logic into this file (keep detection and enforcement separate)

Then write and run a verification test that:
- TEST A (this phase only): Runs this monitor alongside Phase 3's mock_scanner firing at 20/sec against a 10/sec threshold. Confirms detections.csv flags infected_ns's IP within ~2 seconds of scan start, with a correctly measured rate logged.
- TEST B (full chain so far): Fresh setup (Phase 2) → start listener (Phase 4) → start this monitor → run scanner (Phase 3) → confirm detection fires correctly, AND confirm no false-positive detections occurred during a 5-second idle period before the scan started.

Report PASS/FAIL for both tests before I move on.
```

---

## Phase 6: Tarpit Enforcement Engine

```
Write `tarpit_engine.py`, to run inside gateway_ns, that:
1. Consumes flagged IPs from Phase 5's syn_monitor (import it, or read detections.csv)
2. On a newly flagged IP, executes: `iptables -A FORWARD -s <IP> -p tcp --dport 445 -j TARPIT`
3. Logs every rule applied (IP, timestamp, exact command run) to `tarpit_actions.csv`
4. Includes a `--dry-run` flag that logs what WOULD be applied without touching iptables
5. Includes a cleanup function that removes only these specific rules (never a blanket `iptables -F`)

Then write and run a verification test that:
- TEST A (this phase only): Run in `--dry-run` first alongside Phase 5's monitor + Phase 3's scanner, confirm tarpit_actions.csv logs the correct intended rule. Then run live (no dry-run) and confirm via `iptables -L FORWARD -n` that the rule actually exists on the system.
- TEST B (full chain, end-to-end): Fresh namespace setup → start listener (Phase 4) → start monitor (Phase 5) → start this engine live → run scanner (Phase 3) for 15 seconds → after the tarpit rule applies, manually attempt a NEW connection from infected_ns to gateway_ns (e.g. `nc -w 5 10.0.0.1 445`) and confirm it now hangs/times out rather than completing normally, proving the attacker is actually being tarpitted. Then run the cleanup function and confirm a fresh connection attempt succeeds again.

Report PASS/FAIL for both tests, and print a short before/after summary: attacker's effective connection success rate before vs. after the tarpit rule was applied. This before/after number is what goes in your resume line and demo — make sure it's captured clearly in the test output.
```

---

## Notes
- This is the complete project — six phases, fully finishable, no stretch goals hanging off the end.
- The Phase 6 before/after metric (connection success/latency pre- vs post-tarpit) is your concrete, demoable result — don't skip capturing it even though it's just "part of the test."
- If you later want to extend this toward the bigger 20-phase system, this project maps directly onto Layers A–C of that plan, so nothing here gets thrown away.
