# Phase 12: Custom Worm Replay — Design Spec

Date: 2026-08-21
Status: Approved by user, implementing directly (small, bounded extension of the already-approved Phase 11 pattern)

## Context

Phase 11 (`phase11_wannacry_replay_setup.sh` / `phase11_wannacry_replay_test.sh`) replays a specific, hardcoded public WannaCry capture against the unified tarpit's live response engine. The user wants a generalized version that takes **any** locally-captured pcap — e.g. traffic they captured themselves from a worm sample detonated in a properly isolated sandbox (VM with host-only networking, snapshotted, network simulated via INetSim/FakeNet-NG) — rather than only ever replaying the one hardcoded WannaCry dataset.

Two design decisions, both confirmed with the user:
1. **Flow selection**: auto-detect the busiest (source IP, destination IP, destination port) triple across all TCP traffic in the capture, rather than assuming SMB/port 445 like Phase 11 does. This generalizes Phase 11's own "identify src/target IPs for SMB traffic" step to any protocol.
2. **Input method**: the pcap path is a CLI argument (`./phase12_custom_worm_replay_setup.sh /path/to/capture.pcap`), not a fixed drop-in filename.

## What stays the same as Phase 11

- Lab addressing: attacker → `10.0.2.2` (`rw_infected_ns`), target → `10.0.3.2` (`rw_critical_ns`) — same narrative (already-compromised host attacking the high-value asset).
- `tcprewrite`-based IP remapping, `tcpreplay`-based replay at original captured speed.
- The test script's structure: build fresh topology/graph/centrality (Phase 5), start `response_engine.py` wired the same way Phase 7/8/11 wire it, replay, check for detection, report one of `DETECTED` / `NOT DETECTED (finding)` / `INFRA FAILURE`.
- Output layout: pcap assets in `unified/data/`, generated CSV/JSON/log artifacts in `unified/scripts/` (matching the established convention).

## What's new

- **No download step.** Step 1 validates the user-supplied file exists and is readable by `tcpdump` instead of `curl`-fetching a fixed URL. The `curl` package install is dropped (unused); `tcpdump`/`tcpreplay` are still required.
- **Generalized flow detection**: instead of `tcpdump -nr RAW_PCAP "dst port 445"` (Phase 11), Phase 12 runs `tcpdump -nr RAW_PCAP tcp` (all TCP, no port filter) and parses `(src_ip, dst_ip, dst_port)` triples from each line via `awk` (splitting each `IP.PORT` token on `.` and taking the last field as the port, the first four as the IP), aggregates with `sort | uniq -c | sort -rn`, and takes the top row as the flow to replay. This is a direct generalization of Phase 11's own technique, not a different mechanism.
- **Dynamic port, not hardcoded 445**: the detected destination port is written to `unified/data/phase12_lab_port.txt` by the setup script. The test script reads it from there instead of hardcoding `TARGET_PORT="445"`, and passes it through to `target_listener.py --port` and `response_engine.py --port`.
- **Filenames**: `custom_worm_flow_filtered.pcap`, `custom_worm_lab.pcap` (vs. Phase 11's `wannacry_*` names), `phase12_logs/` (vs `phase11_logs`), `phase12_*` for all generated CSV/JSON/log artifacts in `unified/scripts/`.

## Known limitation (documented, not fixed here)

If a captured worm does a broad scan touching many different targets/ports roughly equally (no single dominant flow), this technique will pick whichever single triple happens to have the (possibly small) highest count rather than meaningfully representing "the attack." This is the same class of limitation Phase 11 already has (it also assumes one dominant attacker↔target flow) — not a new gap introduced here, and out of scope to fix as part of this generalization.

## Non-goals

- No live malware execution of any kind is part of this project. This phase only ever replays previously-captured packet data (a pcap file) — the user is responsible for obtaining that capture safely, in a properly isolated sandbox separate from this project entirely.
- No change to `response_engine.py`, detection thresholds, or tiering logic.
