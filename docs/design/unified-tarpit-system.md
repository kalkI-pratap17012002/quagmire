# Unified Tarpit System — Design Spec

Date: 2026-08-21
Status: Approved by user, ready for implementation planning

## Context

Two separate tarpit projects currently live flat, intermixed, in
`/Users/ayushkumar/Downloads/tarpit/`:

- **Standalone project** (7 phases, unprefixed files): 2-node namespace
  topology (`infected_ns` 10.0.0.2 ↔ `gateway_ns` 10.0.0.1, gateway *is* the
  endpoint, so enforcement uses the `INPUT` chain), a mock SYN scanner, a
  SYN-rate detector, a flat tarpit enforcement engine, and a bonus Phase 7
  that replays a real captured WannaCry/EternalBlue flow
  (`wannacry_lab.pcap`, sourced from CTU-Malware-Capture-Botnet-253-1)
  against the live detector.
- **Risk-aware project** (10 phases, `riskaware_`-prefixed files): 4-node
  star topology (`rw_gateway_ns` routing between `rw_infected_ns` 10.0.2.2,
  `rw_critical_ns` 10.0.3.2, `rw_lowvalue_ns` 10.0.4.2, using the `FORWARD`
  chain since the gateway is a real router here), NetworkX
  centrality/community detection, a composite risk-ranking formula, a
  3-tier graduated response engine, a periodic feedback/re-rank loop, a
  POSIX-semaphore "vaccine" deception mechanism, and a FastAPI dashboard +
  scripted `/run-demo` endpoint.

Both are fully built and were independently verified live on the user's
Ubuntu execution host (`dell@192.168.29.220`). The user wants them combined
into **one unified running system**, not just reorganized side by side.

## Goal

Produce a single running system, in its own directory, that has all the
capability of both projects with no duplicated topology or detection/
response logic, plus one new capability: replaying the real WannaCry
capture against the risk-tiered engine (previously only exercised against
synthetic scanner traffic).

## Why the risk-aware topology is the foundation

The risk-aware system's 4-node topology is a strict superset of the
standalone system's capability: its own Phase 4 already re-implements
SYN-rate detection and flat tarpit enforcement (just adapted to 4 nodes),
and its Phase 7 response engine supersedes that with tiered enforcement.
The only thing standalone has that risk-aware doesn't is the WannaCry
replay test. The reverse is not true — risk-aware's centrality/community/
risk-tiering value is meaningless on a 2-node graph (betweenness centrality
is provably 0 for every leaf in a star, and there's nothing to
differentiate tiers between). So the 2-node topology and its INPUT-chain
convention are retired; the 4-node topology and FORWARD-chain convention
become the only ones in the unified system.

## Directory layout

New subdirectory `tarpit/unified/`:

```
unified/
  scripts/                     # all phase scripts + Python modules (flat, riskaware_ prefix dropped)
  docs/
    tarpit-project-buildplan.md          # copied in, historical reference
    risk-aware-tarpit-buildplan.md       # copied in, historical reference
    progress.md                          # carried forward, unified project continues logging here
    2026-08-21-unified-tarpit-system-design.md   # this spec, copied in
  data/                         # generated logs/CSVs/JSON at runtime — gitignored
  dashboard.html                # was riskaware_dashboard.html
```

`unified/scripts/` is intentionally flat (matches the existing, already-
working convention) rather than further subdivided — 10-11 phases' worth
of scripts is not large enough to need nested packaging, and flat mirrors
how every phase script already locates its siblings via `SCRIPT_DIR`.

## File rename mapping

Every `riskaware_*` file moves into `unified/scripts/` with the prefix
dropped, e.g.:

- `riskaware_syn_monitor.py` → `unified/scripts/syn_monitor.py`
- `riskaware_response_engine.py` → `unified/scripts/response_engine.py`
- `riskaware_phase1_setup_host.sh` → `unified/scripts/phase1_setup_host.sh`
- `riskaware_app.py` → `unified/scripts/app.py`
- `riskaware_dashboard.html` → `unified/dashboard.html`
- ...and so on for all ~35 riskaware_-prefixed files (Phases 1–10 scripts,
  modules, and test scripts).

Internal references that hardcode the old names (script paths invoked via
`SCRIPT_DIR`, the `dashboard.html` path in `app.py`, any cross-script
`sudo ip netns exec ... "${VENV_PY}" riskaware_X.py` invocations) get
updated to the new names as part of the move — this is a mechanical
rename, not a logic change.

The old standalone files (`mock_scanner.py`, `phase1_setup_host.sh`
through `phase6_test.sh`, `syn_monitor.py`, `tarpit_engine.py`,
`target_listener.py`) are **not** copied forward — their functionality is
already covered by the risk-aware equivalents. `phase7_setup.sh` and
`phase7_test.sh` (the WannaCry replay) are ported, not copied verbatim —
see below.

## venv consolidation

One venv survives: `~/riskengine-env` on the Ubuntu host. It already has
every package the standalone project's `~/tarpit-env` has (scapy) plus
everything risk-aware needs (networkx, python-louvain, fastapi, uvicorn,
posix_ipc). `~/tarpit-env` is not migrated into anything — once the
standalone scripts are retired, nothing references it.

## New Phase 11: WannaCry replay, ported to the 4-node topology

New files: `unified/scripts/phase11_wannacry_replay_setup.sh` and
`unified/scripts/phase11_wannacry_replay_test.sh`, adapted from the old
`phase7_setup.sh` / `phase7_test.sh`.

**Setup script** — steps 1–4 (install tcpreplay/tcpdump/curl, download the
pcap, identify the real SMB attacker/target IPs, filter the capture down
to just that flow) are unchanged. Step 5's `tcprewrite` remap changes
target addresses:

- Old: attacker → `10.0.0.2`, target → `10.0.0.1`
- New: attacker → `10.0.2.2` (`rw_infected_ns`), target → `10.0.3.2`
  (`rw_critical_ns`)

This mapping keeps the same narrative both projects already use:
`rw_infected_ns` is the already-compromised internal host (the same role
`infected_ns` played in the old topology), and `rw_critical_ns` is the
high-value asset worth defending — a more meaningful target for a real
SMB worm than the old topology's own gateway. Output file renamed
`wannacry_unified.pcap`.

**Test script** — structural changes from the old `phase7_test.sh`:
- Namespace setup/teardown calls point at the risk-aware Phase 2 scripts
  (`phase2_setup_network.sh` / `phase2_teardown_network.sh`), not the
  retired standalone ones.
- The listener starts in `rw_critical_ns` (was `gateway_ns`), using
  `target_listener.py` (the risk-aware one, port 445 — same port
  convention).
- The engine under test is `response_engine.py` (the tiered engine),
  wired the same way Phase 7's own test already wires it (see
  `phase7_test.sh`/`phase8_test.sh` in the risk-aware set) — **not** the
  older flat `tarpit_engine.py` — so this test exercises the same
  tiered-response pipeline already verified against synthetic traffic in
  Phases 7–8, now against real worm traffic.
- Replay command runs inside `rw_infected_ns` against `veth` interface
  `rw-inf` (was `veth-infected`), replaying `wannacry_unified.pcap`.
- iptables check for the resulting rule reads the `FORWARD` chain (was
  `INPUT`), matching the rest of the risk-aware system.
- The three-outcome reporting contract (`DETECTED` / `NOT DETECTED
  (finding)` / `INFRA FAILURE`) is unchanged — the earlier standalone run
  legitimately found `NOT DETECTED` (WannaCry's real propagation was only
  8 flows over 442s, under the 10 SYN/s threshold), and that same honest
  outcome reporting must be preserved here rather than papered over.

## Testing strategy

- Phases 1–10: each existing `phaseN_test.sh` is reused as-is, just
  relocated with paths/venv references updated to the new location and
  filenames. No logic changes — these are already verified, so the only
  new risk is the move itself (paths, renamed script cross-references).
- Phase 11: new code, needs a full fresh live run (setup + test) on the
  Ubuntu host, expecting one of the three documented outcomes.
- Final regression: one full sequential pass, Phase 1 → 11, in the new
  `unified/` location, to confirm the relocation didn't break any
  cross-script reference. Phase 10's `/run-demo` full-chain integration
  test (which already tears down and rebuilds the entire topology from
  scratch) doubles as the strongest signal that the moved system holds
  together end-to-end.

## Cutover

The old flat files at the `tarpit/` root (`riskaware_*`, standalone
`phase*.sh`/`*.py`, `tarpit-project-buildplan.md`,
`risk-aware-tarpit-buildplan.md` at the root) are deleted **only after**
the full Phase 1–11 regression passes live in `unified/`. This keeps a
working fallback in place for the entire migration instead of deleting
working code before its replacement is proven.

## Non-goals

- No new detection/response logic. This is a relocation + one ported test
  capability, not a feature rewrite.
- No change to the risk-ranking formula, tier rules, feedback loop,
  vaccine mechanism, or dashboard behavior — all carried forward
  unchanged.
- No attempt to preserve the old 2-node topology or INPUT-chain convention
  in any form (e.g. as a "lite mode") — explicitly retired per the design
  decision above.
