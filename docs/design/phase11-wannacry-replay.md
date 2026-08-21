# Phase 7: Real Worm Traffic Replay — Design

## Context

The base project (`tarpit-project-buildplan.md`) is a six-phase, fully-working tarpit
defense lab, built and verified live on the Ubuntu execution host (`dell@192.168.29.220`):
namespace topology (`infected_ns` 10.0.0.2 / `gateway_ns` 10.0.0.1), a synthetic
constant-rate SYN scanner (`mock_scanner.py`), a banner listener (`target_listener.py`),
a sliding-window SYN-rate detector (`syn_monitor.py`), and a TARPIT enforcement engine
(`tarpit_engine.py`). All six phases pass their tests (see `progress.md`).

The user wants to test the detector/enforcer against traffic more realistic than a
synthetic constant-rate flood, but explicitly ruled out running actual live malware.
Phase 7 replays a real, captured WannaCry/EternalBlue network capture (packets only,
no executable) at its original timing, to see how the existing detector performs
against a real worm's actual propagation-phase behavior.

## Goal

Determine whether the Phase 5/6 detector+enforcer (tuned at a 10 SYN/s default
threshold) fires against the real captured SYN rate of the WannaCry worm's SMB
propagation phase — and if it does, prove the TARPIT rule still blocks it, using the
same before/after connection-success methodology as Phase 6.

## Non-goals

- No live/executable malware anywhere in the pipeline — only a `.pcap` file is ever
  downloaded or touched.
- No traffic acceleration or rate multiplier — replay runs at the capture's original
  inter-packet timing, whatever that turns out to be.
- No multi-simultaneous-attacker / outbreak simulation (a separate, later extension
  if wanted).
- No changes to Phases 1–6 scripts, topology, or defaults.

## Data source

- Dataset: Malware Capture Facility Project (Stratosphere Laboratory, Czech Technical
  University), `CTU-Malware-Capture-Botnet-253-1` — "Wannacry. With real SMB
  infections."
- File: `2017-05-14_win10.pcap` (11MB), directly downloadable from
  `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-253-1/2017-05-14_win10.pcap`
- The same directory also contains a `.zip` of the actual malware binary (named by its
  SHA-256 hash). Phase 7 tooling must never download, extract, or reference that file
  — only the `.pcap`.

## Components

### `phase7_setup.sh`

Run once, on the Ubuntu host, from the project directory:

1. Installs `tcpreplay` via apt (provides both `tcpreplay` and `tcprewrite`).
2. Downloads `2017-05-14_win10.pcap` from the URL above into the project directory.
3. Inspects the capture (`tcpdump -r` / `capinfos`) to identify the original
   infected-host IP and original target IP(s) for SMB/445 traffic within it.
4. Uses `tcprewrite` to produce `wannacry_lab.pcap`: remaps the original infected-host
   IP → `10.0.0.2`, the original SMB target IP → `10.0.0.1`, leaves port 445 as-is
   (already matches the lab's default), and fixes checksums.
5. Prints a PASS/FAIL summary per step, halting on failure — same convention as
   `phase1_setup_host.sh`.

Follows the same script conventions already established in the project: `set -uo
pipefail`, `pass`/`fail`/`step_header`/`halt_if_failed` helpers, logs under
`phase7_logs/`.

### `phase7_test.sh`

1. Fresh namespace setup (Phase 2).
2. Start `target_listener.py` (Phase 4) inside `gateway_ns`.
3. BEFORE measurement: baseline connection attempts from `infected_ns`, same
   `attempt_connections` helper pattern as `phase6_test.sh`.
4. Start `tarpit_engine.py` live (embeds the Phase 5 monitor) inside `gateway_ns`.
5. Replay: `sudo ip netns exec infected_ns tcpreplay --intf1=veth-infected
   wannacry_lab.pcap` — default (real-time) speed, no multiplier.
6. Watch `phase7_detections.csv` / `phase7_tarpit_actions.csv` during and for a short grace period
   after replay ends.
7. AFTER measurement: repeat the connection-attempt check.
8. Cleanup: SIGINT the engine (triggers its existing `cleanup()`), teardown
   namespaces via the same `trap ... EXIT` pattern used in `phase3_test.sh`–
   `phase6_test.sh`.

### Result semantics (deviates from Phases 1–6)

Because replay runs at real captured speed, detection firing is not guaranteed — this
is the point of the test. `phase7_test.sh` reports one of three outcomes, distinctly
labeled so a real infrastructure failure is never confused with a valid finding:

- **DETECTED** — the real capture's SYN rate exceeded the 10 SYN/s threshold at some
  point; report the measured rate, latency to detection, and (if enforcement kicked
  in) the before/after connection-success numbers.
- **NOT DETECTED (finding)** — replay and all infrastructure ran correctly
  end-to-end, but the capture's actual SYN rate never crossed the threshold. This is
  a legitimate, reportable result (a real threshold gap against this specific worm's
  real propagation speed), not a script bug, and the script must say so explicitly.
- **INFRA FAILURE** — setup, replay, listener, or namespace machinery itself broke.
  This is the only outcome that represents an actual problem with the phase 7 tooling.

## Safety properties

- Replay is confined to the existing `infected_ns` ↔ `gateway_ns` veth pair — same
  isolation boundary Phases 3–6 already rely on. `tcprewrite` guarantees replayed
  packets only carry the lab's private 10.0.0.0/24 addressing; they cannot reach the
  real LAN or internet through this path.
- `target_listener.py` never calls `.recv()` on the accepted socket (confirmed in the
  existing code — it only `sendall()`s the banner then closes). Any exploit-phase
  bytes present in the capture after the TCP handshake are never read or interpreted
  by anything in this lab, regardless of content.
- No executable or binary malware is ever downloaded, extracted, or run — only the
  `.pcap` capture file.

## Dependencies added

- apt package: `tcpreplay`
- External download: one `.pcap` file (~11MB) from the Stratosphere dataset above,
  fetched directly on the Ubuntu host (which already has confirmed internet access).

## Files added

- `phase7_setup.sh`
- `phase7_test.sh`
- Generated artifacts (not meant for source control if this project is later put in
  git): the downloaded `2017-05-14_win10.pcap` and the rewritten `wannacry_lab.pcap`.

## Open items to resolve during implementation

- The exact original source/target IPs inside `2017-05-14_win10.pcap` aren't known
  until it's downloaded and inspected — `phase7_setup.sh`'s `tcprewrite` step must
  determine these at runtime (e.g. via `tcpdump -r ... port 445` or `capinfos`)
  rather than hardcoding a guess.
- If the capture contains multiple hosts/IPs communicating over 445 (plausible for a
  "real SMB infections" capture), setup must pick the specific attacker→target flow
  that represents the worm's outbound scanning, not incidental traffic — needs a
  quick manual look at the capture during implementation.
