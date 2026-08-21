#!/usr/bin/env bash
#
# Phase 12 verification: replay a custom, locally-supplied worm capture
# against the live risk-tiered response engine (unified topology), at the
# capture's original timing.
#
# Generalizes Phase 11's WannaCry-specific test to whatever port
# phase12_custom_worm_replay_setup.sh auto-detected for your capture
# (read from phase12_lab_port.txt) instead of hardcoding SMB/445.
#
# Detection firing is NOT guaranteed here -- this is real captured
# traffic, not a synthetic scanner tuned to trip the threshold. This
# script reports one of three outcomes:
#   DETECTED       -- the capture's SYN rate crossed the threshold
#   NOT DETECTED   -- infra worked, but the rate never crossed threshold
#                     (a legitimate finding, not a failure)
#   INFRA FAILURE  -- setup/replay/listener/namespace machinery itself broke
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/data"
REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
VENV_PY="${REAL_HOME}/riskengine-env/bin/python3"

INFECTED_IP="10.0.2.2"
CRITICAL_IP="10.0.3.2"
LAB_PCAP="${DATA_DIR}/custom_worm_lab.pcap"
LAB_PORT_FILE="${DATA_DIR}/phase12_lab_port.txt"

trap '"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1' EXIT

if [ ! -f "${LAB_PCAP}" ]; then
    echo "ERROR: ${LAB_PCAP} not found -- run ./phase12_custom_worm_replay_setup.sh /path/to/your_capture.pcap first."
    exit 1
fi
if [ ! -f "${LAB_PORT_FILE}" ]; then
    echo "ERROR: ${LAB_PORT_FILE} not found -- run ./phase12_custom_worm_replay_setup.sh /path/to/your_capture.pcap first."
    exit 1
fi
TARGET_PORT="$(cat "${LAB_PORT_FILE}")"
if ! [[ "${TARGET_PORT}" =~ ^[0-9]+$ ]]; then
    echo "ERROR: ${LAB_PORT_FILE} does not contain a valid port (got '${TARGET_PORT}')."
    exit 1
fi
echo "Using detected port: ${TARGET_PORT}"

start_listener() {
    local log_file="$1"
    rm -f "${log_file}"
    sudo ip netns exec rw_critical_ns "${VENV_PY}" "${SCRIPT_DIR}/target_listener.py" \
        --port "${TARGET_PORT}" --log-file "${log_file}" \
        > "${SCRIPT_DIR}/phase12_listener_stdout.log" 2>&1 &
    LISTENER_PID=$!
    sleep 1
}

stop_listener() {
    if [ -n "${LISTENER_PID:-}" ]; then
        sudo kill "${LISTENER_PID}" 2>/dev/null
        wait "${LISTENER_PID}" 2>/dev/null
    fi
}

# attempt_connections LABEL COUNT TIMEOUT -- sets ${LABEL}_SUCCESS
attempt_connections() {
    local label="$1" count="$2" timeout="$3"
    local success=0
    for _ in $(seq 1 "${count}"); do
        local out
        out=$(sudo ip netns exec rw_infected_ns bash -c "echo | nc -w ${timeout} ${CRITICAL_IP} ${TARGET_PORT}" 2>/dev/null)
        if echo "${out}" | grep -q "tarpit-lab listener ready"; then
            success=$((success + 1))
        fi
    done
    echo "[${label}] success=${success}/${count}"
    printf -v "${label}_SUCCESS" '%s' "${success}"
}

gw_forward_has_tarpit_rule() {
    sudo ip netns exec rw_gateway_ns iptables -L FORWARD -n | grep -q "TARPIT.*${INFECTED_IP}.*${CRITICAL_IP}\|${INFECTED_IP}.*${CRITICAL_IP}.*TARPIT"
}

build_topology_and_graph() {
    local topo="$1" graph="$2" ranking="$3"
    rm -f "${topo}" "${graph}" "${ranking}"
    # criticality_config.json is intentionally read from SCRIPT_DIR, not
    # DATA_DIR: it's the same hand-editable config Phases 5-10 already
    # read/create at that path, and Phase 12 must see the same criticality
    # weights they do rather than silently drifting onto its own copy.
    sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/topology_scanner.py" --out "${topo}" || return 1
    "${VENV_PY}" "${SCRIPT_DIR}/graph_model.py" --topology "${topo}" \
        --criticality-config "${SCRIPT_DIR}/criticality_config.json" --out "${graph}" || return 1
    "${VENV_PY}" "${SCRIPT_DIR}/graph_analysis.py" --graph "${graph}" --out "${ranking}" || return 1
}

echo "=========================================="
echo "Phase 12: Custom worm traffic replay (unified topology)"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
if ! "${SCRIPT_DIR}/phase2_setup_network.sh"; then
    echo "Phase 2 namespace setup failed."
    echo "RESULT: INFRA FAILURE"
    exit 1
fi

start_listener "${SCRIPT_DIR}/phase12_listener_log.csv"

if ! kill -0 "${LISTENER_PID}" 2>/dev/null; then
    echo "target_listener.py failed to start -- see ${SCRIPT_DIR}/phase12_listener_stdout.log"
    cat "${SCRIPT_DIR}/phase12_listener_stdout.log"
    echo "RESULT: INFRA FAILURE"
    exit 1
fi

echo "---- BEFORE: baseline connection attempts ----"
attempt_connections BEFORE 3 3

echo "---- Building fresh topology/graph/centrality (Phase 5) ----"
TOPO="${SCRIPT_DIR}/phase12_topology.json"
GRAPH="${SCRIPT_DIR}/phase12_graph.json"
CENTRALITY="${SCRIPT_DIR}/phase12_centrality.csv"
if ! build_topology_and_graph "${TOPO}" "${GRAPH}" "${CENTRALITY}"; then
    echo "topology/graph/centrality build failed."
    stop_listener
    echo "RESULT: INFRA FAILURE"
    exit 1
fi

echo "---- Starting response_engine.py live (embeds Phase 4's SynMonitor) ----"
DETECTIONS="${SCRIPT_DIR}/phase12_detections.csv"
ACTIONS="${SCRIPT_DIR}/phase12_response_actions.csv"
rm -f "${DETECTIONS}" "${ACTIONS}"
sudo ip netns exec rw_gateway_ns bash -c "cd '${SCRIPT_DIR}' && '${VENV_PY}' response_engine.py \
    --port '${TARGET_PORT}' \
    --centrality-ranking '${CENTRALITY}' --topology '${TOPO}' \
    --detections-log '${DETECTIONS}' --actions-log '${ACTIONS}' --duration 600" \
    > "${SCRIPT_DIR}/phase12_engine_stdout.log" 2>&1 &
ENGINE_PID=$!
sleep 2

if ! kill -0 "${ENGINE_PID}" 2>/dev/null; then
    echo "response_engine.py failed to start -- see ${SCRIPT_DIR}/phase12_engine_stdout.log"
    cat "${SCRIPT_DIR}/phase12_engine_stdout.log"
    stop_listener
    echo "RESULT: INFRA FAILURE"
    exit 1
fi

echo "---- Replaying custom worm capture at original captured speed ----"
REPLAY_START=$(date +%s.%N)
if sudo ip netns exec rw_infected_ns tcpreplay --intf1=rw-inf "${LAB_PCAP}" \
    > "${SCRIPT_DIR}/phase12_replay_stdout.log" 2>&1; then
    echo "replay completed:"
    cat "${SCRIPT_DIR}/phase12_replay_stdout.log"
else
    echo "tcpreplay failed:"
    cat "${SCRIPT_DIR}/phase12_replay_stdout.log"
    sudo kill -INT "${ENGINE_PID}" 2>/dev/null
    wait "${ENGINE_PID}" 2>/dev/null
    stop_listener
    echo "RESULT: INFRA FAILURE"
    exit 1
fi

echo "---- Waiting up to 10s grace period for any detection to register ----"
DETECTED="no"
for _ in $(seq 1 10); do
    if [ -s "${DETECTIONS}" ] && [ "$(($(wc -l < "${DETECTIONS}") - 1))" -ge 1 ]; then
        DETECTED="yes"
        break
    fi
    sleep 1
done

if [ "${DETECTED}" = "yes" ]; then
    echo "---- Detection fired -- measuring AFTER connection success ----"
    FIRST_FLAG_TIME=$(tail -n +2 "${DETECTIONS}" | head -1 | cut -d',' -f1)
    FIRST_FLAG_SRC=$(tail -n +2 "${DETECTIONS}" | head -1 | cut -d',' -f2)
    FIRST_FLAG_DST=$(tail -n +2 "${DETECTIONS}" | head -1 | cut -d',' -f3)
    FIRST_FLAG_RATE=$(tail -n +2 "${DETECTIONS}" | head -1 | cut -d',' -f4)
    LATENCY=$(awk -v a="${FIRST_FLAG_TIME}" -v b="${REPLAY_START}" 'BEGIN{d=a-b; if(d<0) d=-d; print d}')
    echo "flagged: ${FIRST_FLAG_SRC} -> ${FIRST_FLAG_DST}, measured rate: ${FIRST_FLAG_RATE} SYN/s, latency from replay start: ${LATENCY}s"
    attempt_connections AFTER 2 5
    OUTCOME="DETECTED"
else
    echo "---- No detection fired during replay or the grace period ----"
    echo "This means this capture's SYN rate never crossed the 10 SYN/s"
    echo "default threshold -- a legitimate finding about this specific"
    echo "capture's propagation speed, not a script failure."
    OUTCOME="NOT DETECTED (finding)"
fi

echo "---- Stopping engine (triggers its cleanup()) ----"
sudo kill -INT "${ENGINE_PID}" 2>/dev/null
wait "${ENGINE_PID}" 2>/dev/null
sleep 1

CLEANUP_WARNING=""
if gw_forward_has_tarpit_rule; then
    echo "WARNING: TARPIT rule still present after cleanup"
    CLEANUP_WARNING=" (WARNING: cleanup did not remove the TARPIT rule)"
else
    echo "confirmed: no TARPIT rule left behind after cleanup"
fi

stop_listener

echo
echo "=========================================="
echo "Phase 12 Result"
echo "=========================================="
echo "RESULT: ${OUTCOME}${CLEANUP_WARNING}"
if [ "${OUTCOME}" = "DETECTED" ]; then
    echo "  BEFORE: ${BEFORE_SUCCESS}/3 connections succeeded"
    echo "  AFTER:  ${AFTER_SUCCESS}/2 connections succeeded"
fi
echo "=========================================="
