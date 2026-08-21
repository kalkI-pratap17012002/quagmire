#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 8 verification test.
# Run this on the Ubuntu execution host, from the project directory.
#
# TEST A (this phase only): with feedback_loop.py already
#   running (so its periodic re-rank loop is live), send a real short
#   SYN burst from rw_infected_ns against rw_lowvalue_ns -- this is the
#   "manually triggered" detection event. Confirm feedback_log.csv shows
#   a readable before/after risk diff for lowvalue, and confirm the
#   response engine actually applies Tier 1 enforcement for it (visible
#   in `iptables -L FORWARD -n`) where none existed before.
#   (Note: injecting a fake row directly into detections.csv wouldn't
#   exercise this properly -- only a detection event that actually
#   passes through SynMonitor's live queue causes the engine to apply a
#   brand-new tier; the periodic loop only re-evaluates pairs already
#   being enforced. A real short burst is the correct way to "manually
#   trigger" this for a live process.)
# TEST B (full chain): fresh topology -> listeners (Phase 3) -> Phase
#   5's topology/graph/centrality -> this feedback loop live (embeds
#   Phase 4's detection + Phase 7's response) -> run the scanner for
#   real against rw_critical_ns -> confirm the full live chain escalates
#   to Tier 3 automatically, with no manual step in between.
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
VENV_PY="${REAL_HOME}/riskengine-env/bin/python3"

INFECTED_IP="10.0.2.2"
CRITICAL_IP="10.0.3.2"
LOWVALUE_IP="10.0.4.2"
PORT="445"

trap '"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1' EXIT

start_listener() {
    local ns="$1" log_file="$2"
    rm -f "${log_file}"
    sudo ip netns exec "${ns}" "${VENV_PY}" "${SCRIPT_DIR}/target_listener.py" \
        --port "${PORT}" --log-file "${log_file}" \
        > "${SCRIPT_DIR}/${ns}_listener_stdout_p8.log" 2>&1 &
    echo $!
}

stop_pid() {
    local pid="$1"
    if [ -n "${pid:-}" ]; then
        sudo kill "${pid}" 2>/dev/null
        wait "${pid}" 2>/dev/null
    fi
}

build_topology_and_graph() {
    local topo="$1" graph="$2" ranking="$3"
    rm -f "${topo}" "${graph}" "${ranking}"
    sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/topology_scanner.py" --out "${topo}" || return 1
    "${VENV_PY}" "${SCRIPT_DIR}/graph_model.py" --topology "${topo}" \
        --criticality-config "${SCRIPT_DIR}/criticality_config.json" --out "${graph}" || return 1
    "${VENV_PY}" "${SCRIPT_DIR}/graph_analysis.py" --graph "${graph}" --out "${ranking}" || return 1
}

gw_forward_rules() {
    sudo ip netns exec rw_gateway_ns iptables -L FORWARD -n
}

echo "=========================================="
echo "TEST A: this phase only"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
"${SCRIPT_DIR}/phase2_setup_network.sh"

RESULT_A_DIFF="FAIL"
RESULT_A_TIER="FAIL"

LOW_PID=$(start_listener rw_lowvalue_ns "${SCRIPT_DIR}/lowvalue_listener_log_p8a.csv")
sleep 1

TOPO_A="${SCRIPT_DIR}/topology_p8a.json"
GRAPH_A="${SCRIPT_DIR}/graph_p8a.json"
CENTRALITY_A="${SCRIPT_DIR}/centrality_p8a.csv"
build_topology_and_graph "${TOPO_A}" "${GRAPH_A}" "${CENTRALITY_A}"

DETECTIONS_A="${SCRIPT_DIR}/detections_p8a.csv"
ACTIONS_A="${SCRIPT_DIR}/response_actions_p8a.csv"
FEEDBACK_A="${SCRIPT_DIR}/feedback_log_p8a.csv"
rm -f "${DETECTIONS_A}" "${ACTIONS_A}" "${FEEDBACK_A}"

echo "---- Starting feedback_loop.py live (baseline, no attack yet) ----"
sudo ip netns exec rw_gateway_ns bash -c "cd '${SCRIPT_DIR}' && '${VENV_PY}' feedback_loop.py \
    --centrality-ranking '${CENTRALITY_A}' --topology '${TOPO_A}' \
    --detections-log '${DETECTIONS_A}' --actions-log '${ACTIONS_A}' --feedback-log '${FEEDBACK_A}' \
    --recheck-interval 2 --duration 30" \
    > "${SCRIPT_DIR}/feedback_loop_stdout_p8a.log" 2>&1 &
LOOP_PID=$!
sleep 3

if kill -0 "${LOOP_PID}" 2>/dev/null; then
    echo "---- (manually triggering) real short SYN burst: rw_infected_ns -> rw_lowvalue_ns ----"
    sudo ip netns exec rw_infected_ns "${VENV_PY}" "${SCRIPT_DIR}/mock_scanner.py" \
        --target-ip "${LOWVALUE_IP}" --target-port "${PORT}" --rate 15 --duration 6 \
        --log-file "${SCRIPT_DIR}/scanner_lowvalue_p8a.csv"

    echo "---- Waiting for at least one more recheck cycle to log the diff ----"
    sleep 4

    if [ -f "${FEEDBACK_A}" ] && grep -q "^[0-9].*,lowvalue," "${FEEDBACK_A}"; then
        echo "feedback_log.csv rows for lowvalue:"
        grep "lowvalue" "${FEEDBACK_A}"
        RESULT_A_DIFF="PASS"
    else
        echo "no feedback_log.csv rows found for lowvalue"
    fi

    RULES_A="$(gw_forward_rules)"
    echo "${RULES_A}"
    if echo "${RULES_A}" | grep -q "limit.*${INFECTED_IP}.*${LOWVALUE_IP}\|${INFECTED_IP}.*${LOWVALUE_IP}.*limit"; then
        echo "confirmed: Tier 1 rate-limit rule now applied for infected -> lowvalue (was absent before the trigger)"
        RESULT_A_TIER="PASS"
    else
        echo "no Tier 1 rule found for infected -> lowvalue"
    fi

    sudo kill -INT "${LOOP_PID}" 2>/dev/null
    wait "${LOOP_PID}" 2>/dev/null
else
    echo "feedback_loop.py failed to start -- see feedback_loop_stdout_p8a.log"
    cat "${SCRIPT_DIR}/feedback_loop_stdout_p8a.log"
fi

stop_pid "${LOW_PID}"

echo
echo "=========================================="
echo "TEST B: full chain, end-to-end (no manual steps)"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
RESULT_B="FAIL"

if "${SCRIPT_DIR}/phase2_setup_network.sh"; then
    CRIT_PID=$(start_listener rw_critical_ns "${SCRIPT_DIR}/critical_listener_log_p8b.csv")
    sleep 1

    TOPO_B="${SCRIPT_DIR}/topology_p8b.json"
    GRAPH_B="${SCRIPT_DIR}/graph_p8b.json"
    CENTRALITY_B="${SCRIPT_DIR}/centrality_p8b.csv"
    build_topology_and_graph "${TOPO_B}" "${GRAPH_B}" "${CENTRALITY_B}"

    DETECTIONS_B="${SCRIPT_DIR}/detections_p8b.csv"
    ACTIONS_B="${SCRIPT_DIR}/response_actions_p8b.csv"
    FEEDBACK_B="${SCRIPT_DIR}/feedback_log_p8b.csv"
    rm -f "${DETECTIONS_B}" "${ACTIONS_B}" "${FEEDBACK_B}"

    echo "---- Starting feedback_loop.py live ----"
    sudo ip netns exec rw_gateway_ns bash -c "cd '${SCRIPT_DIR}' && '${VENV_PY}' feedback_loop.py \
        --centrality-ranking '${CENTRALITY_B}' --topology '${TOPO_B}' \
        --detections-log '${DETECTIONS_B}' --actions-log '${ACTIONS_B}' --feedback-log '${FEEDBACK_B}' \
        --recheck-interval 2 --duration 45" \
        > "${SCRIPT_DIR}/feedback_loop_stdout_p8b.log" 2>&1 &
    LOOP_PID=$!
    sleep 2

    if kill -0 "${LOOP_PID}" 2>/dev/null; then
        echo "---- Running scanner for real against rw_critical_ns (no further manual steps) ----"
        sudo ip netns exec rw_infected_ns "${VENV_PY}" "${SCRIPT_DIR}/mock_scanner.py" \
            --target-ip "${CRITICAL_IP}" --target-port "${PORT}" --rate 15 --duration 12 \
            --log-file "${SCRIPT_DIR}/scanner_critical_p8b.csv"

        sleep 4

        RULES_B="$(gw_forward_rules)"
        echo "${RULES_B}"
        if echo "${RULES_B}" | grep -q "TARPIT.*${INFECTED_IP}.*${CRITICAL_IP}\|${INFECTED_IP}.*${CRITICAL_IP}.*TARPIT" \
            && echo "${RULES_B}" | grep -q "DROP.*${CRITICAL_IP}"; then
            echo "confirmed: full chain escalated automatically to Tier 3 (tarpit + isolate) with no manual step"
            RESULT_B="PASS"
        else
            echo "expected Tier 3 rules not found"
        fi

        sudo kill -INT "${LOOP_PID}" 2>/dev/null
        wait "${LOOP_PID}" 2>/dev/null
    else
        echo "feedback_loop.py failed to start -- see feedback_loop_stdout_p8b.log"
        cat "${SCRIPT_DIR}/feedback_loop_stdout_p8b.log"
    fi

    stop_pid "${CRIT_PID}"
else
    echo "Phase 2 setup failed, cannot run Test B."
fi

echo
echo "=========================================="
echo "Risk-Aware Phase 8 Verification Results"
echo "  TEST A - feedback_log shows readable before/after diff: ${RESULT_A_DIFF}"
echo "  TEST A - tier applied live for the newly-detected pair:  ${RESULT_A_TIER}"
echo "  TEST B - full chain escalates automatically, no manual:  ${RESULT_B}"
echo "=========================================="

if [ "${RESULT_A_DIFF}" = "PASS" ] && [ "${RESULT_A_TIER}" = "PASS" ] && [ "${RESULT_B}" = "PASS" ]; then
    echo "OVERALL: PASS"
    exit 0
else
    echo "OVERALL: FAIL"
    exit 1
fi
