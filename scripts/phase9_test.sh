#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 9 verification test.
# Run this on the Ubuntu execution host, from the project directory.
# Requires phase9_setup.sh to have installed posix_ipc first.
#
# TEST A (this phase only): confirm the semaphore is actually held open
#   while the vaccine agent runs, and matches the exact marker string
#   from marker.json. POSIX named semaphores are backed by
#   /dev/shm/sem.<name> on Linux -- NOT shown by `ipcs -s` (that's for
#   SysV semaphores, a different mechanism) -- so /dev/shm is the
#   correct "or equivalent" verification here.
# TEST B (full chain): fresh topology -> full detection/risk/response/
#   feedback chain (Phases 4-8) live, with the vaccine wired in -> scan
#   rw_critical_ns until it's flagged Tier 3 -> confirm the vaccine is
#   deployed ONLY to critical (the actual high-risk node), and confirm
#   rw_lowvalue_ns (never under attack in this run) never receives it.
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
VENV_PY="${REAL_HOME}/riskengine-env/bin/python3"

CRITICAL_IP="10.0.3.2"
LOWVALUE_IP="10.0.4.2"
PORT="445"
MARKER_FILE="${SCRIPT_DIR}/marker.json"

trap '"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1' EXIT

start_listener() {
    local ns="$1" log_file="$2"
    rm -f "${log_file}"
    sudo ip netns exec "${ns}" "${VENV_PY}" "${SCRIPT_DIR}/target_listener.py" \
        --port "${PORT}" --log-file "${log_file}" \
        > "${SCRIPT_DIR}/${ns}_listener_stdout_p9.log" 2>&1 &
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

echo "=========================================="
echo "TEST A: this phase only"
echo "=========================================="
VACCINE_LOG_A="${SCRIPT_DIR}/vaccine_actions_p9a.csv"
rm -f "${MARKER_FILE}" "${VACCINE_LOG_A}"

"${VENV_PY}" "${SCRIPT_DIR}/marker_extractor.py" --out "${MARKER_FILE}"
MARKER_STRING=$("${VENV_PY}" -c "import json; print(json.load(open('${MARKER_FILE}'))['marker'])")
echo "marker string: ${MARKER_STRING}"

"${VENV_PY}" "${SCRIPT_DIR}/vaccine_agent.py" --marker-file "${MARKER_FILE}" --log-file "${VACCINE_LOG_A}" \
    --node critical --hold-seconds 10 > "${SCRIPT_DIR}/vaccine_agent_stdout_p9a.log" 2>&1 &
VACCINE_PID=$!
sleep 2

RESULT_A_SEM="FAIL"
RESULT_A_MATCH="FAIL"

SEM_FILE="/dev/shm/sem.${MARKER_STRING#/}"
if [ -e "${SEM_FILE}" ]; then
    echo "confirmed: semaphore file exists at ${SEM_FILE} while held open"
    RESULT_A_SEM="PASS"
else
    echo "semaphore file NOT found at ${SEM_FILE}"
    ls -la /dev/shm/ | grep -i sem || echo "(no sem.* files in /dev/shm at all)"
fi

if [ -f "${VACCINE_LOG_A}" ] && grep -q "critical,deploy,${MARKER_STRING}" "${VACCINE_LOG_A}"; then
    echo "confirmed: vaccine_actions log shows deploy for node=critical with matching marker"
    RESULT_A_MATCH="PASS"
else
    echo "vaccine_actions log entry not found or marker mismatch:"
    cat "${VACCINE_LOG_A}" 2>/dev/null
fi

wait "${VACCINE_PID}" 2>/dev/null
if [ -e "${SEM_FILE}" ]; then
    echo "NOTE: semaphore file still present after agent's own hold-seconds elapsed (unexpected but not tested further here)"
else
    echo "confirmed: semaphore removed after vaccine_agent's own cleanup"
fi

echo
echo "=========================================="
echo "TEST B: full chain, end-to-end"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
RESULT_B_CRITICAL="FAIL"
RESULT_B_NEVER_LOWVALUE="FAIL"

if "${SCRIPT_DIR}/phase2_setup_network.sh"; then
    CRIT_PID=$(start_listener rw_critical_ns "${SCRIPT_DIR}/critical_listener_log_p9b.csv")
    LOW_PID=$(start_listener rw_lowvalue_ns "${SCRIPT_DIR}/lowvalue_listener_log_p9b.csv")
    sleep 1

    TOPO_B="${SCRIPT_DIR}/topology_p9b.json"
    GRAPH_B="${SCRIPT_DIR}/graph_p9b.json"
    CENTRALITY_B="${SCRIPT_DIR}/centrality_p9b.csv"
    build_topology_and_graph "${TOPO_B}" "${GRAPH_B}" "${CENTRALITY_B}"

    DETECTIONS_B="${SCRIPT_DIR}/detections_p9b.csv"
    ACTIONS_B="${SCRIPT_DIR}/response_actions_p9b.csv"
    FEEDBACK_B="${SCRIPT_DIR}/feedback_log_p9b.csv"
    VACCINE_B="${SCRIPT_DIR}/vaccine_actions_p9b.csv"
    rm -f "${DETECTIONS_B}" "${ACTIONS_B}" "${FEEDBACK_B}" "${VACCINE_B}"

    echo "---- Starting feedback_loop.py live, vaccine enabled ----"
    sudo ip netns exec rw_gateway_ns bash -c "cd '${SCRIPT_DIR}' && '${VENV_PY}' feedback_loop.py \
        --centrality-ranking '${CENTRALITY_B}' --topology '${TOPO_B}' \
        --detections-log '${DETECTIONS_B}' --actions-log '${ACTIONS_B}' --feedback-log '${FEEDBACK_B}' \
        --enable-vaccine --marker-file '${MARKER_FILE}' --vaccine-actions-log '${VACCINE_B}' \
        --recheck-interval 2 --duration 45" \
        > "${SCRIPT_DIR}/feedback_loop_stdout_p9b.log" 2>&1 &
    LOOP_PID=$!
    sleep 2

    if kill -0 "${LOOP_PID}" 2>/dev/null; then
        echo "---- Scanning rw_critical_ns until it's flagged Tier 3 ----"
        sudo ip netns exec rw_infected_ns "${VENV_PY}" "${SCRIPT_DIR}/mock_scanner.py" \
            --target-ip "${CRITICAL_IP}" --target-port "${PORT}" --rate 15 --duration 12 \
            --log-file "${SCRIPT_DIR}/scanner_critical_p9b.csv"

        sleep 4

        echo "vaccine_actions log:"
        cat "${VACCINE_B}" 2>/dev/null

        if grep -q "${CRITICAL_IP},deploy," "${VACCINE_B}" 2>/dev/null; then
            echo "confirmed: vaccine deployed to critical (${CRITICAL_IP})"
            RESULT_B_CRITICAL="PASS"
        else
            echo "vaccine was NOT deployed to critical"
        fi

        if grep -q "${LOWVALUE_IP},deploy," "${VACCINE_B}" 2>/dev/null; then
            echo "unexpected: vaccine was deployed to lowvalue (should never happen -- it was never under attack)"
        else
            echo "confirmed: vaccine never deployed to lowvalue"
            RESULT_B_NEVER_LOWVALUE="PASS"
        fi

        echo "---- Stopping loop (triggers cleanup, including vaccine removal) ----"
        sudo kill -INT "${LOOP_PID}" 2>/dev/null
        wait "${LOOP_PID}" 2>/dev/null
    else
        echo "feedback_loop.py failed to start -- see feedback_loop_stdout_p9b.log"
        cat "${SCRIPT_DIR}/feedback_loop_stdout_p9b.log"
    fi

    stop_pid "${CRIT_PID}"
    stop_pid "${LOW_PID}"
else
    echo "Phase 2 setup failed, cannot run Test B."
fi

echo
echo "=========================================="
echo "Risk-Aware Phase 9 Verification Results"
echo "  TEST A - semaphore held open, matches marker: $([ "${RESULT_A_SEM}" = "PASS" ] && [ "${RESULT_A_MATCH}" = "PASS" ] && echo PASS || echo FAIL)"
echo "  TEST B - vaccine deployed to critical:         ${RESULT_B_CRITICAL}"
echo "  TEST B - vaccine never sent to lowvalue:        ${RESULT_B_NEVER_LOWVALUE}"
echo "=========================================="

if [ "${RESULT_A_SEM}" = "PASS" ] && [ "${RESULT_A_MATCH}" = "PASS" ] \
    && [ "${RESULT_B_CRITICAL}" = "PASS" ] && [ "${RESULT_B_NEVER_LOWVALUE}" = "PASS" ]; then
    echo "OVERALL: PASS"
    exit 0
else
    echo "OVERALL: FAIL"
    exit 1
fi
