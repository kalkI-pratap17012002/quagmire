#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 4 verification test.
# Run this on the Ubuntu execution host, from the project directory.
#
# TEST A (this phase only): run monitor+engine live, scan rw_critical_ns
#   at 20/s against a 10/s threshold, confirm detection fires within ~2s
#   and the TARPIT rule is actually applied (iptables -L FORWARD -n).
# TEST B (full chain): fresh topology -> both listeners (Phase 3) -> this
#   monitor+engine -> scan rw_critical_ns -> confirm end-to-end: detection
#   -> tarpit applied -> a manual post-tarpit connection from
#   rw_infected_ns hangs/times out -> cleanup restores connectivity.
#   Reports a before/after connection-success summary.
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
VENV_PY="${REAL_HOME}/riskengine-env/bin/python3"

CRITICAL_IP="10.0.3.2"
INFECTED_IP="10.0.2.2"
TARGET_PORT="445"
THRESHOLD=10

trap '"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1' EXIT

RESULT_A="FAIL"
RESULT_B_BLOCKED="FAIL"
RESULT_B_CLEANUP="FAIL"

start_listener() {
    local ns="$1" log_file="$2"
    rm -f "${log_file}"
    sudo ip netns exec "${ns}" "${VENV_PY}" "${SCRIPT_DIR}/target_listener.py" \
        --port "${TARGET_PORT}" --log-file "${log_file}" \
        > "${SCRIPT_DIR}/${ns}_listener_stdout.log" 2>&1 &
    echo $!
}

stop_pid() {
    local pid="$1"
    if [ -n "${pid:-}" ]; then
        sudo kill "${pid}" 2>/dev/null
        wait "${pid}" 2>/dev/null
    fi
}

run_scanner() {
    local duration="$1" log_file="$2"
    sudo ip netns exec rw_infected_ns "${VENV_PY}" "${SCRIPT_DIR}/mock_scanner.py" \
        --target-ip "${CRITICAL_IP}" --target-port "${TARGET_PORT}" \
        --rate 20 --duration "${duration}" --log-file "${log_file}"
}

gw_has_tarpit_rule() {
    sudo ip netns exec rw_gateway_ns iptables -L FORWARD -n | grep -q "TARPIT.*${INFECTED_IP}\|${INFECTED_IP}.*TARPIT"
}

# attempt_connections LABEL COUNT TIMEOUT -- sets ${LABEL}_SUCCESS
attempt_connections() {
    local label="$1" count="$2" timeout="$3"
    local success=0
    for _ in $(seq 1 "${count}"); do
        local out
        out=$(sudo ip netns exec rw_infected_ns bash -c "echo | nc -w ${timeout} ${CRITICAL_IP} ${TARGET_PORT}" 2>/dev/null)
        if echo "${out}" | grep -q "riskaware-tarpit-lab listener ready"; then
            success=$((success + 1))
        fi
    done
    echo "[${label}] success=${success}/${count}"
    printf -v "${label}_SUCCESS" '%s' "${success}"
}

echo "=========================================="
echo "TEST A: this phase only"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
"${SCRIPT_DIR}/phase2_setup_network.sh"

CRIT_LISTENER_PID=$(start_listener rw_critical_ns "${SCRIPT_DIR}/critical_listener_log_p4a.csv")
sleep 1

rm -f "${SCRIPT_DIR}/detections_p4a.csv" "${SCRIPT_DIR}/tarpit_actions_p4a.csv"
sudo ip netns exec rw_gateway_ns bash -c "cd '${SCRIPT_DIR}' && '${VENV_PY}' tarpit_engine.py \
    --iface rw-gw-inf rw-gw-crit rw-gw-low --threshold ${THRESHOLD} --duration 30 \
    --detections-log detections_p4a.csv --actions-log tarpit_actions_p4a.csv" \
    > "${SCRIPT_DIR}/engine_stdout_p4a.log" 2>&1 &
ENGINE_PID=$!
sleep 2

if ! kill -0 "${ENGINE_PID}" 2>/dev/null; then
    echo "tarpit_engine.py failed to start -- see ${SCRIPT_DIR}/engine_stdout_p4a.log"
    cat "${SCRIPT_DIR}/engine_stdout_p4a.log"
    stop_pid "${CRIT_LISTENER_PID}"
else
    SCAN_START=$(date +%s.%N)
    run_scanner 10 "${SCRIPT_DIR}/scanner_log_p4a.csv"
    sleep 2

    DETECTED="no"
    if [ -s "${SCRIPT_DIR}/detections_p4a.csv" ] && [ "$(($(wc -l < "${SCRIPT_DIR}/detections_p4a.csv") - 1))" -ge 1 ]; then
        DETECTED="yes"
        FIRST_FLAG_TIME=$(tail -n +2 "${SCRIPT_DIR}/detections_p4a.csv" | head -1 | cut -d',' -f1)
        LATENCY=$(awk -v a="${FIRST_FLAG_TIME}" -v b="${SCAN_START}" 'BEGIN{d=a-b; if(d<0) d=-d; print d}')
        echo "detection latency: ${LATENCY}s"
    fi

    if [ "${DETECTED}" = "yes" ] && gw_has_tarpit_rule; then
        echo "confirmed TARPIT rule present in rw_gateway_ns FORWARD chain:"
        sudo ip netns exec rw_gateway_ns iptables -L FORWARD -n | grep TARPIT
        RESULT_A="PASS"
    else
        echo "detection or rule application did not occur as expected -- engine stdout/stderr:"
        cat "${SCRIPT_DIR}/engine_stdout_p4a.log"
    fi

    sudo kill -INT "${ENGINE_PID}" 2>/dev/null
    wait "${ENGINE_PID}" 2>/dev/null
    stop_pid "${CRIT_LISTENER_PID}"
fi

echo
echo "=========================================="
echo "TEST B: full chain, end-to-end"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
"${SCRIPT_DIR}/phase2_setup_network.sh"

CRIT_LISTENER_PID=$(start_listener rw_critical_ns "${SCRIPT_DIR}/critical_listener_log_p4b.csv")
LOW_LISTENER_PID=$(start_listener rw_lowvalue_ns "${SCRIPT_DIR}/lowvalue_listener_log_p4b.csv")
sleep 1

echo "---- BEFORE: baseline connection attempts to rw_critical_ns ----"
attempt_connections BEFORE 3 3

rm -f "${SCRIPT_DIR}/detections_p4b.csv" "${SCRIPT_DIR}/tarpit_actions_p4b.csv"
sudo ip netns exec rw_gateway_ns bash -c "cd '${SCRIPT_DIR}' && '${VENV_PY}' tarpit_engine.py \
    --iface rw-gw-inf rw-gw-crit rw-gw-low --threshold ${THRESHOLD} --duration 60 \
    --detections-log detections_p4b.csv --actions-log tarpit_actions_p4b.csv" \
    > "${SCRIPT_DIR}/engine_stdout_p4b.log" 2>&1 &
ENGINE_PID=$!
sleep 2

if kill -0 "${ENGINE_PID}" 2>/dev/null; then
    echo "---- Scanning rw_critical_ns for 15s ----"
    run_scanner 15 "${SCRIPT_DIR}/scanner_log_p4b.csv"

    echo "---- Waiting for tarpit rule to be applied ----"
    for _ in $(seq 1 10); do
        if gw_has_tarpit_rule; then
            break
        fi
        sleep 1
    done

    if gw_has_tarpit_rule; then
        echo "tarpit rule confirmed active:"
        sudo ip netns exec rw_gateway_ns iptables -L FORWARD -n | grep TARPIT
    else
        echo "WARNING: tarpit rule never appeared"
    fi

    echo "---- AFTER: attempting a NEW connection while tarpit is active ----"
    attempt_connections AFTER 2 5
    if [ "${AFTER_SUCCESS}" -eq 0 ]; then
        echo "confirmed: new connections now hang/time out under the tarpit rule"
        RESULT_B_BLOCKED="PASS"
    else
        echo "unexpected: a connection succeeded while the tarpit rule was supposed to be active"
    fi

    echo "---- Triggering cleanup (SIGINT to engine) ----"
    sudo kill -INT "${ENGINE_PID}" 2>/dev/null
    wait "${ENGINE_PID}" 2>/dev/null
    sleep 1

    if gw_has_tarpit_rule; then
        echo "TARPIT rule still present after cleanup -- FAIL"
    else
        echo "TARPIT rule removed after cleanup"
    fi

    echo "---- POST-CLEANUP: attempting a fresh connection ----"
    attempt_connections POSTCLEANUP 3 3
    if [ "${POSTCLEANUP_SUCCESS}" -gt 0 ] && ! gw_has_tarpit_rule; then
        RESULT_B_CLEANUP="PASS"
    fi
else
    echo "tarpit_engine.py failed to start -- see ${SCRIPT_DIR}/engine_stdout_p4b.log"
    cat "${SCRIPT_DIR}/engine_stdout_p4b.log"
fi

stop_pid "${CRIT_LISTENER_PID}"
stop_pid "${LOW_LISTENER_PID}"

echo
echo "=========================================="
echo "Before/After Summary (attacker's effective connection success against rw_critical_ns)"
echo "  BEFORE tarpit: ${BEFORE_SUCCESS:-0}/3 succeeded"
echo "  AFTER tarpit:  ${AFTER_SUCCESS:-0}/2 succeeded"
echo "  AFTER cleanup: ${POSTCLEANUP_SUCCESS:-0}/3 succeeded"
echo "=========================================="

echo
echo "=========================================="
echo "Risk-Aware Phase 4 Verification Results"
echo "  TEST A (detect + FORWARD-chain rule applied): ${RESULT_A}"
echo "  TEST B - new connections blocked:              ${RESULT_B_BLOCKED}"
echo "  TEST B - cleanup restores connectivity:         ${RESULT_B_CLEANUP}"
echo "=========================================="

if [ "${RESULT_A}" = "PASS" ] && [ "${RESULT_B_BLOCKED}" = "PASS" ] && [ "${RESULT_B_CLEANUP}" = "PASS" ]; then
    echo "OVERALL: PASS"
    exit 0
else
    echo "OVERALL: FAIL"
    exit 1
fi
