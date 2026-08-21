#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 10 verification test.
# Run this on the Ubuntu execution host, from the project directory.
#
# TEST A (this phase only): start the app, hit /run-demo, confirm both
#   scenarios complete and the dashboard's underlying data (/api/status)
#   is well-formed, with a clear before/after comparison -- no need to
#   read raw CSVs to understand the result.
# TEST B (full chain -- final integration test): tear down and
#   fresh-build the ENTIRE topology from Phase 2 onward, start the app
#   fresh, and run the full demo end-to-end with zero manual
#   intervention anywhere in the chain (the app's own /run-demo handles
#   scanning, connection testing, and tier verification internally).
#   Writes final_report.md from this run's actual measured numbers.
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
VENV_PY="${REAL_HOME}/riskengine-env/bin/python3"

CRITICAL_IP="10.0.3.2"
LOWVALUE_IP="10.0.4.2"
PORT="445"

trap '"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1' EXIT

start_listener() {
    local ns="$1" log_file="$2"
    rm -f "${log_file}"
    sudo ip netns exec "${ns}" "${VENV_PY}" "${SCRIPT_DIR}/target_listener.py" \
        --port "${PORT}" --log-file "${log_file}" \
        > "${SCRIPT_DIR}/${ns}_listener_stdout_p10.log" 2>&1 &
    echo $!
}

stop_pid() {
    local pid="$1"
    if [ -n "${pid:-}" ]; then
        sudo kill "${pid}" 2>/dev/null
        wait "${pid}" 2>/dev/null
    fi
}

# run_demo_cycle: fresh setup -> listeners -> app -> /run-demo -> checks
# -> graceful app shutdown -> teardown. Writes the demo JSON to the path
# given as $1. Returns 0 on success.
run_demo_cycle() {
    local demo_json_out="$1"

    "${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
    if ! "${SCRIPT_DIR}/phase2_setup_network.sh"; then
        echo "Phase 2 setup failed"
        return 1
    fi

    CRIT_PID=$(start_listener rw_critical_ns "${SCRIPT_DIR}/critical_listener_log_p10.csv")
    LOW_PID=$(start_listener rw_lowvalue_ns "${SCRIPT_DIR}/lowvalue_listener_log_p10.csv")
    sleep 1

    echo "---- Starting app.py ----"
    # Pass RISKAWARE_VENV_PY explicitly: the app internally shells out
    # through its OWN nested `sudo ip netns exec rw_infected_ns ...` to
    # launch the scanner, and by that second level of nesting,
    # $SUDO_USER has been reset to "root" by sudo's env_reset behavior
    # (the calling process is already root by then, not literally
    # "dell"), making any re-derivation of the venv path from $SUDO_USER
    # unreliable inside the app. ${VENV_PY} here is already correct,
    # computed at this script's own single-level sudo context.
    sudo ip netns exec rw_gateway_ns bash -c "cd '${SCRIPT_DIR}' && RISKAWARE_VENV_PY='${VENV_PY}' '${VENV_PY}' app.py" \
        > "${SCRIPT_DIR}/app_stdout_p10.log" 2>&1 &
    APP_PID=$!

    echo "---- Waiting for the app to become ready ----"
    READY="no"
    for _ in $(seq 1 20); do
        if sudo ip netns exec rw_gateway_ns curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8000/ 2>/dev/null | grep -q "200"; then
            READY="yes"
            break
        fi
        sleep 1
    done

    if [ "${READY}" != "yes" ]; then
        echo "app did not become ready -- stdout/stderr:"
        cat "${SCRIPT_DIR}/app_stdout_p10.log"
        stop_pid "${APP_PID}"
        stop_pid "${CRIT_PID}"
        stop_pid "${LOW_PID}"
        return 1
    fi
    echo "app is ready"

    echo "---- Confirming /api/status is well-formed ----"
    if ! sudo ip netns exec rw_gateway_ns curl -s http://127.0.0.1:8000/api/status \
        | "${VENV_PY}" "${SCRIPT_DIR}/check_status_json.py"; then
        echo "status check failed"
        return 1
    fi

    echo "---- Hitting /run-demo (baseline then intervention, ~30s) ----"
    sudo ip netns exec rw_gateway_ns curl -s -X POST http://127.0.0.1:8000/run-demo > "${demo_json_out}"
    echo "demo result:"
    cat "${demo_json_out}"
    echo

    if ! "${VENV_PY}" "${SCRIPT_DIR}/check_demo_result.py" "${demo_json_out}"; then
        echo "run-demo result check failed -- app stdout/stderr log:"
        cat "${SCRIPT_DIR}/app_stdout_p10.log"
        return 1
    fi

    echo "---- Stopping the app gracefully (SIGINT) ----"
    sudo kill -INT "${APP_PID}" 2>/dev/null
    wait "${APP_PID}" 2>/dev/null
    echo "app stdout/stderr tail:"
    tail -n 20 "${SCRIPT_DIR}/app_stdout_p10.log"

    RULES_AFTER="$(sudo ip netns exec rw_gateway_ns iptables -L FORWARD -n)"
    if echo "${RULES_AFTER}" | grep -q "TARPIT\|DROP.*${CRITICAL_IP}\|DROP.*${LOWVALUE_IP}"; then
        echo "WARNING: rules still present after graceful shutdown:"
        echo "${RULES_AFTER}"
    else
        echo "confirmed: no rules left behind after graceful shutdown"
    fi

    stop_pid "${CRIT_PID}"
    stop_pid "${LOW_PID}"
    return 0
}

echo "=========================================="
echo "TEST A: this phase only"
echo "=========================================="
RESULT_A="FAIL"
DEMO_JSON_A="${SCRIPT_DIR}/demo_result_p10a.json"
if run_demo_cycle "${DEMO_JSON_A}"; then
    RESULT_A="PASS"
fi

echo
echo "=========================================="
echo "TEST B: full chain -- final integration test"
echo "=========================================="
RESULT_B="FAIL"
DEMO_JSON_B="${SCRIPT_DIR}/demo_result_p10b.json"
if run_demo_cycle "${DEMO_JSON_B}"; then
    RESULT_B="PASS"
fi

if [ "${RESULT_B}" = "PASS" ] && [ -f "${DEMO_JSON_B}" ]; then
    echo "---- Writing final_report.md from this run's measured numbers ----"
    "${VENV_PY}" "${SCRIPT_DIR}/generate_final_report.py" \
        --demo-json "${DEMO_JSON_B}" --out "${SCRIPT_DIR}/final_report.md"
fi

echo
echo "=========================================="
echo "Risk-Aware Phase 10 Verification Results"
echo "  TEST A (app + /run-demo, well-formed result): ${RESULT_A}"
echo "  TEST B (fresh full-chain, zero manual steps):  ${RESULT_B}"
echo "=========================================="

if [ "${RESULT_A}" = "PASS" ] && [ "${RESULT_B}" = "PASS" ]; then
    echo "OVERALL: PASS"
    exit 0
else
    echo "OVERALL: FAIL"
    exit 1
fi
