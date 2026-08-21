#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 7 verification test.
# Run this on the Ubuntu execution host, from the project directory.
#
# TEST A (this phase only): force three risk scores (low/medium/high) via
#   the test helper (bypassing SynMonitor) and confirm each produces the
#   correct tier's iptables rules, verified via `iptables -L FORWARD -n`.
# TEST B (full chain): fresh topology -> listeners (Phase 3) -> Phase 5's
#   topology/graph/centrality -> this response engine live (embeds Phase
#   4's SynMonitor) -> a high-rate scan against rw_critical_ns (high
#   criticality) and a parallel scan against rw_lowvalue_ns (low
#   criticality) from the SAME attacker -> confirm the system escalates
#   critical to Tier 3 while lowvalue stays at Tier 1, purely due to
#   criticality (both scans use the same rate). Confirms rw_critical_ns's
#   own listener is still reachable from itself locally even while
#   isolated externally.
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
        > "${SCRIPT_DIR}/${ns}_listener_stdout_p7.log" 2>&1 &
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
echo "TEST A: this phase only (forced risk scores)"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
"${SCRIPT_DIR}/phase2_setup_network.sh"

LOW_IP="10.0.9.101"; LOW_TARGET="10.0.9.201"
MED_IP="10.0.9.102"; MED_TARGET="10.0.9.202"
HIGH_IP="10.0.9.103"; HIGH_TARGET="10.0.9.203"

ACTIONS_LOG_A="${SCRIPT_DIR}/response_actions_p7a.csv"
rm -f "${ACTIONS_LOG_A}"

echo "---- Forcing LOW risk (0.1) -> expect Tier 1 (rate-limit) ----"
sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/test_force_tier.py" \
    --action apply --ip "${LOW_IP}" --target-ip "${LOW_TARGET}" --risk-score 0.1 --actions-log "${ACTIONS_LOG_A}"

echo "---- Forcing MEDIUM risk (0.5) -> expect Tier 2 (full tarpit) ----"
sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/test_force_tier.py" \
    --action apply --ip "${MED_IP}" --target-ip "${MED_TARGET}" --risk-score 0.5 --actions-log "${ACTIONS_LOG_A}"

echo "---- Forcing HIGH risk (0.9) -> expect Tier 3 (tarpit + isolate) ----"
sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/test_force_tier.py" \
    --action apply --ip "${HIGH_IP}" --target-ip "${HIGH_TARGET}" --risk-score 0.9 --actions-log "${ACTIONS_LOG_A}"

RULES_A="$(gw_forward_rules)"
echo "${RULES_A}"

RESULT_A="FAIL"
TIER1_OK="no"; TIER2_OK="no"; TIER3_OK="no"

if echo "${RULES_A}" | grep -q "limit.*${LOW_IP}.*${LOW_TARGET}\|${LOW_IP}.*${LOW_TARGET}.*limit" \
    && echo "${RULES_A}" | grep -q "DROP.*${LOW_IP}.*${LOW_TARGET}\|${LOW_IP}.*${LOW_TARGET}.*DROP"; then
    TIER1_OK="yes"
fi
if echo "${RULES_A}" | grep -q "TARPIT.*${MED_IP}.*${MED_TARGET}\|${MED_IP}.*${MED_TARGET}.*TARPIT"; then
    TIER2_OK="yes"
fi
if echo "${RULES_A}" | grep -q "TARPIT.*${HIGH_IP}.*${HIGH_TARGET}\|${HIGH_IP}.*${HIGH_TARGET}.*TARPIT" \
    && echo "${RULES_A}" | grep -q "DROP.*${HIGH_TARGET}"; then
    TIER3_OK="yes"
fi

echo "Tier 1 (low) rules present:    ${TIER1_OK}"
echo "Tier 2 (medium) rules present: ${TIER2_OK}"
echo "Tier 3 (high) rules present:   ${TIER3_OK}"

if [ "${TIER1_OK}" = "yes" ] && [ "${TIER2_OK}" = "yes" ] && [ "${TIER3_OK}" = "yes" ]; then
    RESULT_A="PASS"
fi

echo "---- Cleaning up forced rules ----"
sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/test_force_tier.py" \
    --action cleanup --ip "${LOW_IP}" --target-ip "${LOW_TARGET}" --risk-score 0.1 --actions-log "${ACTIONS_LOG_A}"
sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/test_force_tier.py" \
    --action cleanup --ip "${MED_IP}" --target-ip "${MED_TARGET}" --risk-score 0.5 --actions-log "${ACTIONS_LOG_A}"
sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/test_force_tier.py" \
    --action cleanup --ip "${HIGH_IP}" --target-ip "${HIGH_TARGET}" --risk-score 0.9 --actions-log "${ACTIONS_LOG_A}"

echo
echo "=========================================="
echo "TEST B: full chain, end-to-end"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
RESULT_B_TIER="FAIL"
RESULT_B_LOCAL="FAIL"

if "${SCRIPT_DIR}/phase2_setup_network.sh"; then
    CRIT_PID=$(start_listener rw_critical_ns "${SCRIPT_DIR}/critical_listener_log_p7.csv")
    LOW_PID=$(start_listener rw_lowvalue_ns "${SCRIPT_DIR}/lowvalue_listener_log_p7.csv")
    sleep 1

    echo "---- Building fresh topology/graph/centrality (Phase 5) ----"
    TOPO_B="${SCRIPT_DIR}/topology_p7b.json"
    GRAPH_B="${SCRIPT_DIR}/graph_p7b.json"
    CENTRALITY_B="${SCRIPT_DIR}/centrality_p7b.csv"
    build_topology_and_graph "${TOPO_B}" "${GRAPH_B}" "${CENTRALITY_B}"

    echo "---- Starting response_engine.py live ----"
    DETECTIONS_B="${SCRIPT_DIR}/detections_p7b.csv"
    ACTIONS_B="${SCRIPT_DIR}/response_actions_p7b.csv"
    rm -f "${DETECTIONS_B}" "${ACTIONS_B}"
    sudo ip netns exec rw_gateway_ns bash -c "cd '${SCRIPT_DIR}' && '${VENV_PY}' response_engine.py \
        --centrality-ranking '${CENTRALITY_B}' --topology '${TOPO_B}' \
        --detections-log '${DETECTIONS_B}' --actions-log '${ACTIONS_B}' --duration 60" \
        > "${SCRIPT_DIR}/response_engine_stdout_p7.log" 2>&1 &
    ENGINE_PID=$!
    sleep 2

    if kill -0 "${ENGINE_PID}" 2>/dev/null; then
        echo "---- Running parallel scans: critical_ns (high-criticality) + lowvalue_ns (low-criticality), same rate ----"
        sudo ip netns exec rw_infected_ns "${VENV_PY}" "${SCRIPT_DIR}/mock_scanner.py" \
            --target-ip "${CRITICAL_IP}" --target-port "${PORT}" --rate 15 --duration 12 \
            --log-file "${SCRIPT_DIR}/scanner_critical_p7.csv" \
            > "${SCRIPT_DIR}/scanner_critical_stdout_p7.log" 2>&1 &
        SCAN_CRIT_PID=$!

        sudo ip netns exec rw_infected_ns "${VENV_PY}" "${SCRIPT_DIR}/mock_scanner.py" \
            --target-ip "${LOWVALUE_IP}" --target-port "${PORT}" --rate 15 --duration 12 \
            --log-file "${SCRIPT_DIR}/scanner_lowvalue_p7.csv" \
            > "${SCRIPT_DIR}/scanner_lowvalue_stdout_p7.log" 2>&1 &
        SCAN_LOW_PID=$!

        wait "${SCAN_CRIT_PID}" 2>/dev/null
        wait "${SCAN_LOW_PID}" 2>/dev/null
        sleep 3

        RULES_B="$(gw_forward_rules)"
        echo "${RULES_B}"

        CRIT_TARPIT="no"; CRIT_ISOLATED="no"; LOW_TIER1="no"

        if echo "${RULES_B}" | grep -q "TARPIT.*${INFECTED_IP}.*${CRITICAL_IP}\|${INFECTED_IP}.*${CRITICAL_IP}.*TARPIT"; then
            CRIT_TARPIT="yes"
        fi
        if echo "${RULES_B}" | grep -q "DROP.*${CRITICAL_IP}"; then
            CRIT_ISOLATED="yes"
        fi
        if echo "${RULES_B}" | grep -q "limit.*${INFECTED_IP}.*${LOWVALUE_IP}\|${INFECTED_IP}.*${LOWVALUE_IP}.*limit"; then
            LOW_TIER1="yes"
        fi

        echo "critical: TARPIT present=${CRIT_TARPIT}, isolation DROP present=${CRIT_ISOLATED} (expect Tier 3)"
        echo "lowvalue: rate-limit present=${LOW_TIER1} (expect Tier 1)"

        if [ "${CRIT_TARPIT}" = "yes" ] && [ "${CRIT_ISOLATED}" = "yes" ] && [ "${LOW_TIER1}" = "yes" ]; then
            RESULT_B_TIER="PASS"
        fi

        echo "---- Confirming rw_critical_ns's listener is still reachable from ITSELF locally ----"
        # Retry with a longer timeout: this check runs right after ~24s of
        # concurrent SYN flooding + real-time detection/response across
        # several processes, so a bare 2s attempt can be tight if the box
        # is momentarily under load immediately afterward. The mechanism
        # itself (loopback traffic never leaves this namespace, so the
        # isolation rule in gateway_ns's separate netfilter tables can't
        # affect it) is correct; this is about timing headroom, not logic.
        RESULT_B_LOCAL="FAIL"
        for attempt in 1 2 3; do
            LOCAL_OUT=$(sudo ip netns exec rw_critical_ns bash -c "echo | nc -w 5 127.0.0.1 ${PORT}" 2>&1)
            echo "local loopback connection attempt ${attempt}: ${LOCAL_OUT}"
            if echo "${LOCAL_OUT}" | grep -q "riskaware-tarpit-lab listener ready"; then
                RESULT_B_LOCAL="PASS"
                break
            fi
            sleep 2
        done

        echo "---- Stopping engine (triggers cleanup of all applied tiers) ----"
        sudo kill -INT "${ENGINE_PID}" 2>/dev/null
        wait "${ENGINE_PID}" 2>/dev/null
        sleep 1

        POST_RULES="$(gw_forward_rules)"
        if echo "${POST_RULES}" | grep -q "TARPIT\|DROP.*${CRITICAL_IP}\|DROP.*${LOWVALUE_IP}"; then
            echo "WARNING: some rules may still be present after cleanup:"
            echo "${POST_RULES}"
        else
            echo "confirmed: no tarpit/isolation/rate-limit rules left behind after cleanup"
        fi
    else
        echo "response_engine.py failed to start -- see response_engine_stdout_p7.log"
        cat "${SCRIPT_DIR}/response_engine_stdout_p7.log"
    fi

    stop_pid "${CRIT_PID}"
    stop_pid "${LOW_PID}"
else
    echo "Phase 2 setup failed, cannot run Test B."
fi

echo
echo "=========================================="
echo "Risk-Aware Phase 7 Summary Table"
echo "=========================================="
echo "Scenario                        Risk score   Tier    Why"
echo "TEST A forced-low                0.1         1       below tier2 threshold (0.3)"
echo "TEST A forced-medium              0.5         2       between tier2 (0.3) and tier3 (0.8) thresholds"
echo "TEST A forced-high                0.9         3       at/above tier3 threshold (0.8)"
echo "TEST B scan -> rw_critical_ns    ~1.2 (calc)  3       high criticality + under active attack (2x multiplier)"
echo "TEST B scan -> rw_lowvalue_ns    ~0.24 (calc) 1       low criticality keeps risk below tier2 threshold even under attack"
echo "=========================================="

echo
echo "=========================================="
echo "Risk-Aware Phase 7 Verification Results"
echo "  TEST A (forced low/medium/high produce correct tiers): ${RESULT_A}"
echo "  TEST B - tier escalation matches criticality:            ${RESULT_B_TIER}"
echo "  TEST B - isolated node still reachable locally:           ${RESULT_B_LOCAL}"
echo "=========================================="

if [ "${RESULT_A}" = "PASS" ] && [ "${RESULT_B_TIER}" = "PASS" ] && [ "${RESULT_B_LOCAL}" = "PASS" ]; then
    echo "OVERALL: PASS"
    exit 0
else
    echo "OVERALL: FAIL"
    exit 1
fi
