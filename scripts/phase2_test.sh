#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 2 verification test.
# Run this on the Ubuntu execution host, from the project directory.
#
# TEST A (this phase only): setup -> from rw_gateway_ns, ping all three
#   spokes -> teardown -> confirm zero risk-aware namespaces remain.
# TEST B (full chain): re-run Phase 1 checks, then Test A.
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INFECTED_IP="10.0.2.2"
CRITICAL_IP="10.0.3.2"
LOWVALUE_IP="10.0.4.2"

RESULT_A="FAIL"
RESULT_B_PHASE1="FAIL"
RESULT_B_A="FAIL"

run_test_a() {
    echo "---- Running phase2_setup_network.sh ----"
    "${SCRIPT_DIR}/phase2_setup_network.sh"
    if [ $? -ne 0 ]; then
        echo "setup script failed"
        return 1
    fi

    local ok=1
    for target in "${INFECTED_IP}" "${CRITICAL_IP}" "${LOWVALUE_IP}"; do
        echo "---- Pinging ${target} from rw_gateway_ns ----"
        PING_OUT="$(sudo ip netns exec rw_gateway_ns ping -c 3 "${target}" 2>&1)"
        echo "${PING_OUT}"
        if ! echo "${PING_OUT}" | grep -q "0% packet loss"; then
            echo "ping to ${target} did not report 0% packet loss"
            ok=0
        fi
    done

    if [ "${ok}" -ne 1 ]; then
        "${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null
        return 1
    fi

    echo "---- Running phase2_teardown_network.sh ----"
    "${SCRIPT_DIR}/phase2_teardown_network.sh"

    echo "---- Confirming zero risk-aware namespaces remain ----"
    REMAINING="$(sudo ip netns list | grep '^rw_' || true)"
    if [ -n "${REMAINING}" ]; then
        echo "risk-aware namespaces still present: ${REMAINING}"
        return 1
    fi

    return 0
}

echo "=========================================="
echo "TEST A: this phase only"
echo "=========================================="
if run_test_a; then
    RESULT_A="PASS"
fi

echo
echo "=========================================="
echo "TEST B: full chain (Phase 1 + Test A)"
echo "=========================================="

echo "---- Re-running Phase 1 checks ----"
if "${SCRIPT_DIR}/phase1_test.sh"; then
    RESULT_B_PHASE1="PASS"
fi

if [ "${RESULT_B_PHASE1}" = "PASS" ]; then
    echo "---- Re-running Test A (fresh topology cycle) ----"
    if run_test_a; then
        RESULT_B_A="PASS"
    fi
else
    echo "Skipping Test A re-run because Phase 1 checks failed."
fi

echo
echo "=========================================="
echo "Risk-Aware Phase 2 Verification Results"
echo "  TEST A (setup/ping x3/teardown):     ${RESULT_A}"
echo "  TEST B - Phase 1 checks still pass:  ${RESULT_B_PHASE1}"
echo "  TEST B - Test A re-run:              ${RESULT_B_A}"
echo "=========================================="

if [ "${RESULT_A}" = "PASS" ] && [ "${RESULT_B_PHASE1}" = "PASS" ] && [ "${RESULT_B_A}" = "PASS" ]; then
    echo "OVERALL: PASS"
    exit 0
else
    echo "OVERALL: FAIL"
    exit 1
fi
