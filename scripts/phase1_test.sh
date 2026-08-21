#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 1 verification test.
# Run this on the Ubuntu execution host after phase1_setup_host.sh.
#
# Checks:
#   1. `iptables -j TARPIT --help` returns TARPIT-specific options
#      (not "no such target").
#   2. The venv at ~/riskengine-env can import scapy, networkx, community
#      (python-louvain's module name), fastapi, and uvicorn with no errors.
#
set -uo pipefail

REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
VENV_DIR="${REAL_HOME}/riskengine-env"
RESULT_TARPIT="FAIL"
RESULT_DEPS="FAIL"

echo "== Test 1: TARPIT target availability =="
TARPIT_OUT="$(sudo iptables -j TARPIT --help 2>&1)"
TARPIT_RC=$?
echo "${TARPIT_OUT}"
if [ ${TARPIT_RC} -eq 0 ] && echo "${TARPIT_OUT}" | grep -qi "TARPIT" && ! echo "${TARPIT_OUT}" | grep -qi "no such target"; then
    RESULT_TARPIT="PASS"
fi

echo
echo "== Test 2: risk-engine dependency imports inside venv =="
if [ ! -x "${VENV_DIR}/bin/python3" ]; then
    echo "venv not found at ${VENV_DIR}"
else
    DEPS_OUT="$("${VENV_DIR}/bin/python3" -c "import scapy, networkx, community, fastapi, uvicorn; print('all imports OK')" 2>&1)"
    DEPS_RC=$?
    echo "${DEPS_OUT}"
    if [ ${DEPS_RC} -eq 0 ]; then
        RESULT_DEPS="PASS"
    fi
fi

echo
echo "=========================================="
echo "Risk-Aware Phase 1 Verification Results"
echo "  TARPIT target available:       ${RESULT_TARPIT}"
echo "  deps importable in venv:       ${RESULT_DEPS}"
echo "=========================================="

if [ "${RESULT_TARPIT}" = "PASS" ] && [ "${RESULT_DEPS}" = "PASS" ]; then
    echo "OVERALL: PASS"
    exit 0
else
    echo "OVERALL: FAIL"
    if [ "${RESULT_TARPIT}" != "PASS" ]; then
        echo " - Fix: ensure xtables-addons built/installed and the xt_TARPIT module loaded"
        echo "   (sudo modprobe xt_TARPIT), then re-run phase1_setup_host.sh."
    fi
    if [ "${RESULT_DEPS}" != "PASS" ]; then
        echo " - Fix: re-run: python3 -m venv ~/riskengine-env && ~/riskengine-env/bin/pip install scapy networkx python-louvain fastapi uvicorn"
    fi
    exit 1
fi
