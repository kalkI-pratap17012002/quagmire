#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 5 verification test.
# Run this on the Ubuntu execution host, from the project directory.
#
# TEST A (this phase only): confirm the graph has exactly 4 nodes and 3
#   edges (gateway to each spoke, star topology), and that rw_gateway_ns
#   has the highest centrality (hand-verifiable: it's the only path
#   between any two other nodes in a star).
# TEST B (full chain): fresh topology + listeners + a completely fresh
#   topology_scanner + graph rebuild -- confirm the centrality ranking
#   is still correct, not stale cached data.
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
VENV_PY="${REAL_HOME}/riskengine-env/bin/python3"

trap '"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1' EXIT

start_listener() {
    local ns="$1" log_file="$2"
    rm -f "${log_file}"
    sudo ip netns exec "${ns}" "${VENV_PY}" "${SCRIPT_DIR}/target_listener.py" \
        --port 445 --log-file "${log_file}" \
        > "${SCRIPT_DIR}/${ns}_listener_stdout_p5.log" 2>&1 &
    echo $!
}

stop_pid() {
    local pid="$1"
    if [ -n "${pid:-}" ]; then
        sudo kill "${pid}" 2>/dev/null
        wait "${pid}" 2>/dev/null
    fi
}

# build_topology_and_graph TOPO_JSON GRAPH_JSON RANKING_CSV
build_topology_and_graph() {
    local topo="$1" graph="$2" ranking="$3"
    rm -f "${topo}" "${graph}" "${ranking}"
    sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/topology_scanner.py" --out "${topo}" || return 1
    "${VENV_PY}" "${SCRIPT_DIR}/graph_model.py" --topology "${topo}" \
        --criticality-config "${SCRIPT_DIR}/criticality_config.json" --out "${graph}" || return 1
    "${VENV_PY}" "${SCRIPT_DIR}/graph_analysis.py" --graph "${graph}" --out "${ranking}" || return 1
}

check_graph_structure() {
    local graph="$1"
    local nodes edges
    nodes=$("${VENV_PY}" -c "import json; print(len(json.load(open('${graph}'))['nodes']))")
    edges=$("${VENV_PY}" -c "import json; print(len(json.load(open('${graph}'))['edges']))")
    echo "nodes=${nodes} edges=${edges}"
    [ "${nodes}" -eq 4 ] && [ "${edges}" -eq 3 ]
}

check_gateway_highest_centrality() {
    local ranking="$1"
    local top_node
    top_node=$(tail -n +2 "${ranking}" | head -1 | cut -d',' -f1)
    echo "top-ranked node by centrality: ${top_node}"
    [ "${top_node}" = "gateway" ]
}

echo "=========================================="
echo "TEST A: this phase only"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
"${SCRIPT_DIR}/phase2_setup_network.sh"

RESULT_A="FAIL"
if build_topology_and_graph \
    "${SCRIPT_DIR}/topology_p5a.json" \
    "${SCRIPT_DIR}/graph_p5a.json" \
    "${SCRIPT_DIR}/ranking_p5a.csv"; then
    if check_graph_structure "${SCRIPT_DIR}/graph_p5a.json" \
        && check_gateway_highest_centrality "${SCRIPT_DIR}/ranking_p5a.csv"; then
        RESULT_A="PASS"
    fi
fi

echo
echo "=========================================="
echo "TEST B: full chain"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
RESULT_B="FAIL"
if "${SCRIPT_DIR}/phase2_setup_network.sh"; then
    CRIT_PID=$(start_listener rw_critical_ns "${SCRIPT_DIR}/critical_listener_log_p5.csv")
    LOW_PID=$(start_listener rw_lowvalue_ns "${SCRIPT_DIR}/lowvalue_listener_log_p5.csv")
    sleep 1

    if build_topology_and_graph \
        "${SCRIPT_DIR}/topology_p5b.json" \
        "${SCRIPT_DIR}/graph_p5b.json" \
        "${SCRIPT_DIR}/ranking_p5b.csv"; then
        echo "---- Confirming centrality ranking is correct from a completely fresh run ----"
        if check_graph_structure "${SCRIPT_DIR}/graph_p5b.json" \
            && check_gateway_highest_centrality "${SCRIPT_DIR}/ranking_p5b.csv"; then
            RESULT_B="PASS"
        fi
    fi

    stop_pid "${CRIT_PID}"
    stop_pid "${LOW_PID}"
else
    echo "Phase 2 setup failed, cannot run Test B."
fi

echo
echo "=========================================="
echo "Risk-Aware Phase 5 Verification Results"
echo "  TEST A (4 nodes, 3 edges, gateway top centrality): ${RESULT_A}"
echo "  TEST B (fresh full-chain rebuild, still correct):   ${RESULT_B}"
echo "=========================================="

if [ "${RESULT_A}" = "PASS" ] && [ "${RESULT_B}" = "PASS" ]; then
    echo "OVERALL: PASS"
    exit 0
else
    echo "OVERALL: FAIL"
    exit 1
fi
