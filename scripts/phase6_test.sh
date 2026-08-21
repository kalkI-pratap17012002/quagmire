#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 6 verification test.
# Run this on the Ubuntu execution host, from the project directory.
#
# TEST A (this phase only): with no active attack, confirm rw_critical_ns
#   (marked high-criticality) ranks above rw_lowvalue_ns. Then simulate
#   an active detection against rw_critical_ns (a manually-appended
#   detections row, per the plan's own "simulate" wording -- no need to
#   re-run the live scanner/detector chain for this) and confirm its
#   risk score jumps and it becomes the top-ranked node overall.
# TEST B (full chain): fresh topology + graph + centrality (Phases 2, 5)
#   -> this risk engine -> confirm risk_ranking.csv regenerates
#   consistently from freshly computed upstream files each run.
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
VENV_PY="${REAL_HOME}/riskengine-env/bin/python3"

INFECTED_IP="10.0.2.2"
CRITICAL_IP="10.0.3.2"

trap '"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1' EXIT

# build_topology_and_graph TOPO_JSON GRAPH_JSON RANKING_CSV
build_topology_and_graph() {
    local topo="$1" graph="$2" ranking="$3"
    rm -f "${topo}" "${graph}" "${ranking}"
    sudo ip netns exec rw_gateway_ns "${VENV_PY}" "${SCRIPT_DIR}/topology_scanner.py" --out "${topo}" || return 1
    "${VENV_PY}" "${SCRIPT_DIR}/graph_model.py" --topology "${topo}" \
        --criticality-config "${SCRIPT_DIR}/criticality_config.json" --out "${graph}" || return 1
    "${VENV_PY}" "${SCRIPT_DIR}/graph_analysis.py" --graph "${graph}" --out "${ranking}" || return 1
}

top_node_of() {
    tail -n +2 "$1" | head -1 | cut -d',' -f1
}

# risk_of_node RANKING_CSV NODE -- risk is column 2 (node,risk,centrality,criticality,under_attack)
risk_of_node() {
    awk -F',' -v n="$2" '$1==n {print $2}' "$1"
}

echo "=========================================="
echo "TEST A: this phase only"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
"${SCRIPT_DIR}/phase2_setup_network.sh"

RESULT_A="FAIL"
TOPO_A="${SCRIPT_DIR}/topology_p6a.json"
GRAPH_A="${SCRIPT_DIR}/graph_p6a.json"
CENTRALITY_A="${SCRIPT_DIR}/centrality_p6a.csv"
DETECTIONS_A="${SCRIPT_DIR}/detections_p6a.csv"
RISK_A="${SCRIPT_DIR}/risk_p6a.csv"

if build_topology_and_graph "${TOPO_A}" "${GRAPH_A}" "${CENTRALITY_A}"; then
    echo "---- No active attack: computing risk ranking ----"
    echo "timestamp,source_ip,target_ip,measured_rate" > "${DETECTIONS_A}"
    "${VENV_PY}" "${SCRIPT_DIR}/risk_ranking.py" \
        --centrality-ranking "${CENTRALITY_A}" --topology "${TOPO_A}" --detections "${DETECTIONS_A}" --out "${RISK_A}"

    CRIT_RISK=$(risk_of_node "${RISK_A}" critical)
    LOW_RISK=$(risk_of_node "${RISK_A}" lowvalue)
    echo "no-attack risk: critical=${CRIT_RISK} lowvalue=${LOW_RISK}"

    if awk -v a="${CRIT_RISK}" -v b="${LOW_RISK}" 'BEGIN{exit !(a>b)}'; then
        echo "---- Simulating an active detection against rw_critical_ns ----"
        NOW=$(date +%s.%N)
        echo "${NOW},${INFECTED_IP},${CRITICAL_IP},25.0" >> "${DETECTIONS_A}"
        "${VENV_PY}" "${SCRIPT_DIR}/risk_ranking.py" \
            --centrality-ranking "${CENTRALITY_A}" --topology "${TOPO_A}" --detections "${DETECTIONS_A}" --out "${RISK_A}"

        CRIT_RISK_ATTACK=$(risk_of_node "${RISK_A}" critical)
        TOP_NODE=$(top_node_of "${RISK_A}")
        echo "under-attack risk: critical=${CRIT_RISK_ATTACK}, top-ranked node=${TOP_NODE}"

        if awk -v a="${CRIT_RISK_ATTACK}" -v b="${CRIT_RISK}" 'BEGIN{exit !(a>b)}' && [ "${TOP_NODE}" = "critical" ]; then
            RESULT_A="PASS"
        fi
    else
        echo "critical did not rank above lowvalue even before simulating an attack"
    fi
else
    echo "topology/graph build failed"
fi

echo
echo "=========================================="
echo "TEST B: full chain"
echo "=========================================="
"${SCRIPT_DIR}/phase2_teardown_network.sh" >/dev/null 2>&1
RESULT_B="FAIL"
TOPO_B="${SCRIPT_DIR}/topology_p6b.json"
GRAPH_B="${SCRIPT_DIR}/graph_p6b.json"
CENTRALITY_B="${SCRIPT_DIR}/centrality_p6b.csv"
DETECTIONS_B="${SCRIPT_DIR}/detections_p6b.csv"
RISK_B="${SCRIPT_DIR}/risk_p6b.csv"

if "${SCRIPT_DIR}/phase2_setup_network.sh"; then
    if build_topology_and_graph "${TOPO_B}" "${GRAPH_B}" "${CENTRALITY_B}"; then
        echo "timestamp,source_ip,target_ip,measured_rate" > "${DETECTIONS_B}"
        "${VENV_PY}" "${SCRIPT_DIR}/risk_ranking.py" \
            --centrality-ranking "${CENTRALITY_B}" --topology "${TOPO_B}" --detections "${DETECTIONS_B}" --out "${RISK_B}"

        CRIT_RISK_B=$(risk_of_node "${RISK_B}" critical)
        LOW_RISK_B=$(risk_of_node "${RISK_B}" lowvalue)
        echo "fresh-chain risk: critical=${CRIT_RISK_B} lowvalue=${LOW_RISK_B}"

        if awk -v a="${CRIT_RISK_B}" -v b="${LOW_RISK_B}" 'BEGIN{exit !(a>b)}'; then
            RESULT_B="PASS"
        fi
    else
        echo "topology/graph build failed"
    fi
else
    echo "Phase 2 setup failed, cannot run Test B."
fi

echo
echo "=========================================="
echo "Risk-Aware Phase 6 Verification Results"
echo "  TEST A (critical > lowvalue, escalates under attack): ${RESULT_A}"
echo "  TEST B (fresh full-chain regenerates consistently):    ${RESULT_B}"
echo "=========================================="

if [ "${RESULT_A}" = "PASS" ] && [ "${RESULT_B}" = "PASS" ]; then
    echo "OVERALL: PASS"
    exit 0
else
    echo "OVERALL: FAIL"
    exit 1
fi
