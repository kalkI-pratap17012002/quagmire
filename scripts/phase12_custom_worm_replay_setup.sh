#!/usr/bin/env bash
#
# Phase 12: Custom Worm Replay -- setup
#
# Run this on the Ubuntu execution host, from unified/scripts/, after
# Phase 1 has already run (needs the same toolchain plus tcpreplay/tcpdump).
#
# Generalizes Phase 11's WannaCry-specific pipeline to any locally-supplied
# pcap: instead of downloading a fixed dataset and assuming SMB (port 445),
# this takes a pcap path as an argument and auto-detects the busiest
# (source IP, destination IP, destination port) triple across ALL TCP
# traffic in the capture -- the same "find the dominant flow" technique
# Phase 11 uses for SMB specifically, generalized to any protocol/port.
#
# You are responsible for how you obtained the input pcap. This script
# only ever replays previously-captured packet data -- it never executes
# any binary or sample. If you're capturing traffic from a live worm
# sample, do that in a properly isolated sandbox (an air-gapped/host-only
# VM, snapshotted, with a network simulator like INetSim or FakeNet-NG)
# completely separate from this project, and only bring the resulting
# pcap file here.
#
# 1. Installs tcpreplay + tcpdump
# 2. Validates the supplied pcap is readable
# 3. Auto-detects the busiest (src, dst, dst-port) triple across all TCP
#    traffic in the capture
# 4. Filters the capture down to just that attacker<->target flow
# 5. Uses tcprewrite to remap the filtered flow onto this lab's addressing:
#    attacker -> 10.0.2.2 (rw_infected_ns), target -> 10.0.3.2
#    (rw_critical_ns) -- producing custom_worm_lab.pcap
# 6. Verifies the rewritten capture only carries lab addressing
# 7. Writes the detected port to phase12_lab_port.txt so the test script
#    knows what port to wire the listener/response engine to
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/data"
mkdir -p "${DATA_DIR}"

STEP=0
FAIL=0
LOG_DIR="${DATA_DIR}/phase12_logs"
mkdir -p "${LOG_DIR}"

if [ $# -lt 1 ]; then
    echo "Usage: $0 /path/to/your_capture.pcap"
    exit 1
fi
INPUT_PCAP="$1"

FILTERED_PCAP="${DATA_DIR}/custom_worm_flow_filtered.pcap"
LAB_PCAP="${DATA_DIR}/custom_worm_lab.pcap"
LAB_PORT_FILE="${DATA_DIR}/phase12_lab_port.txt"
LAB_ATTACKER_IP="10.0.2.2"
LAB_TARGET_IP="10.0.3.2"

pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1"; FAIL=1; }

step_header() {
    STEP=$((STEP + 1))
    echo
    echo "== Step ${STEP}: $1 =="
}

halt_if_failed() {
    if [ "${FAIL}" -eq 1 ]; then
        echo
        echo "=========================================="
        echo "HALTED at Step ${STEP}: $1"
        echo "See logs in ${LOG_DIR}/ for details."
        echo "=========================================="
        exit 1
    fi
}

apt_retry() {
    local log_file="$1"; shift
    local max_wait=300
    local waited=0
    local interval=5

    while true; do
        "$@" > "${log_file}" 2>&1
        local rc=$?
        if [ ${rc} -eq 0 ]; then
            return 0
        fi
        if grep -qiE "could not get lock|unable to acquire the dpkg frontend lock|resource temporarily unavailable" "${log_file}"; then
            if [ "${waited}" -ge "${max_wait}" ]; then
                echo "Timed out after ${max_wait}s waiting for the apt/dpkg lock to free up (see ${log_file})."
                return 1
            fi
            echo "apt/dpkg lock is busy (likely unattended-upgrades running in the background) -- waiting ${interval}s and retrying..."
            sleep "${interval}"
            waited=$((waited + interval))
            continue
        fi
        return ${rc}
    done
}

### Step 1: apt update + install tcpreplay + tcpdump
step_header "Install tcpreplay and tcpdump"
if apt_retry "${LOG_DIR}/apt_update.log" sudo apt-get update; then
    pass "apt-get update"
else
    fail "apt-get update (see ${LOG_DIR}/apt_update.log)"
fi
halt_if_failed "apt-get update"

if apt_retry "${LOG_DIR}/apt_install.log" sudo apt-get install -y tcpreplay tcpdump; then
    pass "tcpreplay and tcpdump installed"
else
    fail "apt-get install (see ${LOG_DIR}/apt_install.log)"
fi
halt_if_failed "package install"

### Step 2: validate the supplied pcap
step_header "Validate input pcap: ${INPUT_PCAP}"
if [ ! -f "${INPUT_PCAP}" ]; then
    fail "no such file: ${INPUT_PCAP}"
fi
halt_if_failed "input file existence"

if tcpdump -nr "${INPUT_PCAP}" -c 1 > /dev/null 2> "${LOG_DIR}/validate.log"; then
    pass "tcpdump can read ${INPUT_PCAP}"
else
    fail "tcpdump could not read ${INPUT_PCAP} as a pcap (see ${LOG_DIR}/validate.log)"
fi
halt_if_failed "pcap validation"

### Step 3: auto-detect the busiest (src, dst, dst-port) triple across all TCP traffic
step_header "Auto-detect the busiest attacker<->target flow (any port)"
FLOW_LOG="${LOG_DIR}/flow_triples.log"
# Unlike Phase 11 (which filters on a known port, SMB/445), this has no
# port to filter on ahead of time -- so it reads every TCP packet and
# keeps the destination port as part of the grouping key. tcpdump's -n
# (numeric) output puts each endpoint as "IP.PORT" (5 dot-separated
# fields for IPv4); splitting on "." and taking the last field as the
# port and the first four joined back together as the IP recovers both.
if tcpdump -nr "${INPUT_PCAP}" tcp 2> "${LOG_DIR}/tcpdump_stderr.log" \
    | awk '{
        src=$3; dst=$5;
        sub(/:$/, "", dst);
        n = split(src, sa, "."); src_port = sa[n];
        src_ip = sa[1] "." sa[2] "." sa[3] "." sa[4];
        n = split(dst, da, "."); dst_port = da[n];
        dst_ip = da[1] "." da[2] "." da[3] "." da[4];
        print src_ip, dst_ip, dst_port;
    }' \
    | sort | uniq -c | sort -rn > "${FLOW_LOG}"; then
    if [ -s "${FLOW_LOG}" ]; then
        pass "found TCP traffic in capture"
        echo "Top source/dest/port triples by packet count:"
        head -5 "${FLOW_LOG}"
    else
        fail "no TCP traffic found in ${INPUT_PCAP} (see ${LOG_DIR}/tcpdump_stderr.log)"
    fi
else
    fail "tcpdump failed to read ${INPUT_PCAP} (see ${LOG_DIR}/tcpdump_stderr.log)"
fi
halt_if_failed "flow detection"

ORIG_SRC_IP="$(head -1 "${FLOW_LOG}" | awk '{print $2}')"
ORIG_DST_IP="$(head -1 "${FLOW_LOG}" | awk '{print $3}')"
ORIG_PORT="$(head -1 "${FLOW_LOG}" | awk '{print $4}')"

if [ -z "${ORIG_SRC_IP}" ] || [ -z "${ORIG_DST_IP}" ] || [ -z "${ORIG_PORT}" ]; then
    fail "could not parse source/destination/port from ${FLOW_LOG}"
fi
halt_if_failed "flow parsing"

IPV4_RE='^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
PORT_RE='^[0-9]+$'
if [[ ! "${ORIG_SRC_IP}" =~ ${IPV4_RE} ]] || [[ ! "${ORIG_DST_IP}" =~ ${IPV4_RE} ]]; then
    fail "parsed source/destination are not well-formed IPv4 addresses (src=${ORIG_SRC_IP} dst=${ORIG_DST_IP})"
fi
if [[ ! "${ORIG_PORT}" =~ ${PORT_RE} ]]; then
    fail "parsed port is not numeric (port=${ORIG_PORT})"
fi
halt_if_failed "flow validation"
echo "Using original flow: ${ORIG_SRC_IP} -> ${ORIG_DST_IP} on port ${ORIG_PORT}"

### Step 4: filter the capture down to just this attacker<->target flow
step_header "Filter capture to just the identified attacker<->target flow"
rm -f "${FILTERED_PCAP}"
if tcpdump -nr "${INPUT_PCAP}" -w "${FILTERED_PCAP}" "host ${ORIG_SRC_IP} and host ${ORIG_DST_IP}" \
    2> "${LOG_DIR}/filter.log"; then
    FILTERED_COUNT="$(tcpdump -nr "${FILTERED_PCAP}" 2>/dev/null | wc -l)"
    if [ "${FILTERED_COUNT}" -gt 0 ]; then
        pass "filtered capture to ${FILTERED_COUNT} packets between ${ORIG_SRC_IP} and ${ORIG_DST_IP} (from $(tcpdump -nr "${INPUT_PCAP}" 2>/dev/null | wc -l) total in the raw capture)"
    else
        fail "filtered capture is empty (see ${LOG_DIR}/filter.log)"
    fi
else
    fail "tcpdump filtering failed (see ${LOG_DIR}/filter.log)"
fi
halt_if_failed "capture filtering"

### Step 5: rewrite IPs onto the lab's addressing
step_header "Rewrite capture onto lab addressing (tcprewrite)"
rm -f "${LAB_PCAP}"
if tcprewrite \
    --infile="${FILTERED_PCAP}" \
    --outfile="${LAB_PCAP}" \
    --srcipmap="${ORIG_SRC_IP}/32:${LAB_ATTACKER_IP}/32,${ORIG_DST_IP}/32:${LAB_TARGET_IP}/32" \
    --dstipmap="${ORIG_SRC_IP}/32:${LAB_ATTACKER_IP}/32,${ORIG_DST_IP}/32:${LAB_TARGET_IP}/32" \
    --fixcsum \
    > "${LOG_DIR}/tcprewrite.log" 2>&1; then
    pass "wrote lab-ready capture to ${LAB_PCAP}"
else
    fail "tcprewrite failed (see ${LOG_DIR}/tcprewrite.log)"
fi
halt_if_failed "tcprewrite"

### Step 6: sanity-check the rewritten capture
step_header "Verify rewritten capture targets ${LAB_TARGET_IP}:${ORIG_PORT}"
REWRITE_CHECK="$(tcpdump -nr "${LAB_PCAP}" "host ${LAB_ATTACKER_IP} and host ${LAB_TARGET_IP} and port ${ORIG_PORT}" 2>/dev/null | wc -l)"
if [ "${REWRITE_CHECK}" -gt 0 ]; then
    pass "rewritten capture contains ${REWRITE_CHECK} packets between ${LAB_ATTACKER_IP} and ${LAB_TARGET_IP}:${ORIG_PORT}"
else
    fail "rewritten capture has no traffic between ${LAB_ATTACKER_IP} and ${LAB_TARGET_IP}:${ORIG_PORT}"
fi
halt_if_failed "rewrite verification"

### Step 7: record the detected port for the test script
step_header "Record detected port for phase12_custom_worm_replay_test.sh"
echo "${ORIG_PORT}" > "${LAB_PORT_FILE}"
pass "wrote detected port ${ORIG_PORT} to ${LAB_PORT_FILE}"

echo
echo "=========================================="
echo "Phase 12 setup complete: all steps PASSED"
echo "Lab-ready capture: ${LAB_PCAP}"
echo "Detected port: ${ORIG_PORT}"
echo "=========================================="
