#!/usr/bin/env bash
#
# Phase 11: Real Worm Traffic Replay -- setup (unified topology)
#
# Run this on the Ubuntu execution host, from unified/scripts/, after
# Phase 1 has already run (needs the same toolchain plus tcpreplay/tcpdump).
#
# Ported from the standalone project's phase7_setup.sh onto the unified
# 4-node topology: the download/identify/filter/rewrite pipeline is
# unchanged, only the lab addressing changes.
#
# 1. Installs tcpreplay + tcpdump + curl
# 2. Downloads a real WannaCry/EternalBlue capture (pcap only, never the
#    neighboring malware-sample zip on the same dataset page) from the
#    Stratosphere Malware Capture Facility Project
#    (CTU-Malware-Capture-Botnet-253-1, "Wannacry. With real SMB infections.")
# 3. Inspects the capture to find the real infected-host / SMB-target IPs
# 4. Filters the capture down to just that attacker<->target flow -- the
#    raw file is a full host capture (tens of thousands of packets across
#    many unrelated destinations); replaying all of it would waste time on
#    irrelevant traffic that was never going to be remapped or matter here
# 5. Uses tcprewrite to remap the filtered flow onto this lab's addressing:
#    attacker -> 10.0.2.2 (rw_infected_ns, the already-compromised host),
#    target -> 10.0.3.2 (rw_critical_ns, the high-criticality asset worth
#    defending) -- producing wannacry_unified.pcap
# 6. Verifies the rewritten capture only carries lab addressing
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/data"
mkdir -p "${DATA_DIR}"

STEP=0
FAIL=0
LOG_DIR="${DATA_DIR}/phase11_logs"
mkdir -p "${LOG_DIR}"

PCAP_URL="https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-253-1/2017-05-14_win10.pcap"
RAW_PCAP="${DATA_DIR}/2017-05-14_win10.pcap"
FILTERED_PCAP="${DATA_DIR}/wannacry_flow_filtered.pcap"
LAB_PCAP="${DATA_DIR}/wannacry_unified.pcap"
LAB_ATTACKER_IP="10.0.2.2"
LAB_TARGET_IP="10.0.3.2"
LAB_PORT="445"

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

# Runs a command, retrying with a wait if apt/dpkg reports its lock is held
# by another process (commonly unattended-upgrades running in the background
# right after boot). Fails fast on any other kind of error.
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

### Step 1: apt update + install tcpreplay + tcpdump + curl
step_header "Install tcpreplay, tcpdump, and curl"
if apt_retry "${LOG_DIR}/apt_update.log" sudo apt-get update; then
    pass "apt-get update"
else
    fail "apt-get update (see ${LOG_DIR}/apt_update.log)"
fi
halt_if_failed "apt-get update"

if apt_retry "${LOG_DIR}/apt_install.log" sudo apt-get install -y tcpreplay tcpdump curl; then
    pass "tcpreplay, tcpdump, and curl installed"
else
    fail "apt-get install (see ${LOG_DIR}/apt_install.log)"
fi
halt_if_failed "package install"

### Step 2: download the real WannaCry capture (pcap only)
step_header "Download WannaCry capture (pcap only, never the malware-sample zip)"
if [ -f "${RAW_PCAP}" ]; then
    echo "Existing capture found at ${RAW_PCAP}, skipping download."
    pass "WannaCry capture already present"
else
    if curl -fsSL -o "${RAW_PCAP}" "${PCAP_URL}" 2> "${LOG_DIR}/download.log"; then
        pass "WannaCry capture downloaded to ${RAW_PCAP}"
    else
        fail "download of ${PCAP_URL} (see ${LOG_DIR}/download.log)"
    fi
fi
halt_if_failed "capture download"

### Step 3: identify the real infected-host / SMB-target IPs in the capture
step_header "Identify source/target IPs for SMB (port ${LAB_PORT}) traffic"
SMB_PAIRS_LOG="${LOG_DIR}/smb_ip_pairs.log"
# Filter on dst port only (not tcp port, which matches both directions):
# only the client->server request has destination port ${LAB_PORT}, so this
# keeps $3 (src) reliably the attacker and $5 (dst) reliably the target,
# regardless of which direction carries more packets.
if tcpdump -nr "${RAW_PCAP}" "dst port ${LAB_PORT}" 2> "${LOG_DIR}/tcpdump_stderr.log" \
    | awk '{
        src=$3; dst=$5;
        sub(/:$/, "", dst);
        sub(/\.[0-9]+$/, "", src);
        sub(/\.[0-9]+$/, "", dst);
        print src, dst;
    }' \
    | sort | uniq -c | sort -rn > "${SMB_PAIRS_LOG}"; then
    if [ -s "${SMB_PAIRS_LOG}" ]; then
        pass "found SMB (port ${LAB_PORT}) traffic in capture"
        echo "Top source/dest IP pairs by packet count:"
        head -5 "${SMB_PAIRS_LOG}"
    else
        fail "no port-${LAB_PORT} traffic found in ${RAW_PCAP} (see ${LOG_DIR}/tcpdump_stderr.log)"
    fi
else
    fail "tcpdump failed to read ${RAW_PCAP} (see ${LOG_DIR}/tcpdump_stderr.log)"
fi
halt_if_failed "SMB traffic identification"

ORIG_SRC_IP="$(head -1 "${SMB_PAIRS_LOG}" | awk '{print $2}')"
ORIG_DST_IP="$(head -1 "${SMB_PAIRS_LOG}" | awk '{print $3}')"

if [ -z "${ORIG_SRC_IP}" ] || [ -z "${ORIG_DST_IP}" ]; then
    fail "could not parse source/destination IPs from ${SMB_PAIRS_LOG}"
fi
halt_if_failed "IP parsing"

IPV4_RE='^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
if [[ ! "${ORIG_SRC_IP}" =~ ${IPV4_RE} ]] || [[ ! "${ORIG_DST_IP}" =~ ${IPV4_RE} ]]; then
    fail "parsed source/destination are not well-formed IPv4 addresses (src=${ORIG_SRC_IP} dst=${ORIG_DST_IP})"
fi
halt_if_failed "IP validation"
echo "Using original flow: ${ORIG_SRC_IP} -> ${ORIG_DST_IP}"

### Step 4: filter the capture down to just this attacker<->target flow
step_header "Filter capture to just the identified attacker<->target flow"
rm -f "${FILTERED_PCAP}"
if tcpdump -nr "${RAW_PCAP}" -w "${FILTERED_PCAP}" "host ${ORIG_SRC_IP} and host ${ORIG_DST_IP}" \
    2> "${LOG_DIR}/filter.log"; then
    FILTERED_COUNT="$(tcpdump -nr "${FILTERED_PCAP}" 2>/dev/null | wc -l)"
    if [ "${FILTERED_COUNT}" -gt 0 ]; then
        pass "filtered capture to ${FILTERED_COUNT} packets between ${ORIG_SRC_IP} and ${ORIG_DST_IP} (from $(tcpdump -nr "${RAW_PCAP}" 2>/dev/null | wc -l) total in the raw capture)"
    else
        fail "filtered capture is empty (see ${LOG_DIR}/filter.log)"
    fi
else
    fail "tcpdump filtering failed (see ${LOG_DIR}/filter.log)"
fi
halt_if_failed "capture filtering"

### Step 5: rewrite IPs onto the lab's addressing
step_header "Rewrite capture onto lab addressing (tcprewrite)"
# This tcprewrite build has no --overwrite flag (confirmed via its own
# --help output); remove any stale output file first instead so re-runs
# still work.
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
step_header "Verify rewritten capture targets ${LAB_TARGET_IP}:${LAB_PORT}"
REWRITE_CHECK="$(tcpdump -nr "${LAB_PCAP}" "host ${LAB_ATTACKER_IP} and host ${LAB_TARGET_IP} and port ${LAB_PORT}" 2>/dev/null | wc -l)"
if [ "${REWRITE_CHECK}" -gt 0 ]; then
    pass "rewritten capture contains ${REWRITE_CHECK} packets between ${LAB_ATTACKER_IP} and ${LAB_TARGET_IP}:${LAB_PORT}"
else
    fail "rewritten capture has no traffic between ${LAB_ATTACKER_IP} and ${LAB_TARGET_IP}:${LAB_PORT}"
fi
halt_if_failed "rewrite verification"

echo
echo "=========================================="
echo "Phase 11 setup complete: all steps PASSED"
echo "Lab-ready capture: ${LAB_PCAP}"
echo "=========================================="
