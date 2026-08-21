#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 9: setup (posix_ipc dependency)
#
# Run this on the Ubuntu execution host, from the project directory,
# after Phase 1 has already run (~/riskengine-env must already exist).
#
# posix_ipc wasn't part of Phase 1's original dependency list -- adding
# it here as its own phase-scoped setup step (matching how the standalone
# project's Phase 7 added tcpreplay/tcpdump on-demand rather than
# retroactively bloating Phase 1).
#
set -uo pipefail

REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
VENV_DIR="${REAL_HOME}/riskengine-env"

STEP=0
FAIL=0
LOG_DIR="$(pwd)/phase9_logs"
mkdir -p "${LOG_DIR}"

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
            echo "apt/dpkg lock is busy -- waiting ${interval}s and retrying..."
            sleep "${interval}"
            waited=$((waited + interval))
            continue
        fi
        return ${rc}
    done
}

### Step 1: python3-dev (posix_ipc is a C extension; needed if no prebuilt wheel exists for this platform)
step_header "Install python3-dev (in case posix_ipc needs to build from source)"
if apt_retry "${LOG_DIR}/apt_install.log" sudo apt-get install -y python3-dev; then
    pass "python3-dev installed"
else
    fail "apt-get install python3-dev (see ${LOG_DIR}/apt_install.log)"
fi
halt_if_failed "python3-dev install"

### Step 2: pip install posix_ipc into the existing risk-engine venv
step_header "Install posix_ipc into ${VENV_DIR}"
if [ ! -x "${VENV_DIR}/bin/pip" ]; then
    fail "venv not found at ${VENV_DIR} -- run Phase 1 first"
fi
halt_if_failed "venv check"

if "${VENV_DIR}/bin/pip" install posix_ipc > "${LOG_DIR}/pip_install.log" 2>&1; then
    pass "posix_ipc installed in venv"
else
    fail "posix_ipc install (see ${LOG_DIR}/pip_install.log)"
fi
halt_if_failed "posix_ipc install"

### Step 3: verify import
step_header "Verify posix_ipc imports"
if "${VENV_DIR}/bin/python3" -c "import posix_ipc; print(posix_ipc.__name__)" > "${LOG_DIR}/import_check.log" 2>&1; then
    pass "posix_ipc imports successfully"
else
    fail "posix_ipc import failed (see ${LOG_DIR}/import_check.log)"
fi
halt_if_failed "posix_ipc import check"

echo
echo "=========================================="
echo "Risk-Aware Phase 9 setup complete: all steps PASSED"
echo "=========================================="
