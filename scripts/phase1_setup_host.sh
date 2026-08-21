#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 1: Host Preparation & Toolchain
#
# Run this on the Ubuntu execution host (NOT the Mac).
# Installs the toolchain, builds xtables-addons from source (TARPIT kernel
# module), and creates the Python venv (~/riskengine-env) used by later
# phases. Separate from the standalone tarpit project's ~/tarpit-env --
# both venvs can coexist.
#
# Usage: ./phase1_setup_host.sh
#
set -uo pipefail

# Resolve the invoking user's real home, since $HOME becomes /root if this
# script is ever run under sudo directly.
REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"

STEP=0
FAIL=0
LOG_DIR="$(pwd)/phase1_logs"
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

### Step 1: apt update + install toolchain packages
step_header "Install toolchain packages"
# Includes autoconf/automake/libtool/pkg-config/libxtables-dev alongside the
# plan's base list -- confirmed required to build xtables-addons from a git
# checkout (no pre-generated configure script, and configure needs libxtables).
PACKAGES="iptables libxtables-dev python3 python3-pip python3-venv net-tools iproute2 build-essential git dkms linux-headers-$(uname -r) autoconf automake libtool pkg-config"

if apt_retry "${LOG_DIR}/apt_update.log" sudo apt-get update; then
    pass "apt-get update"
else
    fail "apt-get update (see ${LOG_DIR}/apt_update.log)"
fi
halt_if_failed "apt-get update"

# shellcheck disable=SC2086
if apt_retry "${LOG_DIR}/apt_install.log" sudo apt-get install -y ${PACKAGES}; then
    pass "apt-get install: ${PACKAGES}"
else
    fail "apt-get install (see ${LOG_DIR}/apt_install.log)"
fi
halt_if_failed "package install"

### Step 2: clone + build xtables-addons (provides the TARPIT target)
step_header "Clone and build xtables-addons (TARPIT module)"
XT_DIR="${REAL_HOME}/xtables-addons"
# There is no single official xtables-addons GitHub org (historically hosted
# on SourceForge); nawawi/xtables-addons is an actively maintained mirror
# with kernel 6.x compatibility updates. GIT_TERMINAL_PROMPT=0 makes git
# fail fast instead of hanging on a credential prompt if the URL is ever
# wrong or unreachable.
XT_REPO_URL="https://github.com/nawawi/xtables-addons.git"

if [ -d "${XT_DIR}/.git" ]; then
    echo "Existing clone found at ${XT_DIR}, pulling latest instead of re-cloning."
    if GIT_TERMINAL_PROMPT=0 git -C "${XT_DIR}" pull > "${LOG_DIR}/xt_clone.log" 2>&1; then
        pass "xtables-addons repo updated"
    else
        fail "xtables-addons git pull (see ${LOG_DIR}/xt_clone.log)"
    fi
else
    if GIT_TERMINAL_PROMPT=0 git clone "${XT_REPO_URL}" "${XT_DIR}" > "${LOG_DIR}/xt_clone.log" 2>&1; then
        pass "xtables-addons cloned"
    else
        fail "xtables-addons git clone (see ${LOG_DIR}/xt_clone.log)"
    fi
fi
halt_if_failed "xtables-addons clone"

if [ -f "${XT_DIR}/mconfig" ]; then
    # This project only needs TARPIT. Disabling the other ~25 extensions
    # (geoip, pknock, ipp2p, etc.) shrinks the build to just what we need
    # and avoids unrelated kernel-API build failures on a very new kernel.
    sed -i -E 's/^build_([A-Za-z0-9_]+)=m$/build_\1=n/' "${XT_DIR}/mconfig"
    sed -i 's/^build_TARPIT=n$/build_TARPIT=m/' "${XT_DIR}/mconfig"
fi

BUILD_OK=1
(
    cd "${XT_DIR}" || exit 1
    # This is a git checkout, not a release tarball: configure.ac/Makefile.am
    # are present but configure itself is not generated yet, so bootstrap
    # with autoreconf first (needs autoconf/automake/libtool/pkg-config).
    if [ -x ./autogen.sh ]; then
        ./autogen.sh
    elif [ ! -x ./configure ]; then
        autoreconf -fi
    fi
    ./configure
    make -j"$(nproc)"
) > "${LOG_DIR}/xt_build.log" 2>&1 || BUILD_OK=0

if [ "${BUILD_OK}" -eq 1 ]; then
    pass "xtables-addons built"
else
    fail "xtables-addons build (see ${LOG_DIR}/xt_build.log)"
fi
halt_if_failed "xtables-addons build"

if (cd "${XT_DIR}" && sudo make install) > "${LOG_DIR}/xt_install.log" 2>&1; then
    pass "xtables-addons installed"
else
    fail "xtables-addons install (see ${LOG_DIR}/xt_install.log)"
fi
halt_if_failed "xtables-addons install"

sudo depmod -a > "${LOG_DIR}/depmod.log" 2>&1
if sudo modprobe xt_TARPIT >> "${LOG_DIR}/depmod.log" 2>&1; then
    pass "xt_TARPIT kernel module loaded"
else
    # A common cause here is Secure Boot: modprobe rejects unsigned
    # third-party modules when it's enabled. Record SB state to make the
    # real cause obvious in the log rather than guessing.
    {
        echo "--- mokutil --sb-state (Secure Boot check) ---"
        mokutil --sb-state 2>&1 || echo "mokutil not available"
    } >> "${LOG_DIR}/depmod.log" 2>&1
    fail "modprobe xt_TARPIT (see ${LOG_DIR}/depmod.log) -- check the Secure Boot state logged there; if enabled, the unsigned module was rejected and needs signing or Secure Boot needs to be disabled"
fi
halt_if_failed "TARPIT module load"

### Step 3: Verify TARPIT target is available to iptables
step_header "Verify TARPIT target availability"
TARPIT_OUT="$(sudo iptables -j TARPIT --help 2>&1)"
TARPIT_RC=$?
echo "${TARPIT_OUT}" > "${LOG_DIR}/tarpit_help.log"
if [ ${TARPIT_RC} -eq 0 ] && echo "${TARPIT_OUT}" | grep -qi "TARPIT" && ! echo "${TARPIT_OUT}" | grep -qi "no such target"; then
    pass "iptables -j TARPIT --help succeeded and shows TARPIT options"
else
    fail "iptables -j TARPIT --help failed or missing TARPIT options (see ${LOG_DIR}/tarpit_help.log)"
fi
halt_if_failed "TARPIT availability check"

### Step 4: Python venv + risk-engine dependencies
step_header "Create Python venv and install risk-engine dependencies"
VENV_DIR="${REAL_HOME}/riskengine-env"

if python3 -m venv "${VENV_DIR}" > "${LOG_DIR}/venv_create.log" 2>&1; then
    pass "venv created at ${VENV_DIR}"
else
    fail "venv creation (see ${LOG_DIR}/venv_create.log)"
fi
halt_if_failed "venv creation"

if "${VENV_DIR}/bin/pip" install --upgrade pip > "${LOG_DIR}/pip_upgrade.log" 2>&1 \
    && "${VENV_DIR}/bin/pip" install scapy networkx python-louvain fastapi uvicorn > "${LOG_DIR}/pip_install.log" 2>&1; then
    pass "scapy, networkx, python-louvain, fastapi, uvicorn installed in venv"
else
    fail "dependency install (see ${LOG_DIR}/pip_install.log)"
fi
halt_if_failed "dependency install"

echo
echo "=========================================="
echo "Risk-Aware Phase 1 setup complete: all steps PASSED"
echo "=========================================="
