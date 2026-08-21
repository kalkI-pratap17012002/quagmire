#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 2: Multi-Node Network Topology (setup)
#
# Run this on the Ubuntu execution host.
#
# Creates a 4-namespace star topology:
#   rw_gateway_ns  -- the controller/router (3 interfaces, one per spoke)
#   rw_infected_ns -- simulated attacker
#   rw_critical_ns -- simulated high-value host (e.g. a database server)
#   rw_lowvalue_ns -- simulated low-value host (e.g. a print server)
#
# DESIGN NOTE -- deviates from the plan doc's literal "10.0.0.1/.2/.3/.4 on
# one shared subnet" addressing: a veth pair is inherently point-to-point,
# so putting three spokes on the SAME subnet as the gateway would require
# bridging the gateway-side ends together (L2), which in turn would make
# the later TARPIT rule's `-A FORWARD` chain not reliably apply to bridged
# traffic without also loading br_netfilter and enabling
# net.bridge.bridge-nf-call-iptables. Instead, each spoke gets its own
# point-to-point /30 off the gateway, so gateway_ns does genuine L3
# routing between distinct subnets -- the standard, simple way to make
# `iptables -A FORWARD` reliably intercept inter-node traffic. The third
# octet still follows the plan's .2/.3/.4 node numbering for readability:
#   infected link: 10.0.2.0/30  gateway=10.0.2.1  infected=10.0.2.2
#   critical link: 10.0.3.0/30  gateway=10.0.3.1  critical=10.0.3.2
#   lowvalue link: 10.0.4.0/30  gateway=10.0.4.1  lowvalue=10.0.4.2
#
# Interface/namespace names are prefixed rw_/rw- throughout to avoid any
# collision with the standalone (non-risk-aware) tarpit project's
# infected_ns/gateway_ns/veth-infected/veth-gateway, which coexist on the
# same host.
#
set -uo pipefail

STEP=0
FAIL=0

INFECTED_IP="10.0.2.2"
CRITICAL_IP="10.0.3.2"
LOWVALUE_IP="10.0.4.2"
GW_INFECTED_IP="10.0.2.1"
GW_CRITICAL_IP="10.0.3.1"
GW_LOWVALUE_IP="10.0.4.1"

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
        echo "=========================================="
        exit 1
    fi
}

### Step 1: create namespaces
step_header "Create network namespaces"
for ns in rw_gateway_ns rw_infected_ns rw_critical_ns rw_lowvalue_ns; do
    if sudo ip netns add "${ns}" 2>/dev/null || sudo ip netns list | grep -q "^${ns}"; then
        pass "${ns} exists"
    else
        fail "failed to create ${ns}"
    fi
done
halt_if_failed "namespace creation"

### Step 2: create veth pairs
step_header "Create veth pairs"
if ip link show rw-gw-inf >/dev/null 2>&1 || sudo ip link add rw-gw-inf type veth peer name rw-inf; then
    pass "veth pair created (rw-gw-inf <-> rw-inf)"
else
    fail "failed to create rw-gw-inf/rw-inf veth pair"
fi
if ip link show rw-gw-crit >/dev/null 2>&1 || sudo ip link add rw-gw-crit type veth peer name rw-crit; then
    pass "veth pair created (rw-gw-crit <-> rw-crit)"
else
    fail "failed to create rw-gw-crit/rw-crit veth pair"
fi
if ip link show rw-gw-low >/dev/null 2>&1 || sudo ip link add rw-gw-low type veth peer name rw-low; then
    pass "veth pair created (rw-gw-low <-> rw-low)"
else
    fail "failed to create rw-gw-low/rw-low veth pair"
fi
halt_if_failed "veth pair creation"

### Step 3: assign veth ends to namespaces
step_header "Assign veth ends to namespaces"
if sudo ip link set rw-gw-inf netns rw_gateway_ns && sudo ip link set rw-inf netns rw_infected_ns; then
    pass "infected link assigned (rw-gw-inf -> rw_gateway_ns, rw-inf -> rw_infected_ns)"
else
    fail "failed to assign infected link"
fi
if sudo ip link set rw-gw-crit netns rw_gateway_ns && sudo ip link set rw-crit netns rw_critical_ns; then
    pass "critical link assigned (rw-gw-crit -> rw_gateway_ns, rw-crit -> rw_critical_ns)"
else
    fail "failed to assign critical link"
fi
if sudo ip link set rw-gw-low netns rw_gateway_ns && sudo ip link set rw-low netns rw_lowvalue_ns; then
    pass "lowvalue link assigned (rw-gw-low -> rw_gateway_ns, rw-low -> rw_lowvalue_ns)"
else
    fail "failed to assign lowvalue link"
fi
halt_if_failed "veth namespace assignment"

### Step 4: assign IPs and bring interfaces up
step_header "Assign IPs and bring interfaces up"

if sudo ip netns exec rw_gateway_ns ip addr add "${GW_INFECTED_IP}/30" dev rw-gw-inf \
    && sudo ip netns exec rw_gateway_ns ip link set rw-gw-inf up \
    && sudo ip netns exec rw_gateway_ns ip addr add "${GW_CRITICAL_IP}/30" dev rw-gw-crit \
    && sudo ip netns exec rw_gateway_ns ip link set rw-gw-crit up \
    && sudo ip netns exec rw_gateway_ns ip addr add "${GW_LOWVALUE_IP}/30" dev rw-gw-low \
    && sudo ip netns exec rw_gateway_ns ip link set rw-gw-low up \
    && sudo ip netns exec rw_gateway_ns ip link set lo up; then
    pass "rw_gateway_ns: 3 interfaces assigned (${GW_INFECTED_IP}, ${GW_CRITICAL_IP}, ${GW_LOWVALUE_IP}), all up"
else
    fail "failed to configure rw_gateway_ns interfaces"
fi

if sudo ip netns exec rw_infected_ns ip addr add "${INFECTED_IP}/30" dev rw-inf \
    && sudo ip netns exec rw_infected_ns ip link set rw-inf up \
    && sudo ip netns exec rw_infected_ns ip link set lo up; then
    pass "rw_infected_ns: ${INFECTED_IP} assigned, interface up"
else
    fail "failed to configure rw_infected_ns interface"
fi

if sudo ip netns exec rw_critical_ns ip addr add "${CRITICAL_IP}/30" dev rw-crit \
    && sudo ip netns exec rw_critical_ns ip link set rw-crit up \
    && sudo ip netns exec rw_critical_ns ip link set lo up; then
    pass "rw_critical_ns: ${CRITICAL_IP} assigned, interface up"
else
    fail "failed to configure rw_critical_ns interface"
fi

if sudo ip netns exec rw_lowvalue_ns ip addr add "${LOWVALUE_IP}/30" dev rw-low \
    && sudo ip netns exec rw_lowvalue_ns ip link set rw-low up \
    && sudo ip netns exec rw_lowvalue_ns ip link set lo up; then
    pass "rw_lowvalue_ns: ${LOWVALUE_IP} assigned, interface up"
else
    fail "failed to configure rw_lowvalue_ns interface"
fi
halt_if_failed "IP/interface configuration"

### Step 5: enable IP forwarding on the gateway
step_header "Enable IP forwarding on rw_gateway_ns"
if sudo ip netns exec rw_gateway_ns sysctl -w net.ipv4.ip_forward=1 > /dev/null; then
    pass "net.ipv4.ip_forward=1 set inside rw_gateway_ns"
else
    fail "failed to enable IP forwarding inside rw_gateway_ns"
fi
halt_if_failed "IP forwarding"

### Step 6: default routes on each spoke, pointing at the gateway
step_header "Set default routes on spokes"
if sudo ip netns exec rw_infected_ns ip route add default via "${GW_INFECTED_IP}"; then
    pass "rw_infected_ns default route -> ${GW_INFECTED_IP}"
else
    fail "failed to set default route in rw_infected_ns"
fi
if sudo ip netns exec rw_critical_ns ip route add default via "${GW_CRITICAL_IP}"; then
    pass "rw_critical_ns default route -> ${GW_CRITICAL_IP}"
else
    fail "failed to set default route in rw_critical_ns"
fi
if sudo ip netns exec rw_lowvalue_ns ip route add default via "${GW_LOWVALUE_IP}"; then
    pass "rw_lowvalue_ns default route -> ${GW_LOWVALUE_IP}"
else
    fail "failed to set default route in rw_lowvalue_ns"
fi
halt_if_failed "default route setup"

echo
echo "=========================================="
echo "Risk-Aware Phase 2 network setup complete: all steps PASSED"
echo "  infected: ${INFECTED_IP}  critical: ${CRITICAL_IP}  lowvalue: ${LOWVALUE_IP}"
echo "=========================================="
