#!/usr/bin/env bash
#
# Risk-Aware Tarpit -- Phase 2: Multi-Node Network Topology (teardown)
#
# Run this on the Ubuntu execution host.
# Fully removes the 4-namespace star topology and all veth pairs.
# Safe to re-run even if setup only partially succeeded -- every removal
# is best-effort and ignores "not found" errors.
#
set -u

echo "== Tearing down risk-aware tarpit network topology =="

# Deleting a namespace removes any veth ends still inside it, so we only
# need to also remove veth pairs left dangling in the root namespace.
for ns in rw_gateway_ns rw_infected_ns rw_critical_ns rw_lowvalue_ns; do
    if sudo ip netns list | grep -q "^${ns}"; then
        sudo ip netns del "${ns}" && echo "[OK] removed namespace ${ns}"
    else
        echo "[SKIP] namespace ${ns} not present"
    fi
done

for veth in rw-gw-inf rw-inf rw-gw-crit rw-crit rw-gw-low rw-low; do
    if ip link show "${veth}" >/dev/null 2>&1; then
        sudo ip link del "${veth}" && echo "[OK] removed dangling interface ${veth}"
    else
        echo "[SKIP] interface ${veth} not present in root namespace"
    fi
done

echo
echo "Remaining namespaces:"
sudo ip netns list

echo
echo "Teardown complete."
