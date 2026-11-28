#!/bin/sh
# nightjar checks — describe YOUR network, in shell, on the router.
#
# Sourced last by /usr/bin/nightjar-guard, so any function defined here replaces
# the built-in one. Return 0 = this signal is FAULTED, non-zero = healthy.
#
# Rules worth obeying:
#   * Keep each check under about two seconds. scan runs every cron tick and a
#     slow check makes the whole guard look dead.
#   * A check you have not written is healthy, never faulted. Do not add a
#     signal to NIGHTJAR_GUARD_SIGNALS without adding its bad_<signal>().
#   * Never write, restart or reconfigure anything in here. Checks are read
#     only; only nightjar-guard apply may act, and only through /etc/init.d.
#   * Do not rely on the network to decide whether the network is down. Probe
#     two independent targets before declaring internet loss.

# Two independent probes, so a single upstream blackholing ICMP is not an outage.
bad_internet() {
    for target in 223.5.5.5 1.1.1.1; do
        ping -c1 -W2 "$target" >/dev/null 2>&1 && return 1
    done
    return 0
}

# Name resolution through the local resolver only. If you run dnsmasq, add
# dnsmasq to NIGHTJAR_GUARD_SERVICES so a dead resolver can be restarted.
bad_dns() {
    for host in www.baidu.com www.qq.com; do
        nslookup -timeout=2 -retry=1 -type=A "$host" 127.0.0.1 >/dev/null 2>&1 && return 1
    done
    return 0
}

# Example: a proxy that should be listening on loopback. Add its name to
# NIGHTJAR_GUARD_SERVICES and to NIGHTJAR_GUARD_SIGNALS to make it restartable.
#
# bad_h2relay() {
#     pidof h2relay >/dev/null 2>&1 || return 0
#     netstat -lnt 2>/dev/null | grep -q '127.0.0.1:21480 '
# }

# Example: a service whose liveness is a fresh state file, not a pid.
#
# bad_sync() {
#     [ -f /tmp/sync.state ] || return 0
#     age=$(($(date +%s) - $(stat -c %Y /tmp/sync.state)))
#     [ "$age" -le 12 ] && grep -q LINK /tmp/sync.state
# }
