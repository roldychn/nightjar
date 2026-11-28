#!/bin/sh
# Deploy the router side over SSH, then verify it — installation that ends at
# "copied the file" has not been installed, it has been hoped for.
#
#   router/install.sh root@192.0.2.1 "dnsmasq myproxy"
#
# Every file lands under /usr/bin, /etc/nightjar, /etc/init.d with 0700/0600
# permissions, and nothing existing is overwritten except our own paths.
set -eu

ROUTER=${1:?usage: install.sh <ssh-target> [services]}
SERVICES=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)
SSH="ssh -o BatchMode=yes -o ConnectTimeout=6"

say() { printf '%s\n' "$*"; }

say "1/5  copying"
for f in nightjar-guard nightjar-link-watch; do
    $SSH "$ROUTER" "mkdir -p /usr/bin"
    $SSH "$ROUTER" "cat > /usr/bin/$f" < "$HERE/$f"
done
$SSH "$ROUTER" "mkdir -p /etc/nightjar && chmod 700 /etc/nightjar"
if $SSH "$ROUTER" "test -f /etc/nightjar/checks.sh"; then
    say "     keeping the operator's existing /etc/nightjar/checks.sh"
else
    $SSH "$ROUTER" "cat > /etc/nightjar/checks.sh" < "$HERE/checks.example.sh"
fi
$SSH "$ROUTER" "cat > /etc/init.d/S99nightjar-link-watch" < "$HERE/S99nightjar-link-watch"
$SSH "$ROUTER" "chmod 700 /usr/bin/nightjar-guard /usr/bin/nightjar-link-watch /etc/nightjar/checks.sh \
                     /etc/init.d/S99nightjar-link-watch"

say "2/5  writing the guard environment"
# Quote arbitrary operator values as literal shell strings (including apostrophes).
assignment() {
    printf "%s='" "$1"
    printf '%s' "$2" | sed "s/'/'\\\\''/g"
    printf "'\n"
}
{
    assignment NIGHTJAR_GUARD_SERVICES "$SERVICES"
    assignment NIGHTJAR_GUARD_SIGNALS "wan lan dns internet $SERVICES"
    assignment NIGHTJAR_GUARD_DISK "${NIGHTJAR_GUARD_DISK:-}"
    assignment NIGHTJAR_WAN_IFACE "${NIGHTJAR_WAN_IFACE:-eth0}"
    assignment NIGHTJAR_LAN_IFACES "${NIGHTJAR_LAN_IFACES:-eth1 eth2}"
    assignment NIGHTJAR_WATCH_IFACES "${NIGHTJAR_WAN_IFACE:-eth0} ${NIGHTJAR_LAN_IFACES:-eth1 eth2}"
} | $SSH "$ROUTER" "umask 077; cat > /etc/nightjar/env.sh.new && sh -n /etc/nightjar/env.sh.new && mv /etc/nightjar/env.sh.new /etc/nightjar/env.sh"
$SSH "$ROUTER" 'sh -ec ". /etc/nightjar/env.sh"'

say "3/5  syntax check on the router (busybox ash, not your local dash)"
$SSH "$ROUTER" 'for f in /usr/bin/nightjar-guard /usr/bin/nightjar-link-watch /etc/nightjar/checks.sh; do
                    sh -n "$f" || { echo "syntax error: $f" >&2; exit 1; }
                done'

say "4/5  enabling the observer"
$SSH "$ROUTER" '/etc/init.d/S99nightjar-link-watch enable && /etc/init.d/S99nightjar-link-watch start' || {
    echo "could not enable the procd service; if this router has no procd, add" >&2
    echo "  /usr/bin/nightjar-link-watch &" >&2
    echo "to your startup script instead." >&2
    exit 1
}

say "5/5  verifying"
$SSH "$ROUTER" '/usr/bin/nightjar-guard facts' || { echo "guard is not answering" >&2; exit 1; }
$SSH "$ROUTER" '/usr/bin/nightjar-link-watch --snapshot' | head -6
$SSH "$ROUTER" 'test -s "${NIGHTJAR_WATCH_STATE:-/tmp/nightjar-link-watch.state}"' || {
    echo "observer has not written a state file yet; check /etc/init.d/S99nightjar-link-watch logread" >&2
    exit 1
}

say ""
say "done. On the router, preserve existing jobs and install the scan with:"
cat <<'CRON'
  (crontab -l 2>/dev/null | grep -vF '/usr/bin/nightjar-guard scan';
   printf '%s\n' '*/5 * * * * /usr/bin/nightjar-guard scan >/dev/null 2>&1') | crontab -
CRON
