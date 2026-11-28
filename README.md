# nightjar

> A night watchman for your home network. It walks the round in silence, heals
> what it can, and only wakes you when you are the only one who can fix it.

A nightjar is heard all night and seen almost never. That is the whole design:
a home network watchdog should produce **no output at all** on a healthy
evening, restart the thing it is allowed to restart, and reserve its voice for
the small set of faults where the only working actuator is a human with hands.

It grew out of a real home deployment (iStoreOS/OpenWrt router, an OpenClash
egress box, one workstation, a small local model) and it carries the scars of
that deployment in its test suite.

---

## The incident this exists for

Two LAN ports renegotiated from 2.5 Gbps down to 100 Mbps after somebody
nudged a cable. Nothing went *down*. No interface errored. DNS kept answering,
the router logged nothing, and the household just had three mysteriously slow
evenings. `sysfs` `speed` was the only place that told the truth — and it has to
be sampled continuously to catch the moment it changes.

Everything in `linkwatch` and `router/nightjar-link-watch` follows from that:
carrier, negotiated speed and error counters, sampled every few seconds, written
only when they actually change.

## Architecture: four processes, four capability levels

Each layer can be deleted, rate-limited or audited on its own, and the layers
that only look **cannot** act — that is a process boundary, not a code review
promise.

| Layer | Runs as | Can do | Can't do |
| --- | --- | --- | --- |
| `router/nightjar-link-watch` | root, on the router | sample sysfs, append TSV | any interface/service/config command (none appear in the file) |
| `router/nightjar-guard` | root, on the router | start an allow-listed service, once, for an open incident | anything else — see the gates below |
| `watch` (`linkwatch` + `webwatch`) | user, on the workstation | SSH read-only, `ping`, `curl`, `nmcli` | any mutation |
| `repair` (the model) | user, on the workstation | choose from tools the loop offers | name a command, pick a service, reach the router directly |
| `escalate` + `notify` | user, on the workstation | investigate with two read-only tools, message the owner | act |

The router side is POSIX `sh` for BusyBox ash. An 8 MB flash router has no
bash, no Python and no excuses, so `guard` is `set -eu; umask 077` and the
whole thing is ~250 lines of shell you can read in one sitting.

## The reporting mode

This is the part worth copying even if you throw away the rest.

1. **Healthy means empty stdout.** `nightjar watch` prints nothing when
   everything is fine, so a cron job can pipe it straight into a notifier and
   "no output" means "do not notify". A watchdog that narrates health is a
   watchdog that gets muted.
2. **Edge-triggered, then debounced.** A state change is an event; the Nth
   identical round is not. Conditions must survive `fail_threshold` consecutive
   rounds before they count — one dropped ping is not an outage, and alerting on
   one trains the household to ignore you.
3. **A persistent fault re-alerts on a cadence**, not on every round:
   `STILL DOWN ...` at most once per `re_alert_hours` while it stays broken.
4. **Re-check immediately before sending.** A fault that healed while it sat in
   the queue is dropped rather than delivered.
5. **Owner escalation has a closed vocabulary.** The second-line investigator may
   only ask the human when the kind is one of:

   ```
   none | physical | account | approval | provider
   ```

   *physical* — nobody can kick a cable over SSH.
   *account* — the subscription/portal needs a login.
   *approval* — a change needs a human yes.
   *provider* — the ISP or the node upstream is the fault.

   Anything outside that set is treated as a contract violation and **stays
   silent**. The failure mode being designed against is not "the agent says
   nothing", it is "the agent says something at 3 a.m. that a human cannot act
   on".

## What the model may and may not do

- The tool graph is a function, not a prompt: `allowed_tools(results, kind, verify_count)`
  computes what is legal *this* turn, and when exactly one tool is legal the
  request pins `tool_choice`. "You may not verify before you tried", and "you may
  not conclude before you looked at the router", are properties of the graph.
- **The model never names a command.** It can only ask the guard to start the one
  service that its own incident is about: `start_service`'s schema is regenerated
  every round with `enum: [<the kind of this incident>]`.
- The guard is the trust boundary. The workstation and its model are untrusted
  input, so `apply` passes eight gates: argument shape, idempotent receipt
  replay, incident-id ownership, staleness, a persisted store being present
  (no store ⇒ no action), an exclusive lock against the router's own watchdog,
  a fresh re-check that the fault is *still* there, and a cooldown.
- Requests are written to SQLite as `pending` **before** the action, so a crash
  between "the model asked for a restart" and "we verified it" replays the
  receipt instead of restarting twice. `retry` is a timestamp, not a counter —
  a three-day fault must not spin the CPU.
- **The model endpoint must be loopback** unless you set `allow_remote = true`
  *and* use TLS. Fault telemetry, per-device traffic patterns and hostnames are
  not something a home network tool sends off by default.
- Web probes are classified, not boolean: `ok / challenge / http_error /
  unexpected_content / network_error`. A `204` from a captive portal and a
  Cloudflare challenge both look "reachable" to a naive check.
- Egress self-healing only fires when the dead path and the healthy path
  **differ** (throughput probe and control probe use different proxy groups).
  Both dead is not a node fault, and switching nodes would only hide the real
  fault — so it reports instead of acting.

## Quick start

Requirements: Python 3.11+, `ssh`, `ping`, `curl`, `nmcli`. No third-party
runtime dependencies at all.

```bash
uv venv && uv pip install -e '.[dev]'      # or: pip install -e '.[dev]'
mkdir -p ~/.config/nightjar
cp config/nightjar.example.toml ~/.config/nightjar/config.toml
$EDITOR ~/.config/nightjar/config.toml   # router address, ifaces, allow-list, model endpoint
nightjar doctor                            # what is configured, what is reachable
nightjar watch                             # empty output = healthy
```

Then, in order of increasing trust:

```bash
# 1. Observe only. Safe with no model configured at all.
*/5 * * * * nightjar watch

# 2. Put the observer on the router (root, writes TSV + /tmp state only)
router/install.sh                          # copies guard + observer, verifies, keeps your checks.sh

# 3. Let the agent act, once you have read router/nightjar-guard
*/5 * * * * nightjar repair
*/5 * * * * nightjar escalate
*/5 * * * * nightjar notify                # prints JSON only when the owner is owed
```

State lives in `~/.local/state/nightjar/` (samples, `link-state.json`, the
incident ledger) and `~/.local/state/nightjar/repair/incidents.sqlite`
(queue + ledger + crash log in one file).

## Tests

```bash
pytest            # 175 tests, ~0.3 s, no network, no root, no router
ruff check src tests
```

The shell tests run the actual `router/nightjar-guard` under BusyBox `ash`
against a stub `procd`/init script and a call log, so the gates are tested where
they execute — not reimplemented in Python. Coverage worth naming:

- the guard refuses services outside the policy, refuses ids from another signal,
  refuses without a persistent store, honours cooldown, and replays a receipt
  instead of restarting twice;
- the model cannot ask for a tool the loop never offered, cannot `finish` before
  inspecting, and parks rather than acting after three invalid requests;
- missing telemetry never reads as a recovery: a fault survives a round that
  could not measure it, and only a round that can disprove it closes it;
- `204`/`200` probes cannot mark a captive portal or a Cloudflare challenge as up;
- a `403` from the control probe still counts as reachable egress, because a
  control path that answers has proven the thing the test needs.

## Privacy

No telemetry, no update checks, no third-party calls. Nothing in the source tree
identifies anyone: the router address, SSH identity, egress node names, secret
and chat id are config, and the model endpoint is refused unless it is loopback
or you opted into TLS. The `config/*.toml` files are git-ignored on purpose;
only `*.example.toml` is committed.

## What this is not

- **Not a security boundary.** The guard's guarantees assume the SSH key is a
  secret. If the workstation is root, the router is root.
- **Not a substitute for hardware.** A port that flaps because of a bad patch
  cable will be reported forever, correctly, at `physical`.
- **Not a cluster scheduler.** It is sized for one router, one egress box and
  one workstation, which is where every number in the defaults came from.

## License

MIT.
