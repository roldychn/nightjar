"""The link observer: what the physical layer is doing right now.

This layer is read-only by construction. It reads sysfs, runs a ping, asks
NetworkManager for the Wi-Fi state, and never issues a configuration command.
Keeping observation and action in separate processes is what lets the action
layer be deleted, rate-limited, or audited on its own.

The checks come from an incident this system had in production: two LAN ports
renegotiated from 2.5 Gbps down to 100 Mbps after a cable was nudged. Nothing
went "down", nothing logged an error, DNS kept working, and the household just
had a mysteriously slow evening for three days. Sysfs ``speed`` was the only
place that told the truth.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import re
from collections.abc import Callable

from .config import Config
from .shell import run, ssh
from .state import append_jsonl, load_json, private_dir, write_json

SNAPSHOT_TEMPLATE = """{watch_cmd}
for h in /sys/class/hwmon/hwmon*; do
    [ -r "$h/temp1_input" ] || continue
    printf 'TEMP\\t%s\\t%s\\n' "$(cat "$h/name")" "$(cat "$h/temp1_input")"
done
"""


ROUTER_ISSUE_KEYS = frozenset({"wan_down", "wan_slow", "lan_down"})


def parse_router_snapshot(text: str, expected_ifaces: tuple[str, ...]) -> dict:
    """Parse the tab-separated ``META``/``LINK``/``EVENT``/``TEMP`` snapshot.

    An incomplete snapshot is an error rather than a partial reading: a watchdog
    that sees two of three ports and concludes "all healthy" is worse than one
    that admits it could not look.
    """
    result: dict = {"links": {}, "events": [], "temperatures_c": {}}
    for line in text.splitlines():
        fields = line.split("\t")
        if fields[0] == "META" and len(fields) == 4:
            result.update(boot_id=fields[1], uptime=float(fields[2]), time=fields[3])
        elif fields[0] == "LINK" and len(fields) == 6:
            result["links"][fields[1]] = dict(
                zip(["carrier", "speed", "rx_errors", "tx_errors"], map(int, fields[2:])))
        elif fields[0] == "EVENT":
            result["events"].append("\t".join(fields[1:]))
        elif fields[0] == "TEMP" and len(fields) == 3:
            try:
                value = int(fields[2]) / 1000
                if -20 <= value <= 150:
                    result["temperatures_c"][fields[1]] = value
            except ValueError:
                pass
    if not result.get("boot_id") or set(result["links"]) != set(expected_ifaces):
        raise ValueError(
            f"router snapshot incomplete: got {sorted(result['links'])}, "
            f"expected {sorted(expected_ifaces)}")
    return result


def parse_ping(text: str) -> dict:
    loss = re.search(r"([\d.]+)% packet loss", text)
    rtt = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms", text)
    return {"loss_pct": float(loss[1]) if loss else None,
            "avg_ms": float(rtt[2]) if rtt else None,
            "max_ms": float(rtt[3]) if rtt else None}


def evaluate(sample: dict, old_streaks: dict, config: Config,
             old_issues: dict | None = None) -> tuple[dict, dict]:
    """Turn one sample into ``(issues, streaks)``.

    ``persistent`` is the debounce: a condition has to survive ``fail_threshold``
    consecutive rounds before it counts as an issue. One dropped ping is not an
    outage, and alerting on one teaches the owner to ignore the watchdog.
    """
    issues: dict[str, str] = {}
    streaks: dict[str, int] = {}
    threshold = config.watch.fail_threshold
    old_issues = old_issues or {}

    def persistent(key: str, bad: bool, message: str, count: int = threshold) -> None:
        streaks[key] = old_streaks.get(key, 0) + 1 if bad else 0
        if streaks[key] >= count:
            issues[key] = message

    router = sample.get("router")
    persistent("router_unreachable", router is None, "cannot read router state")
    if router:
        links = router["links"]
        wan = links.get(config.router.wan_iface)
        if wan is None:
            issues["wan_down"] = f"WAN interface {config.router.wan_iface} missing from snapshot"
        elif wan["carrier"] != 1:
            issues["wan_down"] = f"WAN {config.router.wan_iface} has no carrier"
        elif wan["speed"] < config.router.wan_expected_mbps:
            issues["wan_slow"] = (f"WAN {config.router.wan_iface} renegotiated to "
                                  f"{wan['speed']} Mbps (expected {config.router.wan_expected_mbps})")
        active = [(n, v) for n, v in links.items() if n != config.router.wan_iface and v["carrier"] == 1]
        if not active:
            issues["lan_down"] = "no LAN port has a physical connection"
        for name, link in active:
            if link["speed"] < config.router.lan_expected_mbps:
                issues[f"lan_slow_{name}"] = (f"LAN {name} renegotiated to {link['speed']} Mbps "
                                              f"(expected {config.router.lan_expected_mbps})")
        for name, link in links.items():
            if link["carrier"] == 1 and (link["rx_errors"] or link["tx_errors"]) and link["speed"] < config.router.lan_expected_mbps:
                issues.setdefault(f"link_errors_{name}",
                                  f"LAN {name} carries {link['rx_errors']} rx / {link['tx_errors']} tx errors")

    wifi = sample.get("wifi") or {}
    persistent("wifi_down", not wifi.get("connected", True), "workstation Wi-Fi is disconnected")
    if router is None:
        # Absence of evidence is not evidence of recovery. Router-derived faults
        # from the previous round stay open until a round that can actually
        # disprove them; `router_unreachable` itself is the loud signal while the
        # router is dark, and the carry is bounded so a dead router cannot pin
        # every old fault open forever.
        for key, message in old_issues.items():
            if key in ROUTER_ISSUE_KEYS or key.startswith(("lan_slow_", "link_errors_")):
                streaks[key] = old_streaks.get(key, 0)
                if streaks["router_unreachable"] <= config.watch.stale_issue_rounds:
                    issues[key] = message
    ping = sample.get("ping") or {}
    persistent("probe_error", ping.get("loss_pct") is None, "gateway probe did not complete")
    persistent("gateway_loss",
               ping.get("loss_pct") is not None and ping["loss_pct"] >= config.router.gateway_loss_alert_pct,
               f"{ping.get('loss_pct')}% packet loss to the router")
    persistent("gateway_latency",
               ping.get("avg_ms") is not None and ping["avg_ms"] >= config.router.gateway_latency_alert_ms,
               f"average latency to the router is {ping.get('avg_ms')} ms",
               threshold + 1)
    return issues, streaks


def collect(config: Config, ssh_runner: Callable = ssh, command_runner: Callable = run) -> dict:
    """Take one sample. Each probe runs in parallel and none of them may mutate anything."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        remote = pool.submit(ssh_runner, config.router,
                             SNAPSHOT_TEMPLATE.format(
                                 watch_cmd=f"cat {config.guard.link_watch_state} 2>/dev/null "
                                           f"| awk -F'\\t' '$1==\"LINK\"{{printf \"LINK\\t%s\\t%s\\t%s\\t%s\\n\",$2,$3,$4,$5}}'"),
                             12)
        ping = pool.submit(command_runner,
                           ["ping", "-n", "-c", "3", "-i", "0.3", "-W", "1", "-w", "4", config.router.host], 6)
        wifi = pool.submit(command_runner,
                           ["nmcli", "-g", "GENERAL.STATE,GENERAL.CONNECTION", "device", "show",
                            config.watch.wifi_iface] if config.watch.wifi_iface else ["true"], 5)
        remote, ping, wifi = remote.result(), ping.result(), wifi.result()

    sample: dict = {"time": dt.datetime.now().astimezone().isoformat(),
                    "router": None,
                    "ping": parse_ping(ping.out),
                    "wifi": {"connected": (not config.watch.wifi_iface) or
                                           (wifi.code == 0 and wifi.out.startswith("100 ")),
                             "state": wifi.out.strip() if config.watch.wifi_iface else "unmonitored"}}
    if sample["ping"]["loss_pct"] is None:
        sample["ping"]["error"] = (ping.err or ping.out)[-1000:]
    try:
        if remote.code:
            raise ValueError(remote.err or "ssh failed")
        sample["router"] = parse_router_snapshot(remote.out, config.router.all_ifaces)
    except (ValueError, TypeError) as exc:
        sample["router_error"] = str(exc)
    return sample


def observe(config: Config, ssh_runner: Callable = ssh, command_runner: Callable = run) -> dict:
    """One full round: sample, evaluate, persist, and report what changed.

    The subtlety worth defending: when a round produces no issues but the
    previous round had some *and this round failed to collect the telemetry that
    would disprove them*, the issues are carried forward. Missing data must not
    be reported as a recovery.
    """
    root = private_dir(config.watch.root)
    (root / "incidents").mkdir(exist_ok=True)
    old = load_json(root / "link-state.json", {}) or {}
    sample = collect(config, ssh_runner, command_runner)
    issues, streaks = evaluate(sample, old.get("streaks", {}), config, old.get("issues", {}))
    pending = any(streaks.values())
    if not issues and pending and old.get("active"):
        issues = dict(old.get("issues", {}))

    keys = sorted(issues)
    previous = old.get("active", [])
    changed = keys != previous
    last_notice, last_capture = old.get("last_notice", 0), old.get("last_capture", 0)

    if changed:
        append_jsonl(root / "link-events.jsonl",
                     {"time": sample["time"], "issues": issues,
                      "type": "issue_change" if keys else "recovered"})

    router = sample.get("router") or {}
    if router.get("boot_id") and old.get("router_boot") not in (None, router["boot_id"]):
        append_jsonl(root / "link-events.jsonl",
                     {"time": sample["time"], "type": "router_reboot", "boot_id": router["boot_id"]})
    seen = set(old.get("router_events", []))
    for event_text in router.get("events", []):
        if event_text not in seen:
            append_jsonl(root / "link-events.jsonl",
                         {"time": sample["time"], "type": "router_link_event", "raw": event_text})

    sample["issues"] = issues
    append_jsonl(root / f"samples-{dt.date.today().isoformat()}.jsonl", sample)
    write_json(root / "link-latest.json", sample)
    write_json(root / "link-state.json", {
        "active": keys, "issues": issues, "streaks": streaks,
        "last_notice": last_notice, "last_capture": last_capture,
        "router_boot": router.get("boot_id", old.get("router_boot")),
        "router_events": sorted(seen | set(router.get("events", [])))})

    lines = ["last check  " + sample["time"],
             "state       " + ("; ".join(issues.values()) if issues
                               else ("pending confirmation" if pending else "healthy"))]
    for name, link in router.get("links", {}).items():
        lines.append(f"{name}: {link['speed']} Mbps" if link["carrier"] == 1 else f"{name}: no carrier")
    for name, value in router.get("temperatures_c", {}).items():
        lines.append(f"{name}: {value:.1f} °C")
    lines += [f"wi-fi       {'connected' if sample['wifi']['connected'] else 'down'}",
              f"gateway     loss {sample['ping']['loss_pct']}%  avg {sample['ping']['avg_ms']} ms"]
    (root / "link-status.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"sample": sample, "issues": issues, "streaks": streaks,
            "changed": changed, "status": "\n".join(lines)}
