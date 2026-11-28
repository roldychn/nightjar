"""The web observer: does the network actually still deliver the internet?

Link state cannot answer this. A router can have every port at full speed, zero
packet loss, and a dead egress node — which is exactly what "the network is
slow tonight" usually turns out to be. So this layer fetches real pages and
checks their *content*.

The classification matters more than the fetch. Four distinct failures look
identical to a naive probe:

    ok                 title and body markers both present
    challenge          an interstitial (Cloudflare ``cf-mitigated``, "Just a moment…")
    http_error         a real HTTP error status
    unexpected_content redirected to another host, or a 200 that is not the page
    network_error      nothing came back at all

Collapsing those into "down" loses the diagnosis. A ``challenge`` is upstream
bot-walling, not your network; ``unexpected_content`` on every site at once is
a captive portal; ``network_error`` on one site only is that site's problem.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import re
import time
from collections.abc import Callable

from .config import Config, Site
from .shell import http_get
from .state import append_jsonl, load_json, private_dir, write_json

TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def classify(status: int, final_url: str, body: str, headers: dict, site: Site) -> dict:
    """Turn one fetch into a labelled observation. Pure function: no I/O, testable."""
    from urllib.parse import urlsplit

    match = TITLE_RE.search(body or "")
    title = " ".join(match[1].split()) if match else ""
    row: dict = {"status": "network_error", "http": status, "title": title[:140]}
    lowered = {k.lower(): v for k, v in (headers or {}).items()}
    if lowered.get("cf-mitigated") == "challenge" or title == "Just a moment...":
        row["status"] = "challenge"
    elif status != 200:
        row["status"] = "http_error"
    elif urlsplit(final_url).hostname != urlsplit(site.url).hostname:
        row["status"] = "unexpected_content"
        row["redirected_to"] = final_url[:160]
    elif site.title_marker not in title or site.body_marker not in body:
        row["status"] = "unexpected_content"
    else:
        row["status"] = "ok"
    return row


def probe(site: Site, fetcher: Callable = http_get, timeout: float = 7) -> dict:
    start = time.monotonic()
    try:
        status, final_url, body, headers = fetcher(site.url, timeout)
    except Exception as exc:                     # a probe never propagates: it reports
        return {"status": "network_error", "error": f"{type(exc).__name__}: {exc}"[:180],
                "ms": round((time.monotonic() - start) * 1000)}
    row = classify(status, final_url, body, headers, site)
    row["ms"] = round((time.monotonic() - start) * 1000)
    return row


def device_totals(config: Config, ssh_runner: Callable) -> dict:
    """Per-device byte counters from the router, labelled with DHCP names.

    "Who is eating the bandwidth" is the question the owner actually asks, and
    nlbwmon answers it per MAC. The router boot id rides along because counters
    reset by a reboot would otherwise show up as a huge or negative delta; the
    caller only diffs two readings that share a boot id.
    """
    import json

    command = ("cat /proc/sys/kernel/random/boot_id; nlbw -c json -g mac || exit 1\n"
               "echo; awk '{print $2, $3, $4}' /tmp/dhcp.leases")
    result = ssh_runner(config.router, command, 10)
    if not result.ok:
        return {"error": (result.err or result.out)[:160]}
    lines = result.out.splitlines()
    if len(lines) < 2:
        return {"error": "empty accounting payload"}
    boot, payload, *leases = lines
    names = {}
    for line in leases:
        fields = line.split()
        if len(fields) == 3:
            mac, ip, host = fields
            names[mac.lower()] = ip if host == "*" else f"{host} ({ip})"
    try:
        table = json.loads(payload)
        devices = {}
        for values in table["data"]:
            row = dict(zip(table["columns"], values))
            mac = row["mac"]
            devices[mac] = dict(name=names.get(mac.lower(), mac),
                                down=row["rx_bytes"], up=row["tx_bytes"])
    except (ValueError, KeyError, TypeError) as exc:
        return {"error": f"accounting parse: {type(exc).__name__}"[:160]}
    return {"boot": boot.strip(), "devices": devices}


def interval_delta(old_usage: dict, new_usage: dict, old_time: str, new_time: str) -> dict:
    """Diff two counter snapshots. Returns {} when the comparison is not meaningful.

    Refuses across a router reboot: the counters restart from zero, and the
    naive difference would accuse whoever was downloading at the moment of
    rebooting of downloading nothing at all.
    """
    if not new_usage.get("devices") or not old_usage.get("devices"):
        return {}
    if old_usage.get("boot") and old_usage.get("boot") != new_usage.get("boot"):
        return {}
    if old_time[:7] != new_time[:7]:
        return {}
    rows = []
    for mac, current in new_usage["devices"].items():
        last = old_usage["devices"].get(mac, {"up": 0, "down": 0})
        up, down = current["up"] - last["up"], current["down"] - last["down"]
        if min(up, down) >= 0 and up + down:
            rows.append({"name": current["name"], "mac": mac, "up": up, "down": down})
    rows.sort(key=lambda r: r["up"] + r["down"], reverse=True)
    return {"devices_by_usage": rows} if rows else {}


def observe(config: Config, fetcher: Callable = http_get, ssh_runner: Callable | None = None,
            device_source: Callable | None = None) -> dict:
    """One web round: probe every site in parallel, sample device traffic, roll streaks."""
    from .shell import ssh as default_ssh

    ssh_runner = ssh_runner or default_ssh
    root = private_dir(config.watch.root)
    now = dt.datetime.now().astimezone()
    old = load_json(root / "web-latest.json", {}) or {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        devices = pool.submit(device_source or device_totals, config, ssh_runner)
        pages = dict(zip([s.name for s in config.probe.sites],
                         pool.map(lambda s: probe(s, fetcher, config.probe.http_timeout_seconds),
                                  config.probe.sites)))
    try:
        usage = devices.result()
    except Exception as exc:
        usage = {"error": f"{type(exc).__name__}"[:160]}

    row: dict = {"time": now.isoformat(timespec="seconds"), "pages": pages, "usage": usage}
    link = load_json(root / "link-latest.json", {}) or {}
    if link:
        row["gateway"] = {"time": link.get("time"), **(link.get("ping") or {})}

    delta = interval_delta(old.get("usage", {}), usage, old.get("time", ""), row["time"])
    if delta:
        row["interval_start"] = old["time"]
        row["devices_by_usage"] = delta["devices_by_usage"]

    # A gap longer than 15 minutes means nobody was watching: stale streaks would
    # either re-alert on an old fault or hide a new one, so they are dropped.
    old_streaks = old.get("streaks", {})
    if old.get("time"):
        try:
            gap = (now - dt.datetime.fromisoformat(old["time"])).total_seconds()
            if gap > 900:
                old_streaks = {}
        except ValueError:
            old_streaks = {}
    conditions = {name: page["status"] not in ("ok", "challenge") for name, page in pages.items()}
    conditions["device_accounting"] = "error" in usage
    row["streaks"] = {k: old_streaks.get(k, 0) + 1 if bad else 0 for k, bad in conditions.items()}

    lines = ["web check " + row["time"]]
    lines += [f"{name}  {p['status']}  HTTP {p.get('http', '-')}  {p.get('ms', '-')} ms"
              for name, p in pages.items()]
    if "devices_by_usage" in row:
        lines.append("device traffic since " + row["interval_start"])
        for device in row["devices_by_usage"][:6]:
            lines.append(f"{device['name']}  up {device['up'] / 1048576:.2f} MiB  "
                         f"down {device['down'] / 1048576:.2f} MiB")
    else:
        lines.append("device traffic unavailable" if "error" in usage else "device traffic baseline established")

    write_json(root / "web-latest.json", row)
    (root / "web-status.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    append_jsonl(root / f"web-{now.date().isoformat()}.jsonl", row, rotate_bytes=8 * 1024 * 1024)

    new_bad = [k for k, n in row["streaks"].items() if n == config.watch.fail_threshold]
    recovered = [k for k, n in row["streaks"].items() if not n and old_streaks.get(k, 0) >= config.watch.fail_threshold]
    return {"row": row, "status": "\n".join(lines), "new_bad": new_bad, "recovered": recovered}
