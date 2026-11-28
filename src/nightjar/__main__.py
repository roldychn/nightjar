"""Command line entry point.

The contract that makes this schedulable: ``nightjar watch`` prints **nothing**
when everything is fine. Anything it prints is a message worth reading, so a
cron line can be as dumb as ``[ -n "$out" ] && send "$out"`` — and the Hermes
cron integration can treat empty stdout as "no push". A watchdog that needs a
flag to be quiet will eventually be run with the wrong flag.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time

from . import __version__
from .agent import ModelClient
from .config import Config, ConfigError, load
from .egress import Egress
from .escalate import EscalationQueue, Investigator
from .guard import Guard
from .linkwatch import observe as observe_link
from .repair import RepairQueue
from .report import OwnerNotifier, build_sender, evaluate, render
from .state import load_json, private_dir, write_json
from .webwatch import observe as observe_web


def _epoch_of(iso: str | None) -> float:
    import datetime as dt

    try:
        return dt.datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError):
        return 0.0


def _config(args: argparse.Namespace) -> Config:
    return load(args.config)


def cmd_watch(args: argparse.Namespace) -> int:
    """One round of observation. Empty stdout means nothing to report."""
    config = _config(args)
    root = private_dir(config.watch.root)
    state = load_json(root / "report-state.json", {}) or {}
    alerts: list[str | None] = []

    link = observe_link(config)
    web = observe_web(config)
    for key, message in link["issues"].items():
        alerts.append(evaluate(state, f"link/{key}", False, config, message))
    for key, count in link["streaks"].items():
        if not count:
            alerts.append(evaluate(state, f"link/{key}", True, config))
    for name, count in (web["row"].get("streaks") or {}).items():
        page = (web["row"].get("pages") or {}).get(name) or {}
        detail = f"{page.get('status', '')} HTTP {page.get('http', '-')}" if page else ""
        if count >= config.watch.fail_threshold:
            alerts.append(evaluate(state, f"web/{name}", False, config, detail))
        elif not count:
            alerts.append(evaluate(state, f"web/{name}", True, config))

    egress_state = state.setdefault("egress", {})
    alerts.append(Egress(config).check_and_heal(egress_state))

    text = render(alerts)
    write_json(root / "report-state.json", state)
    if text:
        print(text)
    return 0


def cmd_repair(args: argparse.Namespace) -> int:
    config = _config(args)
    client = None
    if config.model.model:
        client = ModelClient(config.model.endpoint, config.model.model, config.model.api_key,
                             timeout=config.model.timeout_seconds, thinking=config.model.thinking,
                             allow_remote=config.model.allow_remote)
    queue = RepairQueue(config, guard=Guard(config), client=client)
    result = queue.run_once()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result:
        print(result.get("result") or result.get("error") or "done")
    return 0


def cmd_escalate(args: argparse.Namespace) -> int:
    config = _config(args)
    if not config.escalation.enabled:
        print("escalation is disabled ([escalation] enabled = false)")
        return 0
    repair_db = sqlite3.connect(config.watch.root / "repair" / "incidents.sqlite")
    queue = EscalationQueue(config, Investigator(config))
    queued = queue.queue(queue.open(), repair_db)
    result = queue.run_once()
    print(json.dumps({"queued": queued, "receipt": (result or {}).get("hermes", result)},
                     ensure_ascii=False, indent=2))
    return 0


def cmd_notify(args: argparse.Namespace) -> int:
    """Deliver owner-action cases. Silent unless something is genuinely owed by the owner."""
    config = _config(args)
    sender, why = build_sender(config)
    if sender is None:
        print(f"notify disabled: {why}", file=sys.stderr)
        return 2
    queue = EscalationQueue(config, Investigator(config))
    actions = queue.owner_actions()
    live_state = load_json(config.watch.root / "link-latest.json", {}) or {}

    def live(ident: str, item: dict) -> bool:
        """Re-check at send time: a fault that healed while queued is dropped."""
        try:
            stamp = float(ident.split(".")[0])
        except (ValueError, IndexError):
            return False
        if not 0 <= time.time() - stamp <= 6 * 3600:
            return False
        sample_age = time.time() - _epoch_of(live_state.get("time"))
        if item["kind"] == "physical":
            if sample_age > 900:
                return False                       # a stale reading is not proof of a dead port
            links = ((live_state.get("router") or {}).get("links") or {})
            return (links.get(config.router.wan_iface) or {}).get("carrier") == 0
        if item["kind"] == "provider":
            return sample_age <= 900 and bool(live_state.get("issues"))
        return True

    notifier = OwnerNotifier(config, sender, live)
    result = notifier.run(actions)
    if result:
        print(json.dumps(result, ensure_ascii=False))
    return 0 if not result or result.get("ok") else 1


def cmd_status(args: argparse.Namespace) -> int:
    config = _config(args)
    root = config.watch.root
    for name, filename in (("link", "link-status.txt"), ("web", "web-status.txt")):
        path = root / filename
        print(f"--- {name} ---")
        print(path.read_text(encoding="utf-8") if path.exists() else "not sampled yet")
    queue = RepairQueue(config, guard=Guard(config))
    try:
        jobs = queue.pending()
    except Exception as exc:                                 # no queue yet is normal
        print(f"repair queue: {type(exc).__name__}")
        jobs = []
    print(f"--- repair ({len(jobs)} cases) ---")
    for job in jobs[-10:]:
        report = job["report"] or {}
        print(f"{job['id']}  {job['kind']}  {report.get('result', 'pending')}")
    escalations = EscalationQueue(config, Investigator(config)).owner_actions()
    print(f"--- owner actions outstanding: {len(escalations)} ---")
    for ident, item in escalations.items():
        print(f"{ident}  [{item['kind']}]  {item['action'][:80]}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Config and wiring checks that do not require a reachable network."""
    config = _config(args)
    problems = []
    print(f"config        {config.source_path}")
    print(f"router        {config.router.ssh_target}  wan={config.router.wan_iface} "
          f"lan={','.join(config.router.lan_ifaces)}")
    print(f"guard         services={','.join(config.guard.services)} "
          f"signals={','.join(config.guard.signals)}")
    print(f"probe         {len(config.probe.sites)} site(s), "
          f"{len(config.probe.dns_targets)} dns target(s)")
    print(f"model         {config.model.endpoint} / {config.model.model or '(unset)'}")
    if not config.model.model:
        problems.append("no [model] model: the repair agent will not run")
    sender, why = build_sender(config)
    print(f"notify        {config.notify.backend} ({'ready' if sender else why})")
    print(f"escalation    {config.escalation.backend} "
          f"({'on' if config.escalation.enabled else 'off'})")
    guard = Guard(config)
    try:
        facts = guard.facts()
        print(f"router facts  {json.dumps(facts)}")
        if not facts:
            problems.append("guard returned no facts: is router/nightjar-guard installed?")
    except Exception as exc:
        problems.append(f"cannot reach the router guard: {type(exc).__name__}")
        print("router facts  unreachable")
    for problem in problems:
        print(f"WARNING       {problem}")
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nightjar", description=__doc__)
    parser.add_argument("--config", default="~/.config/nightjar/config.toml")
    parser.add_argument("--version", action="version", version=f"nightjar {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, func, help_text in (
        ("watch", cmd_watch, "one observation round; prints only what needs reading"),
        ("repair", cmd_repair, "run one repair case from the queue"),
        ("escalate", cmd_escalate, "run the second-line investigator"),
        ("notify", cmd_notify, "deliver owner-action cases"),
        ("status", cmd_status, "print the last observations and open cases"),
        ("doctor", cmd_doctor, "check config and wiring"),
    ):
        target = sub.add_parser(name, help=help_text, description=help_text)
        target.add_argument("--json", action="store_true", help="machine-readable output")
        target.set_defaults(func=func)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
