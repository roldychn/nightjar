"""The repair queue: collect incidents, run one agent per case, keep the receipts.

sqlite is the queue, the ledger and the crash journal at once. Three properties
are worth the schema:

* **One job per signal, oldest first.** ``ORDER BY id`` on an epoch-prefixed id
  is a FIFO; ``LIMIT 1`` means only one repair is in flight, so two agents can
  never race on the same service.
* **The model's request is persisted before the action.** ``pending`` is written
  before the router is touched. If the process dies mid-repair, the next run
  replays the recorded request rather than asking the model what it would like
  to do now — which is how you get a second restart of a service that already
  came back.
* **``retry`` is a timestamp, not a counter.** A failed case is parked until a
  future time, so a broken model or an unreachable router costs one retry per
  window instead of spinning the CPU while the network is down.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import time
from collections.abc import Callable
from typing import Any

from .agent import INSTRUCTIONS, Call, ContractError, allowed_tools, classify_outcome
from .config import Config
from .guard import Guard
from .state import load_json, private_dir, write_json
from .webwatch import probe

SCHEMA = """
create table if not exists jobs(
  id text primary key, kind text, report text, retry integer default 0,
  trigger_sample text, agent_state text);
create table if not exists ongoing(k text primary key);
"""


def _iso_now() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


class RepairQueue:
    def __init__(self, config: Config, guard: Guard | None = None,
                 client: Any = None,
                 page_probe: Callable | None = None,
                 dns_probe: Callable | None = None):
        self.config = config
        self.root = private_dir(config.watch.root / "repair")
        self.db_path = self.root / "incidents.sqlite"
        self.guard = guard or Guard(config)
        self.client = client
        self.page_probe = page_probe or (
            lambda: {s.name: probe(s, timeout=config.probe.http_timeout_seconds) for s in config.probe.sites})
        self.dns_probe = dns_probe or self._dns_probe_default

    # ---------------------------------------------------------------- storage
    def open(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path)
        db.executescript(SCHEMA)
        return db

    def enqueue(self, db: sqlite3.Connection, incident_id: str, kind: str, sample: dict | None = None) -> None:
        db.execute("insert or ignore into jobs(id,kind,trigger_sample) values(?,?,?)",
                   (incident_id, kind, json.dumps(sample, ensure_ascii=False) if sample else None))

    def collect(self, db: sqlite3.Connection, now: float | None = None) -> int:
        """Pull new incidents from the router guard and from the local observers.

        Client-side signals (a page that is bad, device accounting that stopped)
        are only enqueued when they are *currently* bad and were not already
        enqueued while bad — otherwise a flapping page would generate a fresh
        investigation every round.
        """
        now = now if now is not None else time.time()
        added = 0
        try:
            for incident_id, kind in self.guard.events():
                before = db.execute("select 1 from jobs where id=?", (incident_id,)).fetchone()
                self.enqueue(db, incident_id, kind)
                if not before:
                    added += 1
        except Exception:
            pass  # a router we cannot reach is itself reported by the link observer

        base = self.config.watch.root
        for filename, field, window in (("web-latest.json", "streaks", 660),
                                        ("link-latest.json", "issues", 100)):
            row = load_json(base / filename)
            if not row:
                continue
            try:
                stamp = dt.datetime.fromisoformat(row["time"]).timestamp()
            except (KeyError, ValueError):
                continue
            if not 0 <= now - stamp < window:
                continue
            for key, value in (row.get(field) or {}).items():
                if field == "streaks":
                    known = {s.name for s in self.config.probe.sites} | {"device_accounting"}
                    if key not in known:
                        continue
                    active = value >= self.config.watch.fail_threshold
                else:
                    if not key.startswith(("wan_", "lan_", "wifi_", "gateway_", "probe_", "router_")):
                        continue
                    active = bool(value)
                if not active:
                    continue
                marker = f"{filename}/{key}"
                if db.execute("select 1 from ongoing where k=?", (marker,)).fetchone():
                    continue
                sample: dict = {"time": row["time"]}
                if field == "streaks":
                    sample["pages"] = {name: {k: v[k] for k in ("status", "http", "ms") if k in v}
                                       for name, v in (row.get("pages") or {}).items()}
                else:
                    sample["gateway_loss_pct"] = (row.get("ping") or {}).get("loss_pct")
                    sample["gateway_avg_ms"] = (row.get("ping") or {}).get("avg_ms")
                self.enqueue(db, f"{int(stamp)}.client.{key}", f"client:{key}", sample)
                db.execute("insert into ongoing values(?)", (marker,))
                added += 1
            live = {f"{filename}/{k}" for k, v in (row.get(field) or {}).items()
                    if (v >= self.config.watch.fail_threshold if field == "streaks" else bool(v))}
            for (marker,) in db.execute("select k from ongoing where k like ?", (filename + "/%",)).fetchall():
                if marker not in live:
                    db.execute("delete from ongoing where k=?", (marker,))
        db.commit()
        return added

    # ------------------------------------------------------------------- dns
    def _dns_probe_default(self) -> dict:
        import subprocess

        results = {}
        for host in self.config.probe.dns_targets:
            try:
                local = subprocess.run(["getent", "ahostsv4", host],
                                       stdout=subprocess.DEVNULL, timeout=5).returncode == 0
            except (OSError, subprocess.SubprocessError):
                return {**results, host: {"status": "probe_incomplete"}}
            from .shell import ssh

            remote = ssh(self.config.router, f"nslookup -timeout=2 -retry=1 -type=A {host} 127.0.0.1 >/dev/null")
            results[host] = {"workstation": local, "router": remote.ok}
        return results

    # ------------------------------------------------------------- tools
    def perform(self, call: Call, incident_id: str, kind: str) -> dict:
        name = call.name
        if name == "inspect_router":
            try:
                facts = self.guard.facts()
            except Exception:
                if kind in self.config.guard.services:
                    raise
                return {"facts": {"router": "unreachable"}, "eligible": None}
            eligible = kind if (kind in self.config.guard.services
                                and facts.get(kind) == "fault"
                                and incident_id in self.guard.active()) else None
            return {"facts": facts, "eligible": eligible}
        if name == "test_dns":
            return {"dns": self.dns_probe()}
        if name == "test_web":
            return {"pages": self.page_probe()}
        if name == "start_service":
            receipt = self.guard.apply(call.arguments["service"], incident_id)
            if receipt == "busy":
                raise RuntimeError("router guard is busy")
            return {"router_receipt": receipt}
        if name == "verify_service":
            service_ok = True
            if kind in self.config.guard.services:
                service_ok = self.guard.facts().get(kind) == "clear"
            return {"service_ok": service_ok, "pages": self.page_probe()}
        raise ValueError(f"unknown tool {name}")

    # -------------------------------------------------------------- process
    def process(self, db: sqlite3.Connection, incident_id: str, kind: str,
                on_needs_review: Callable[[str, dict], None] | None = None) -> dict:
        if self.client is None:
            raise RuntimeError("no model client configured")
        trigger, stored = db.execute(
            "select trigger_sample, agent_state from jobs where id=?", (incident_id,)).fetchone()
        state = json.loads(stored) if stored else {"steps": []}
        incident = {"id": incident_id, "signal": kind,
                    "at_detection": json.loads(trigger) if trigger else None}
        messages = [{"role": "system", "content": INSTRUCTIONS},
                    {"role": "user", "content": json.dumps(incident, ensure_ascii=False)}]
        results: dict = {}

        def save() -> None:
            db.execute("update jobs set agent_state=? where id=?",
                       (json.dumps(state, ensure_ascii=False), incident_id))
            db.commit()

        # Replay the recorded steps: the model sees what it already saw.
        for step in state["steps"]:
            call = Call(**step["call"])
            messages += [{"role": "assistant", "tool_calls": [call.as_assistant_message()]},
                         call.as_tool_message(step["result"])]
            results[call.name] = step["result"]

        while True:
            verify_count = sum(1 for s in state["steps"] if s["call"]["name"] == "verify_service")
            allowed = allowed_tools(results, kind, verify_count)
            if not allowed:
                raise ContractError("no legal tool remains; refusing to continue")
            call = Call(**state["pending"]) if state.get("pending") else None
            if call is None:
                for _attempt in range(3):
                    try:
                        call = self.client.choose(messages, allowed, kind)
                        break
                    except ContractError as exc:
                        messages.append({"role": "user", "content":
                                         f"That request was invalid and was not executed. Choose one of "
                                         f"{', '.join(allowed)} and call it with exactly its parameters; "
                                         f"pass {{}} when it takes none."})
                        state.setdefault("invalid_calls", []).append(str(exc)[:160])
                if call is None:
                    raise ContractError("model produced three invalid requests")
                state["pending"] = call.__dict__
                save()                       # persist before touching the router
            if call.name not in allowed:
                raise ContractError("persisted tool call is no longer legal")
            if call.name == "finish":
                break
            result = self.perform(call, incident_id, kind)
            state["steps"].append({"call": call.__dict__, "result": result, "time": _iso_now()})
            state.pop("pending", None)
            save()
            messages += [{"role": "assistant", "tool_calls": [call.as_assistant_message()]},
                         call.as_tool_message(result)]
            results[call.name] = result

        summary = (call.arguments.get("summary") or "")[:480]
        outcome = classify_outcome(results, kind, {s.name for s in self.config.probe.sites})
        report = {"time": _iso_now(), "incident": incident, "model": self.client.model,
                  "steps": state["steps"], "invalid_calls": state.get("invalid_calls", []),
                  "agent_summary": summary, "result": outcome}
        write_json(self.root / "latest.json", report)
        db.execute("update jobs set report=? where id=?", (json.dumps(report, ensure_ascii=False), incident_id))
        db.commit()
        if outcome == "needs_review" and on_needs_review:
            on_needs_review(incident_id, report)
        return report

    # ------------------------------------------------------------------ run
    def run_once(self, now: float | None = None,
                 on_needs_review: Callable[[str, dict], None] | None = None) -> dict | None:
        now = now if now is not None else time.time()
        with self.open() as db:
            self.collect(db, now)
            job = db.execute(
                "select id, kind from jobs where report is null and retry<=? order by id limit 1",
                (now,)).fetchone()
            if not job:
                return None
            try:
                return self.process(db, job[0], job[1], on_needs_review)
            except (OSError, ValueError, KeyError, IndexError, RuntimeError) as exc:
                db.execute("update jobs set retry=? where id=?", (int(now) + 120, job[0]))
                db.commit()
                return {"id": job[0], "error": f"{type(exc).__name__}: {str(exc)[:200]}"}

    def pending(self) -> list[dict]:
        with self.open() as db:
            rows = db.execute("select id,kind,retry,report from jobs order by id").fetchall()
        return [{"id": i, "kind": k, "retry": r, "report": json.loads(rep) if rep else None}
                for i, k, r, rep in rows]
