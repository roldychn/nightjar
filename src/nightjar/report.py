"""Reporting mode: when the watchman knocks, and how often.

The 打更 discipline. A night watchman who shouts every time the wind moves is
fired within a week, and a watchdog that pushes on every blip gets muted —
which is worse than having no watchdog at all, because you keep the illusion of
coverage. So:

* **Silent when healthy.** Empty output means no message. There is no "all
  systems nominal" push.
* **Edge-triggered.** Alerts fire on the OK→BAD transition (after a debounce)
  and on BAD→OK recovery. A condition that stays bad stays quiet.
* **Debounced.** A condition must survive ``fail_threshold`` consecutive
  failures before it counts, so a single dropped ping never reaches you.
* **Bounded when broken.** A condition that stays down re-announces at most
  once per ``re_alert_hours`` (``STILL DOWN``), never every 30 minutes.
* **Escalation is separate.** Routine states go out as INFO-level digests;
  owner-actionable cases go through the owner path, which re-checks live
  eligibility at send time and drops a message whose fault has healed.
* **Delivery failures back off**, they do not busy-retry, and a message that
  was already delivered is never re-offered.

Every level is prefixed so the difference is visible in a notification
preview: ``ALERT`` needs you, ``INFO`` is news, ``RECOVERED`` is closure.
"""

from __future__ import annotations

import json
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from .config import Config, NotifyConfig, env_values
from .state import append_jsonl, load_json, private_dir, write_json


@dataclass(frozen=True)
class Transition:
    level: str          # ALERT | RECOVERED | STILL DOWN | None
    message: str


def evaluate(state: dict, key: str, healthy: bool, config: Config,
             detail: str = "", now: float | None = None) -> Transition | None:
    """Track a streak for ``key`` and emit only on transitions. Pure.

    Mutates ``state[key]`` in place so the caller persists it once at the end.
    """
    now = now if now is not None else time.time()
    entry = state.setdefault(key, {"fail": 0, "alerted_at": 0, "was_bad": False})
    if healthy:
        message = f"RECOVERED: {key} {detail}".strip() if entry["was_bad"] else None
        entry.update(fail=0, was_bad=False, alerted_at=0)
        return Transition("RECOVERED", message) if message else None
    entry["fail"] += 1
    if entry["fail"] >= config.watch.fail_threshold and not entry["was_bad"]:
        entry["was_bad"], entry["alerted_at"] = True, now
        return Transition("ALERT", f"ALERT: {key} {detail} ({entry['fail']} consecutive failures)".strip())
    if entry["was_bad"] and now - entry["alerted_at"] > config.watch.re_alert_hours * 3600:
        entry["alerted_at"] = now
        return Transition("STILL DOWN", f"STILL DOWN: {key} {detail}".strip())
    return None


def render(alerts: list) -> str:
    """Join live alerts, accepting ``None`` and ``Transition`` objects.

    An empty string means "send nothing" and the caller must honour that: the
    whole silence-when-healthy property rests on not emitting a blank line.
    """
    lines = []
    for alert in alerts:
        if alert is None:
            continue
        lines.append(alert.message if isinstance(alert, Transition) else str(alert))
    return "\n".join(line for line in lines if line)


# ------------------------------------------------------------------ senders
def telegram_sender(config: NotifyConfig) -> tuple[Callable[[str], dict] | None, str]:
    """Build a Telegram sender, or explain why it cannot be built.

    The token is read from the environment (or a dotenv file) and is never put
    in argv or in a log line. The exception handler returns only the exception
    *type*, because urllib's error text embeds the full bot-token URL.
    """
    values = env_values(config)
    token, chat = values.get(config.token_env, ""), values.get(config.chat_env, "")
    if not token or not chat:
        return None, f"{config.token_env}/{config.chat_env} not set"

    def send(message: str) -> dict:
        payload = json.dumps({"chat_id": chat, "text": message[:3900]}).encode()
        request = urllib.request.Request(
            "https://api.telegram.org/bot" + token + "/sendMessage",
            data=payload, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                result = json.load(response)
            if result.get("ok"):
                return {"ok": True, "message_id": result["result"]["message_id"]}
            return {"ok": False, "error": "telegram_rejected", "code": result.get("error_code")}
        except Exception as exc:
            return {"ok": False, "error": type(exc).__name__}

    return send, "ok"


def command_sender(config: NotifyConfig) -> tuple[Callable[[str], dict] | None, str]:
    if not config.command:
        return None, "notify.command is empty"

    def send(message: str) -> dict:
        import subprocess

        try:
            proc = subprocess.run([*config.command, message], capture_output=True,
                                  text=True, timeout=20)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "error": type(exc).__name__}
        return {"ok": proc.returncode == 0, "error": None if proc.returncode == 0 else proc.stderr[-200:]}

    return send, "ok"


def build_sender(config: Config) -> tuple[Callable[[str], dict] | None, str]:
    if config.notify.backend == "telegram":
        return telegram_sender(config.notify)
    if config.notify.backend == "command":
        return command_sender(config.notify)
    return None, "notify.backend is none"


# ------------------------------------------------------------- owner notice
def owner_notice(kind: str, label: str, reason: str, action: str) -> str:
    return (f"[home network needs you] {label}\n"
            f"why:     {reason[:220]}\n"
            f"to do:   {action[:220]}")


class OwnerNotifier:
    """Delivers owner-action cases exactly once, and only while they are real.

    ``live`` is re-evaluated on every run, including a delivery retry: a case
    that healed while it was queued is dropped rather than delivered, and a
    case that is still broken is rebuilt from current evidence. Delivered cases
    are remembered so the same broken WAN port cannot become a daily message.
    """

    def __init__(self, config: Config, sender: Callable[[str], dict],
                 live: Callable[[str, dict], bool], now: Callable[[], float] = time.time):
        self.config = config
        self.sender = sender
        self.live = live
        self.now = now
        self.path = private_dir(config.watch.root) / "owner-state.json"

    def pending_messages(self, owner_actions: dict[str, dict]) -> dict[str, str]:
        out = {}
        for ident, item in owner_actions.items():
            if not self.live(ident, item):
                continue
            out[ident] = owner_notice(item["kind"], item.get("label", item["kind"]),
                                      item["reason"], item["action"])
        return out

    def run(self, owner_actions: dict[str, dict]) -> dict | None:
        now = self.now()
        state = load_json(self.path, {}) or {}
        state["queue"] = []
        state["checked_at"] = int(now)
        sent = state.setdefault("owner_sent", {})
        horizon = self.config.notify.owner_receipt_days * 86400
        for ident in list(sent):
            if ident not in owner_actions and now - sent[ident] > horizon:
                del sent[ident]
        unsent = {k: v for k, v in self.pending_messages(owner_actions).items() if k not in sent}
        state["owner_pending"] = list(unsent)
        if not unsent:
            state.update(failed_attempts=0, next_attempt=0)
            write_json(self.path, state)
            return None
        if now < state.get("next_attempt", 0):
            return None
        group = list(unsent)[: self.config.notify.max_group]
        result = self.sender("\n\n".join(unsent[k] for k in group))
        state["last_delivery"] = {"time": int(now), **result}
        if result.get("ok"):
            sent.update({k: int(now) for k in group})
            state.update(owner_pending=[k for k in unsent if k not in group],
                         failed_attempts=0, next_attempt=0)
        else:
            attempts = min(5, state.get("failed_attempts", 0) + 1)
            state.update(failed_attempts=attempts, next_attempt=now + min(300, 30 * 2 ** (attempts - 1)))
        write_json(self.path, state)
        append_jsonl(self.path.with_name("owner-deliveries.jsonl"), state["last_delivery"])
        return result
