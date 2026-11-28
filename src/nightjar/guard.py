"""Client for the router-side guard.

The rule this module exists to enforce: **the model never names a command.**

It may only ask to start one service, and only the service its own incident is
about. Everything that decides *whether* that is allowed lives in
``router/nightjar-guard``, running as root on the router:

    facts    what the guard currently believes is broken
    active   the incident ids the guard considers open
    apply    start a service, subject to id match, staleness, persistent-store
             requirement, an exclusive lock against the router's own watchdog,
             a re-check of the fault, and a cooldown

So a prompt-injected or hallucinating model cannot run arbitrary commands,
cannot restart a service that is fine, cannot restart the same service twice in
fifteen minutes, and cannot act on an incident the router no longer considers
open. The workstation side is untrusted input; the guard is the trust boundary.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass

from .config import Config
from .shell import Result, ssh

GUARD = "/usr/bin/nightjar-guard"
ID_RE = re.compile(r"[0-9]{10}\.[a-z0-9-]{8,64}\.[a-z0-9_.-]{1,64}")


@dataclass(frozen=True)
class Guard:
    config: Config
    ssh_runner: Callable = ssh
    path: str = GUARD

    def _call(self, *args: str, timeout: float = 16) -> Result:
        remote = " ".join([shlex.quote(self.path)] + [shlex.quote(a) for a in args])
        return self.ssh_runner(self.config.router, remote, timeout)

    def events(self) -> list[tuple[str, str]]:
        """Open ``(incident_id, signal)`` pairs the guard has published."""
        result = self._call("events")
        found = []
        for line in result.out.splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[1] in self.config.guard.signals \
                    and ID_RE.fullmatch(fields[0]):
                found.append((fields[0], fields[1]))
        return found

    def facts(self) -> dict[str, str]:
        """``{signal: fault|clear}`` as the guard sees it right now."""
        result = self._call("facts")
        facts = {}
        for line in result.out.splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[1] in ("fault", "clear"):
                facts[fields[0]] = fields[1]
        return facts

    def active(self) -> list[str]:
        return [line for line in self._call("active").out.splitlines() if ID_RE.fullmatch(line)]

    def eligible(self, incident_id: str, kind: str) -> bool:
        """Ask the guard, not the model, whether this incident may be repaired.

        Three independent conditions, all of which have to hold: the service is
        a restartable one, the guard's own health check says it is down *now*,
        and this incident id is still on the guard's open list.
        """
        if kind not in self.config.guard.services:
            return False
        if self.facts().get(kind) != "fault":
            return False
        return incident_id in self.active()

    def apply(self, kind: str, incident_id: str) -> str:
        """Ask the guard to start ``kind`` for ``incident_id``.

        Returns the guard's receipt word: ``started``, ``start_failed``,
        ``stale``, ``already_recovered``, ``cooldown``, ``busy``,
        ``no_persistent_guard`` or ``unreachable``. Every one of those is a
        *legitimate* answer — the guard is allowed to refuse, and a refusal is
        evidence, not an error.
        """
        if kind not in self.config.guard.services:
            raise ValueError(f"service {kind!r} is not restartable by policy")
        if not ID_RE.fullmatch(incident_id) or not incident_id.endswith("." + kind):
            raise ValueError("incident id does not belong to this signal")
        result = self._call("apply", kind, incident_id)
        if result.code == 2:
            raise ValueError("guard rejected the request (usage error)")
        receipt = result.out.strip().splitlines()[-1] if result.out.strip() else "unreachable"
        return receipt if receipt in RECEIPTS else "unreachable"


RECEIPTS = {"started", "start_failed", "stale", "already_recovered", "cooldown", "busy",
            "no_persistent_guard", "unreachable"}
