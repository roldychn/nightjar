"""Optional egress self-heal for OpenClash/mihomo users.

The incident that motivated this: one airport node dies quietly. Its TCP
connections neither reset nor time out — they just stop. Throughput across that
node's routes falls to zero while everything routed through the self-hosted
group keeps working, so DNS resolves, the usual 204 probe answers, and the
household experiences "the internet is very slow tonight" with no error
anywhere in the logs.

The split diagnosis is the useful part. If the throughput path is dead but a
control path that uses a *different* proxy group is healthy, then the fault is
the node on the dead path, not the WAN. In that case switching the stuck
selector is correct, verifiable, and needs no human. If both paths are dead it
is not a node problem, and switching would only hide the real fault — so
nightjar does not switch, and says why instead.

This module is opt-in: ``[egress] enabled = true``. Without it nightjar observes
and reports only. The controller secret is read from the environment, group and
node names come from config, and the only API verbs used are
``GET /proxies/<group>`` and ``PUT /proxies/<group>`` with a name taken from
config — never from the model.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from .config import Config
from .shell import curl_code, download_speed


@dataclass(frozen=True)
class EgressDecision:
    action: str            # "switch" | "report" | "none"
    reason: str
    from_node: str = ""
    to_node: str = ""
    before_mbps: float = -1.0
    after_mbps: float = -1.0


def control_path_healthy(code: str) -> bool:
    """Did the control path get an HTTP answer at all?

    Any status except ``000`` means TCP, TLS and HTTP all completed, which is
    the only thing this test needs. A 403 from the control probe still proves
    the egress node can carry a connection; requiring 2xx/3xx would call a
    healthy path dead and suppress the one action that would fix the user.
    """
    return bool(code) and code != "000"


def decide_egress(mbps: float, control_code: str, current_node: str,
                  fallback_node: str, min_mbps: float) -> EgressDecision:
    """Pure decision: switch only when the dead path and the healthy path differ.

    ``control_code`` is the HTTP code of a probe that uses a *different* proxy
    group from the throughput probe. That difference is what makes the
    conclusion mean "this node" rather than "the network".
    """
    if mbps >= min_mbps:
        return EgressDecision("none", "throughput within bounds", current_node, before_mbps=mbps)
    if not control_path_healthy(control_code):
        return EgressDecision("report",
                              "both probe paths are down, so this is not a single-node fault "
                              "and switching would hide it", current_node, before_mbps=mbps)
    if not fallback_node or current_node == fallback_node:
        return EgressDecision("report", "already on the fallback node and still slow",
                              current_node, before_mbps=mbps)
    return EgressDecision("switch",
                          "the control path is healthy, so the stuck node is the suspect",
                          current_node, fallback_node, before_mbps=mbps)


class Egress:
    def __init__(self, config: Config,
                 secret_provider: Callable[[], str] | None = None,
                 speed: Callable[[str, float], float] = download_speed,
                 code: Callable[[str], str] = curl_code,
                 settle_seconds: float = 3.0):
        self.config = config
        self.controller = config.egress.controller.rstrip("/")
        self._secret = secret_provider or (lambda: os.environ.get(config.egress.secret_env, ""))
        self.speed, self.code = speed, code
        self.settle_seconds = settle_seconds      # 0 in tests; a real switch needs a moment

    def _request(self, path: str, payload: dict | None = None, timeout: float = 8) -> dict:
        request = urllib.request.Request(
            self.controller + path,
            data=json.dumps(payload).encode() if payload else None,
            headers={"Authorization": f"Bearer {self._secret()}",
                     "Content-Type": "application/json"},
            method="PUT" if payload else "GET")
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
            return json.loads(body) if body.strip() else {}

    def node(self, group: str) -> str:
        try:
            return self._request("/proxies/" + urllib.parse.quote(group, safe="")).get("now", "")
        except Exception:
            return ""

    def check_and_heal(self, state: dict, now: float | None = None) -> str | None:
        """Measure throughput, split-diagnose, switch once if the evidence says so.

        Returns an alert line, or None. The counter lives in ``state`` so the
        probe runs every N rounds rather than every round — a speed test on
        every 30-minute tick is itself a bandwidth consumer.
        """
        cfg = self.config.egress
        if not cfg.enabled or not cfg.throughput_url:
            return None
        now = now if now is not None else time.time()
        runs = state.get("_egress_runs", 0) + 1
        state["_egress_runs"] = runs
        if runs % max(1, self.config.probe.throughput_every_rounds):
            return None
        mbps = self.speed(cfg.throughput_url, 25)
        control = self.code(cfg.control_url) if cfg.control_url else "000"
        decision = decide_egress(mbps, control, self.node(cfg.group), cfg.fallback_node, cfg.min_mbps)
        if decision.action == "none":
            state["egress_stuck_since"] = None
            return None
        if decision.action == "report":
            since = state.get("egress_stuck_since") or now
            state["egress_stuck_since"] = since
            if now - since > 3 * 3600 and now - state.get("egress_alerted_at", 0) > 12 * 3600:
                state["egress_alerted_at"] = now
                return (f"ALERT: throughput {decision.before_mbps:.0f} Mbps and {decision.reason} "
                        f"(node {decision.from_node or 'unknown'})")
            return None
        try:
            self._request("/proxies/" + urllib.parse.quote(cfg.group, safe=""), {"name": decision.to_node})
        except Exception as exc:
            return f"ALERT: throughput {mbps:.0f} Mbps but the switch failed ({type(exc).__name__})"
        time.sleep(self.settle_seconds)                             # let the new path settle
        selected = self.node(cfg.group)
        if selected != decision.to_node:
            return (f"ALERT: controller did not confirm fallback {decision.to_node} "
                    f"(selected {selected or 'unknown'}); recovery is unverified")
        after = self.speed(cfg.throughput_url, 25)
        if after >= cfg.min_mbps:
            state["egress_stuck_since"] = None
            return (f"INFO: throughput was {decision.before_mbps:.0f} Mbps through "
                    f"{decision.from_node}; the control path was healthy so that node was the "
                    f"suspect, switched to {decision.to_node}, now {after:.0f} Mbps (nothing to do)")
        return (f"ALERT: throughput is still {after:.0f} Mbps after switching to the fallback node, "
                f"so this is not a single-node fault; check the uplink and the provider")
