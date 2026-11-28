from __future__ import annotations

from conftest import make_config

from nightjar.config import EgressConfig
from nightjar.egress import Egress, decide_egress


class TestSplitDiagnosis:
    def test_healthy_throughput_needs_no_action(self):
        d = decide_egress(80.0, "204", "node-a", "node-self", 20.0)
        assert d.action == "none"

    def test_dead_path_plus_healthy_control_path_switches(self):
        # The control probe uses a different proxy group: that is what turns
        # "slow" into "this node is dead".
        d = decide_egress(0.0, "204", "node-a", "node-self", 20.0)
        assert d.action == "switch" and d.to_node == "node-self"

    def test_when_both_paths_are_dead_switching_would_only_hide_the_fault(self):
        d = decide_egress(0.0, "000", "node-a", "node-self", 20.0)
        assert d.action == "report" and "not a single-node fault" in d.reason

    def test_already_on_the_fallback_is_not_switched_onto_itself(self):
        d = decide_egress(0.0, "204", "node-self", "node-self", 20.0)
        assert d.action == "report" and "already on the fallback" in d.reason

    def test_an_unconfigured_fallback_never_switches_to_nothing(self):
        d = decide_egress(0.0, "204", "node-a", "", 20.0)
        assert d.action == "report"

    def test_a_403_control_probe_counts_as_reachable_egress(self):
        # The point of the control probe is that TCP+TLS reached a server.
        d = decide_egress(0.0, "403", "node-a", "node-self", 20.0)
        assert d.action == "switch"


class TestEgressHealing:
    def _egress(self, tmp_path, speeds, code, node="node-a", calls=None):
        """speeds is consumed one reading per probe, so a switch can 'help'."""

        from dataclasses import replace


        config = replace(make_config(tmp_path), egress=EgressConfig(
            enabled=True, controller="http://127.0.0.1:1", group="manual",
            fallback_node="node-self", throughput_url="https://x/__down",
            control_url="https://g/generate_204", min_mbps=20.0))
        seen = calls if calls is not None else []
        readings = list(speeds)

        class Fake(Egress):
            def _request(self, path, payload=None, timeout=8):
                seen.append((path, payload))
                return {"now": "node-self" if any(p for _, p in seen) else node}

        egress = Fake(config, secret_provider=lambda: "s",
                      speed=lambda url, t: readings.pop(0) if readings else 0.0,
                      code=lambda url: code, settle_seconds=0.0)
        return egress

    def test_disabled_egress_is_inert(self, tmp_path):
        assert Egress(make_config(tmp_path)).check_and_heal({}) is None

    def test_probe_only_runs_every_n_rounds(self, tmp_path):
        egress = self._egress(tmp_path, [0.0, 0.0, 0.0, 60.0], "204")
        state = {}
        for _ in range(3):
            assert egress.check_and_heal(state) is None      # counter tick, no probe
        assert egress.check_and_heal(state) is not None

    def test_a_successful_switch_is_reported_as_info_not_an_alert(self, tmp_path):
        egress = self._egress(tmp_path, [0.0, 60.0], "204")
        message = egress.check_and_heal({"_egress_runs": 3})
        assert message.startswith("INFO:") and "nothing to do" in message

    def test_a_switch_that_did_not_help_is_an_alert_with_an_action(self, tmp_path):
        egress = self._egress(tmp_path, [0.0, 0.0], "204")
        message = egress.check_and_heal({"_egress_runs": 3})
        assert message.startswith("ALERT:") and "check the uplink" in message

    def test_the_switch_uses_the_configured_node_and_group(self, tmp_path):
        calls = []
        egress = self._egress(tmp_path, [0.0, 60.0], "204", calls=calls)
        egress.check_and_heal({"_egress_runs": 3})
        assert ("/proxies/manual", {"name": "node-self"}) in calls

    def test_a_persistent_report_only_alerts_once_per_window(self, tmp_path):
        egress = self._egress(tmp_path, [0.0] * 8, "000")
        start = 1_800_000_000.0
        state = {"_egress_runs": 3}
        assert egress.check_and_heal(state, now=start) is None      # too young to shout
        state["_egress_runs"] = 3
        assert egress.check_and_heal(state, now=start + 4 * 3600)   # >3h: alert once
        state["_egress_runs"] = 3
        assert egress.check_and_heal(state, now=start + 5 * 3600) is None   # then hush
