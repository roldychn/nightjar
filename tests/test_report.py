from __future__ import annotations

import json

from conftest import make_config

from nightjar.report import OwnerNotifier, evaluate, owner_notice, render


def cfg(tmp_path, **watch):
    return make_config(tmp_path, **watch)


class TestSilenceWhenHealthy:
    def test_healthy_after_healthy_is_silent(self, tmp_path):
        config = cfg(tmp_path)
        state = {}
        assert evaluate(state, "wan", True, config) is None
        assert render([None, None]) == ""

    def test_one_failure_is_not_an_alert_yet(self, tmp_path):
        # The debounce: one dropped ping must not reach anybody's phone.
        config = cfg(tmp_path)
        state = {}
        assert evaluate(state, "wan", False, config, "0 Mbps") is None
        assert state["wan"]["fail"] == 1

    def test_alert_on_the_second_consecutive_failure(self, tmp_path):
        config = cfg(tmp_path)
        state = {}
        evaluate(state, "wan", False, config, "no carrier")
        first = evaluate(state, "wan", False, config, "no carrier")
        assert first.level == "ALERT" and "2 consecutive failures" in first.message

    def test_a_still_broken_condition_stays_quiet(self, tmp_path):
        config = cfg(tmp_path)
        state = {}
        for _ in range(3):
            evaluate(state, "wan", False, config, "no carrier")
        assert evaluate(state, "wan", False, config, "no carrier") is None

    def test_recovery_is_announced_once(self, tmp_path):
        config = cfg(tmp_path)
        state = {}
        evaluate(state, "wan", False, config)
        evaluate(state, "wan", False, config)
        assert evaluate(state, "wan", True, config).level == "RECOVERED"
        assert evaluate(state, "wan", True, config) is None

    def test_long_outage_re_announces_on_the_still_down_cadence_only(self, tmp_path):
        config = cfg(tmp_path)
        state = {}
        evaluate(state, "wan", False, config, "t0", now=0)
        evaluate(state, "wan", False, config, "t1", now=1)
        assert evaluate(state, "wan", False, config, "later", now=2 * 3600) is None
        again = evaluate(state, "wan", False, config, "much later", now=25 * 3600)
        assert again.level == "STILL DOWN"
        assert evaluate(state, "wan", False, config, "still", now=26 * 3600) is None

    def test_flapping_does_not_re_alert_within_the_same_outage(self, tmp_path):
        # A link that flickers back for one round then dies again should not
        # produce a second ALERT and a RECOVERED that was never true.
        config = cfg(tmp_path)
        state = {}
        evaluate(state, "wan", False, config, now=0)
        evaluate(state, "wan", False, config, now=1)
        recovered = evaluate(state, "wan", True, config, now=2)
        assert recovered.level == "RECOVERED"
        evaluate(state, "wan", False, config, now=3)
        second = evaluate(state, "wan", False, config, now=4)
        assert second.level == "ALERT"


class TestRender:
    def test_blank_lines_are_never_emitted(self, tmp_path):
        assert render(["ALERT: x", None, ""]) == "ALERT: x"

    def test_transition_objects_are_unwrapped(self, tmp_path):
        config = cfg(tmp_path)
        state = {}
        evaluate(state, "wan", False, config)
        alerts = [evaluate(state, "wan", False, config)]
        assert render(alerts).startswith("ALERT: wan")


class TestOwnerNotifier:
    def _actions(self):
        return {"1700000000.abc.wan": {"kind": "physical", "label": "WAN",
                                       "reason": "no carrier", "action": "check the cable"}}

    def test_delivers_once_and_never_re_offers(self, tmp_path):
        config = cfg(tmp_path)
        sent = []
        notifier = OwnerNotifier(config, lambda m: (sent.append(m), {"ok": True, "message_id": 1})[1],
                                 live=lambda i, item: True, now=lambda: 1000.0)
        assert notifier.run(self._actions())["ok"]
        assert len(sent) == 1
        assert notifier.run(self._actions()) is None      # already delivered
        assert notifier.run(self._actions()) is None

    def test_a_case_that_healed_while_queued_is_dropped_not_delivered(self, tmp_path):
        # The whole point of re-checking live eligibility at send time.
        config = cfg(tmp_path)
        sent = []
        notifier = OwnerNotifier(config, lambda m: (sent.append(m), {"ok": True})[1],
                                 live=lambda i, item: False, now=lambda: 1000.0)
        assert notifier.run(self._actions()) is None
        assert sent == []

    def test_delivery_failure_backs_off_instead_of_busy_retrying(self, tmp_path):
        config = cfg(tmp_path)
        calls = []
        clock = {"t": 1000.0}
        notifier = OwnerNotifier(config, lambda m: (calls.append(m), {"ok": False, "error": "x"})[1],
                                 live=lambda i, item: True, now=lambda: clock["t"])
        notifier.run(self._actions())
        notifier.run(self._actions())
        assert len(calls) == 1                     # parked until next_attempt
        clock["t"] += 400
        notifier.run(self._actions())
        assert len(calls) == 2

    def test_group_limit(self, tmp_path):
        config = cfg(tmp_path)
        sent = []
        actions = {f"{1700000000 + i}.a.wan": {"kind": "physical", "label": "WAN",
                                               "reason": "r", "action": "a"} for i in range(5)}
        notifier = OwnerNotifier(config, lambda m: (sent.append(m), {"ok": True})[1],
                                 live=lambda i, item: True, now=lambda: 1000.0)
        notifier.run(actions)
        assert sent[0].count("[home network needs you]") == config.notify.max_group

    def test_state_is_written_and_readable(self, tmp_path):
        config = cfg(tmp_path)
        notifier = OwnerNotifier(config, lambda m: {"ok": True, "message_id": 7},
                                 live=lambda i, item: True, now=lambda: 1000.0)
        notifier.run(self._actions())
        state = json.loads((config.watch.root / "owner-state.json").read_text())
        assert state["owner_sent"] and state["last_delivery"]["message_id"] == 7

    def test_notice_format_carries_why_and_what_to_do(self):
        text = owner_notice("approval", "dnsmasq", "restart failed twice", "approve manual maintenance")
        assert "why:" in text and "to do:" in text and "approve manual maintenance" in text
