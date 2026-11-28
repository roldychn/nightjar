from __future__ import annotations

import pytest
from conftest import make_config

from nightjar.guard import Guard
from nightjar.shell import Result


def runner(responses: dict):
    """A stand-in ssh transport: returns a canned Result per remote command."""
    def run(router, command, timeout=12):
        for needle, payload in responses.items():
            if needle in command:
                return Result(0, payload, "") if not payload.startswith("!") else Result(1, "", payload[1:])
        return Result(0, "", "")
    return run


BOOT = "7301ec46-ef90-421c-970b-0ed6d7a1b513"
INCIDENT = f"1795841640.{BOOT}.dnsmasq"


class TestParsing:
    def test_events_are_filtered_to_known_signals_and_valid_ids(self, tmp_path):
        config = make_config(tmp_path)
        text = (f"{INCIDENT}\tdnsmasq\n"
                f"garbage line\n"
                f"1.two.wan\twan\n"                       # malformed id
                f"1795841640.{BOOT}.telemetry\ttelemetry\n")  # unknown signal
        guard = Guard(config, ssh_runner=runner({"events": text}))
        assert guard.events() == [(INCIDENT, "dnsmasq")]

    def test_facts_only_accept_fault_or_clear(self, tmp_path):
        guard = Guard(make_config(tmp_path),
                      ssh_runner=runner({"facts": "dnsmasq fault\nwan clear\nweird maybe\n"}))
        assert guard.facts() == {"dnsmasq": "fault", "wan": "clear"}

    def test_an_unreachable_router_yields_no_facts_rather_than_fabricated_ones(self, tmp_path):
        guard = Guard(make_config(tmp_path), ssh_runner=lambda r, c, t=12: Result(255, "", "ssh: failed"))
        assert guard.facts() == {}


class TestEligibility:
    def _guard(self, tmp_path, facts, active):
        config = make_config(tmp_path)
        return Guard(config, ssh_runner=runner({"facts": facts, "active": active}))

    def test_eligible_only_when_service_is_down_and_the_incident_is_open(self, tmp_path):
        guard = self._guard(tmp_path, "dnsmasq fault\nwan clear", INCIDENT)
        assert guard.eligible(INCIDENT, "dnsmasq")

    def test_not_eligible_when_the_guard_says_the_service_is_healthy(self, tmp_path):
        guard = self._guard(tmp_path, "dnsmasq clear", INCIDENT)
        assert not guard.eligible(INCIDENT, "dnsmasq")

    def test_not_eligible_when_the_incident_is_no_longer_open(self, tmp_path):
        guard = self._guard(tmp_path, "dnsmasq fault", "")
        assert not guard.eligible(INCIDENT, "dnsmasq")

    def test_a_service_outside_the_policy_is_never_eligible(self, tmp_path):
        guard = self._guard(tmp_path, "dropbear fault", INCIDENT)
        assert not guard.eligible(INCIDENT, "dropbear")


class TestApply:
    def test_the_guard_word_is_passed_through(self, tmp_path):
        guard = Guard(make_config(tmp_path), ssh_runner=runner({"apply": "started"}))
        assert guard.apply("dnsmasq", INCIDENT) == "started"

    def test_an_unexpected_answer_degrades_to_unreachable(self, tmp_path):
        # Never treat a surprise from the router as success.
        guard = Guard(make_config(tmp_path), ssh_runner=runner({"apply": "Segmentation fault"}))
        assert guard.apply("dnsmasq", INCIDENT) == "unreachable"

    def test_the_client_refuses_before_the_router_has_to(self, tmp_path):
        guard = Guard(make_config(tmp_path), ssh_runner=runner({}))
        with pytest.raises(ValueError):
            guard.apply("dropbear", f"1.{BOOT}.dropbear")

    def test_an_id_belonging_to_another_signal_is_refused_locally(self, tmp_path):
        guard = Guard(make_config(tmp_path), ssh_runner=runner({}))
        with pytest.raises(ValueError):
            guard.apply("dnsmasq", f"1.{BOOT}.wan")

    def test_a_usage_error_from_the_guard_is_raised_not_swallowed(self, tmp_path):
        config = make_config(tmp_path)

        def run(router, command, timeout=12):
            return Result(2, "", "")

        with pytest.raises(ValueError):
            Guard(config, ssh_runner=run).apply("dnsmasq", INCIDENT)

    def test_the_remote_invocation_quotes_its_arguments(self, tmp_path):
        seen = {}

        def run(router, command, timeout=12):
            seen["command"] = command
            return Result(0, "started", "")

        Guard(make_config(tmp_path), ssh_runner=run).apply("dnsmasq", INCIDENT)
        assert "/usr/bin/nightjar-guard" in seen["command"]
        assert INCIDENT in seen["command"]
        # Nothing that could be re-read by the router's shell as syntax.
        for dangerous in ("$(", "`", ";", "&&", "|", "\n"):
            assert dangerous not in seen["command"]
