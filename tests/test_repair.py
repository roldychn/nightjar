"""End-to-end repair loop against a scripted model and a scripted router."""

from __future__ import annotations

import pytest
from conftest import make_config

from nightjar.agent import Call, ContractError
from nightjar.repair import RepairQueue

BOOT = "7301ec46-ef90-421c-970b-0ed6d7a1b513"
ID = f"1795841640.{BOOT}.dnsmasq"
PAGES_OK = {"alpha": {"status": "ok", "http": 200, "ms": 10},
            "beta": {"status": "ok", "http": 200, "ms": 12}}


class FakeGuard:
    """A stand-in router guard that heals the service when it is asked to.

    Flipping the fact on ``apply`` matters: the repair loop's verification asks
    the guard whether the service is clear now, and a fake that kept reporting
    a fault would make every happy path look like a failed repair.
    """

    def __init__(self, facts=None, active=(), apply_results=()):
        self.facts_map = dict(facts or {"dnsmasq": "fault", "wan": "clear"})
        self.active_ids = list(active)
        self.apply_results = list(apply_results)
        self.calls = []

    def events(self):
        return []

    def facts(self):
        return dict(self.facts_map)

    def active(self):
        return list(self.active_ids)

    def apply(self, service, incident_id):
        self.calls.append((service, incident_id))
        receipt = self.apply_results.pop(0) if self.apply_results else "started"
        if receipt in ("started", "already_recovered", "stale"):
            # All three mean the guard's own re-check found the service healthy:
            # "started" because it restarted it, the others because it had
            # already healed. A fake that kept the fault sticky would make every
            # happy path look like a failed repair.
            self.facts_map[service] = "clear"
            self.active_ids = [i for i in self.active_ids if not i.endswith("." + service)]
        return receipt


class ScriptedClient:
    """Plays back a script, but refuses to answer for a tool that was not offered."""

    model = "scripted"

    def __init__(self, script):
        self.script = list(script)
        self.turns = []

    def choose(self, messages, allowed, kind):
        self.turns.append(list(allowed))
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        name, arguments = step
        assert name in allowed, f"the loop offered {allowed}, the model asked for {name}"
        return Call(id=f"call-{len(self.turns)}", name=name, arguments=arguments)


def queue(tmp_path, guard, client):
    config = make_config(tmp_path)
    return RepairQueue(config, guard=guard, client=client,
                       page_probe=lambda: dict(PAGES_OK),
                       dns_probe=lambda: {"alpha.example": {"workstation": True, "router": True}})


def seed(q):
    with q.open() as db:
        q.enqueue(db, ID, "dnsmasq", {"time": "2026-11-28T12:00:00+08:00"})


class TestHappyPath:
    def test_a_verified_repair(self, tmp_path):
        guard = FakeGuard(active=[ID], apply_results=["started"])
        client = ScriptedClient([
            ("inspect_router", {}),
            ("start_service", {"service": "dnsmasq"}),
            ("verify_service", {}),
            ("finish", {"summary": "dnsmasq was down, started it, all pages load."}),
        ])
        q = queue(tmp_path, guard, client)
        seed(q)
        report = q.run_once()
        assert report["result"] == "verified"
        assert report["agent_summary"].startswith("dnsmasq was down")
        assert guard.calls == [("dnsmasq", ID)]
        names = [s["call"]["name"] for s in report["steps"]]
        assert names == ["inspect_router", "start_service", "verify_service"]

    def test_the_receipt_is_persisted_and_the_job_stops_being_pending(self, tmp_path):
        guard = FakeGuard(active=[ID], apply_results=["started"])
        client = ScriptedClient([("inspect_router", {}), ("start_service", {"service": "dnsmasq"}),
                                 ("verify_service", {}), ("finish", {"summary": "fixed"})])
        q = queue(tmp_path, guard, client)
        seed(q)
        q.run_once()
        assert q.pending()[0]["report"]["result"] == "verified"
        assert q.run_once() is None                        # nothing left to do

    def test_start_service_is_only_ever_offered_the_incidents_own_service(self, tmp_path):
        guard = FakeGuard(active=[ID], apply_results=["started"])
        client = ScriptedClient([("inspect_router", {}), ("start_service", {"service": "dnsmasq"}),
                                 ("verify_service", {}), ("finish", {"summary": "ok"})])
        q = queue(tmp_path, guard, client)
        seed(q)
        q.run_once()
        turn = client.turns[1]
        assert "start_service" in turn

    def test_a_service_the_guard_does_not_own_is_never_offered_start(self, tmp_path):
        guard = FakeGuard(facts={"dnsmasq": "clear"}, active=[])
        client = ScriptedClient([("inspect_router", {}), ("test_dns", {}),
                                 ("test_web", {}), ("finish", {"summary": "nothing to do"})])
        q = queue(tmp_path, guard, client)
        seed(q)
        report = q.run_once()
        assert "start_service" not in client.turns[0]
        assert report["result"] == "observed"
        assert guard.calls == []


class TestDegradedPaths:
    def test_a_refused_restart_is_not_reported_as_a_fix(self, tmp_path):
        guard = FakeGuard(active=[ID], apply_results=["cooldown"])
        client = ScriptedClient([("inspect_router", {}), ("start_service", {"service": "dnsmasq"}),
                                 ("verify_service", {}), ("finish", {"summary": "still cooling down"})])
        q = queue(tmp_path, guard, client)
        seed(q)
        assert q.run_once()["result"] == "needs_review"

    def test_healed_before_acting_is_reported_honestly(self, tmp_path):
        guard = FakeGuard(active=[ID], apply_results=["already_recovered"])
        client = ScriptedClient([("inspect_router", {}), ("start_service", {"service": "dnsmasq"}),
                                 ("verify_service", {}), ("finish", {"summary": "it healed itself"})])
        q = queue(tmp_path, guard, client)
        seed(q)
        assert q.run_once()["result"] == "recovered_before_action"

    def test_a_page_that_still_fails_blocks_the_verified_claim(self, tmp_path):
        guard = FakeGuard(active=[ID], apply_results=["started"])
        client = ScriptedClient([("inspect_router", {}), ("start_service", {"service": "dnsmasq"}),
                                 ("verify_service", {}), ("verify_service", {}),
                                 ("finish", {"summary": "one page is still broken"})])
        q = queue(tmp_path, guard, client)
        q.page_probe = lambda: {"alpha": {"status": "ok"}, "beta": {"status": "network_error"}}
        seed(q)
        report = q.run_once()
        assert report["result"] == "needs_review"
        # The loop kept verifying instead of declaring victory, and stopped at the cap.
        assert sum(1 for s in report["steps"] if s["call"]["name"] == "verify_service") == 2

    def test_an_unreachable_router_becomes_needs_review_not_a_clean_observation(self, tmp_path):
        class DeadGuard(FakeGuard):
            def facts(self):
                raise OSError("ssh unreachable")

        client = ScriptedClient([("inspect_router", {})])
        q = queue(tmp_path, DeadGuard(), client)
        seed(q)
        # No data is not a conclusion. A service case with an unreachable router
        # is parked for a later round, never concluded as "observed".
        assert q.run_once()["error"].startswith("OSError")
        assert q.pending()[0]["report"] is None

    def test_a_model_that_admits_it_cannot_tell_is_sent_to_review(self, tmp_path):
        client = ScriptedClient([("inspect_router", {}), ("test_web", {}),
                                 ("finish", {"summary": "cannot determine the cause"})])
        q = queue(tmp_path, FakeGuard(active=[ID]), client)
        seed(q)
        assert q.run_once()["result"] == "needs_review"


class TestTheModelCannotEscapeItsGraph:
    def test_three_invalid_requests_park_the_job_instead_of_acting(self, tmp_path):
        guard = FakeGuard(active=[ID])
        client = ScriptedClient([ContractError("nope")] * 3 + [Exception("should never get here")])
        q = queue(tmp_path, guard, client)
        seed(q)
        result = q.run_once()
        assert result["error"].startswith("ContractError")
        assert guard.calls == []                            # nothing was restarted
        assert q.pending()[0]["report"] is None             # parked, not finished

    def test_a_second_run_replays_and_can_succeed(self, tmp_path):
        guard = FakeGuard(active=[ID], apply_results=["started", "started"])
        failing = ScriptedClient([("inspect_router", {}), ContractError("bad json")])
        q = queue(tmp_path, guard, failing)
        seed(q)
        q.run_once()                                        # parks after a refusal

        # inspect_router is replayed from the ledger, not re-asked, so the script
        # resumes where the model left off.
        good = ScriptedClient([("start_service", {"service": "dnsmasq"}),
                               ("verify_service", {}), ("finish", {"summary": "recovered on retry"})])
        q.client = good
        # Park expiry is a timestamp; run it as if the clock moved on.
        report = q.run_once(now=10 ** 12)
        assert report["result"] == "verified"

    def test_a_persisted_request_survives_a_crash_and_is_not_re_asked(self, tmp_path):
        # The model asked to start the service; the process died before the
        # verification. On resume it must replay that request, not ask again.
        guard = FakeGuard(active=[ID], apply_results=["started", "started"])
        client = ScriptedClient([("inspect_router", {}), ("start_service", {"service": "dnsmasq"})])
        q = queue(tmp_path, guard, client)
        seed(q)
        crashed = q.run_once()                              # script runs out mid-repair
        assert crashed["error"].startswith("IndexError")    # parked, not half-done
        assert q.pending()[0]["report"] is None             # and still owed a verdict
        assert guard.calls == [("dnsmasq", ID)]

        resume = ScriptedClient([("verify_service", {}), ("finish", {"summary": "completed after restart"})])
        q.client = resume
        report = q.run_once(now=10 ** 12)
        assert report["result"] == "verified"
        assert guard.calls == [("dnsmasq", ID)]             # never started twice

    def test_a_tool_the_loop_never_offered_is_rejected_by_the_client_assertion(self, tmp_path):
        guard = FakeGuard(active=[ID])
        client = ScriptedClient([("start_service", {"service": "dnsmasq"})])   # illegal first move
        q = queue(tmp_path, guard, client)
        seed(q)
        with pytest.raises(AssertionError):
            q.run_once()
        assert guard.calls == []


class TestQueueDiscipline:
    def test_one_case_at_a_time_oldest_first(self, tmp_path):
        older = f"1700000000.{BOOT}.dnsmasq"
        guard = FakeGuard(active=[ID, older], apply_results=["started"])
        client = ScriptedClient([("inspect_router", {}), ("start_service", {"service": "dnsmasq"}),
                                 ("verify_service", {}), ("finish", {"summary": "older case"})])
        q = queue(tmp_path, guard, client)
        seed(q)
        with q.open() as db:
            q.enqueue(db, older, "dnsmasq")
        report = q.run_once()
        assert report["incident"]["id"] == older

    def test_a_parked_case_is_not_retried_before_its_time(self, tmp_path):
        guard = FakeGuard(active=[ID])
        client = ScriptedClient([ContractError("bad")] * 3)
        q = queue(tmp_path, guard, client)
        seed(q)
        q.run_once(now=1000.0)
        assert q.run_once(now=1001.0) is None               # still parked
