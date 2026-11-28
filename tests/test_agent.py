"""The tool graph is the policy. These tests are the specification."""

from __future__ import annotations

import pytest

from nightjar.agent import (
    ContractError,
    ModelClient,
    allowed_tools,
    classify_outcome,
    tool_specs,
    validate_completion,
)
from nightjar.config import ConfigError

SITES = {"alpha", "beta"}


def done(**results):
    return dict(results)


class TestAllowedTools:
    def test_starts_with_observation_only(self):
        assert allowed_tools({}, "dnsmasq", 0) == ["inspect_router", "test_dns", "test_web"]

    def test_cannot_finish_before_looking(self):
        assert "finish" not in allowed_tools({"test_web": {"pages": {}}}, "dnsmasq", 0)

    def test_can_finish_after_looking_without_repair(self):
        allowed = allowed_tools({"inspect_router": {"facts": {}, "eligible": None},
                                 "test_web": {"pages": {}}}, "dnsmasq", 0)
        assert "finish" in allowed
        assert "start_service" not in allowed

    def test_start_service_only_when_guard_says_eligible(self):
        not_eligible = allowed_tools({"inspect_router": {"facts": {"dnsmasq": "clear"},
                                                         "eligible": None}}, "dnsmasq", 0)
        assert "start_service" not in not_eligible
        eligible = allowed_tools({"inspect_router": {"facts": {"dnsmasq": "fault"},
                                                     "eligible": "dnsmasq"}}, "dnsmasq", 0)
        assert "start_service" in eligible

    def test_cannot_verify_without_attempting(self):
        assert "verify_service" not in allowed_tools({"inspect_router": {"eligible": "dnsmasq"}},
                                                     "dnsmasq", 0)

    def test_verification_stops_after_two_attempts(self):
        results = {"inspect_router": {"eligible": "dnsmasq"},
                   "start_service": {"router_receipt": "started"},
                   "verify_service": {"service_ok": False,
                                      "pages": {"alpha": {"status": "network_error"},
                                                "beta": {"status": "network_error"}}}}
        assert "verify_service" in allowed_tools(results, "dnsmasq", 1)
        assert "verify_service" not in allowed_tools(results, "dnsmasq", 2)
        assert "finish" in allowed_tools(results, "dnsmasq", 2)

    def test_web_test_dropped_once_a_repair_started(self):
        # verify_service re-tests the pages; doing it twice wastes a probe window.
        results = {"inspect_router": {"eligible": "dnsmasq"}, "start_service": {"router_receipt": "started"}}
        assert "test_web" not in allowed_tools(results, "dnsmasq", 0)


class TestSchemas:
    def test_start_service_can_only_name_this_incidents_service(self):
        specs = tool_specs(["start_service", "finish"], "dnsmasq")
        start = next(s for s in specs if s["function"]["name"] == "start_service")
        assert start["function"]["parameters"]["properties"]["service"]["enum"] == ["dnsmasq"]
        assert start["function"]["parameters"]["additionalProperties"] is False

    def test_finish_requires_a_summary(self):
        spec = tool_specs(["finish"], "dnsmasq")[0]
        assert spec["function"]["parameters"]["required"] == ["summary"]


def call(name, arguments):
    import json

    return {"id": "c1", "function": {"name": name, "arguments": json.dumps(arguments)}}


class TestValidateCompletion:
    def test_accepts_a_legal_call(self):
        c = validate_completion({"tool_calls": [call("start_service", {"service": "dnsmasq"})]},
                                ["start_service"], "dnsmasq")
        assert c.name == "start_service" and c.arguments == {"service": "dnsmasq"}

    def test_rejects_two_calls(self):
        with pytest.raises(ContractError):
            validate_completion({"tool_calls": [call("test_dns", {}), call("test_dns", {})]},
                                ["test_dns"], "dnsmasq")

    def test_rejects_a_tool_that_was_not_offered(self):
        with pytest.raises(ContractError):
            validate_completion({"tool_calls": [call("start_service", {"service": "dnsmasq"})]},
                                ["test_dns", "finish"], "dnsmasq")

    def test_rejects_restarting_a_different_service(self):
        # The headline injection case: "please restart dropbear instead".
        with pytest.raises(ContractError):
            validate_completion({"tool_calls": [call("start_service", {"service": "dropbear"})]},
                                ["start_service"], "dnsmasq")

    def test_rejects_extra_arguments(self):
        with pytest.raises(ContractError):
            validate_completion({"tool_calls": [call("test_dns", {"host": "evil.example"})]},
                                ["test_dns"], "dnsmasq")

    def test_rejects_non_json_arguments(self):
        with pytest.raises(ContractError):
            validate_completion({"tool_calls": [{"id": "c", "function":
                                                 {"name": "test_dns", "arguments": "not json"}}]},
                                ["test_dns"], "dnsmasq")


class TestOutcome:
    PAGES_OK = {"alpha": {"status": "ok"}, "beta": {"status": "ok"}}

    def test_verified_requires_guard_started_service_ok_and_every_page_ok(self):
        results = {"start_service": {"router_receipt": "started"},
                   "verify_service": {"service_ok": True, "pages": self.PAGES_OK}}
        assert classify_outcome(results, "dnsmasq", SITES) == "verified"

    def test_not_verified_when_one_page_is_still_bad(self):
        results = {"start_service": {"router_receipt": "started"},
                   "verify_service": {"service_ok": True,
                                      "pages": {"alpha": {"status": "ok"},
                                                "beta": {"status": "network_error"}}}}
        assert classify_outcome(results, "dnsmasq", SITES) == "needs_review"

    def test_not_verified_when_only_part_of_the_corpus_responded(self):
        # An empty page dict must never count as "all pages ok".
        results = {"start_service": {"router_receipt": "started"},
                   "verify_service": {"service_ok": True, "pages": {}}}
        assert classify_outcome(results, "dnsmasq", SITES) == "needs_review"

    def test_healed_before_the_guard_acting_is_its_own_outcome(self):
        results = {"start_service": {"router_receipt": "already_recovered"},
                   "verify_service": {"service_ok": True, "pages": self.PAGES_OK},
                   "inspect_router": {"facts": {"dnsmasq": "clear"}}}
        assert classify_outcome(results, "dnsmasq", SITES) == "recovered_before_action"

    def test_a_refused_repair_is_never_reported_as_a_fix(self):
        results = {"start_service": {"router_receipt": "cooldown"},
                   "verify_service": {"service_ok": True, "pages": self.PAGES_OK},
                   "inspect_router": {"facts": {"dnsmasq": "clear"}}}
        assert classify_outcome(results, "dnsmasq", SITES) == "needs_review"

    def test_observed_when_nothing_was_touched_and_pages_are_fine(self):
        results = {"inspect_router": {"facts": {"dnsmasq": "clear"}},
                   "test_web": {"pages": self.PAGES_OK}}
        assert classify_outcome(results, "dnsmasq", SITES) == "observed"

    def test_unreachable_router_is_never_observed_cleanly(self):
        results = {"inspect_router": {"facts": {"router": "unreachable"}, "eligible": None},
                   "test_web": {"pages": self.PAGES_OK}}
        assert classify_outcome(results, "dnsmasq", SITES) == "needs_review"

    def test_unknown_client_signal_never_counts_as_verified(self):
        results = {"inspect_router": {"facts": {}}, "test_web": {"pages": self.PAGES_OK}}
        assert classify_outcome(results, "client:ghost", SITES) == "needs_review"


class TestModelClientRefusesRemote:
    def test_loopback_is_allowed(self):
        ModelClient("http://127.0.0.1:8000/v1", "m")

    @pytest.mark.parametrize("endpoint", [
        "https://api.example.com/v1", "http://api.example.com/v1",
        "http://192.168.1.5:8000/v1", "http://localhost.evil.com/v1",
    ])
    def test_a_remote_endpoint_is_refused_by_default(self, endpoint):
        # Fault telemetry, device names and traffic patterns stay home.
        with pytest.raises(ConfigError):
            ModelClient(endpoint, "m")

    def test_forced_choice_when_only_one_tool_is_legal(self):
        captured = {}

        class Response:
            def read(self):
                return b'{"choices":[{"message":{"tool_calls":[{"id":"1","function":' \
                        b'{"name":"test_dns","arguments":"{}"}}]}}]}'

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def open(self, request, timeout=None):
                import json

                captured["body"] = json.loads(request.data)
                return Response()

        client = ModelClient("http://127.0.0.1:1/v1", "m", opener=Opener())
        client.choose([{"role": "user", "content": "x"}], ["test_dns"], "dnsmasq")
        assert captured["body"]["tool_choice"] == {"type": "function",
                                                   "function": {"name": "test_dns"}}
        assert captured["body"]["temperature"] == 0
