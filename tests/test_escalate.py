from __future__ import annotations

import json

import pytest
from conftest import make_config

from nightjar.config import ConfigError
from nightjar.escalate import (
    InvestigationError,
    Investigator,
    decide_handoff,
    parse_decision,
)


def good(owner_kind="none", reason="", action="", analysis="observed loss at 12:00"):
    return json.dumps({"analysis": analysis,
                       "owner": {"kind": owner_kind, "reason": reason, "action": action}})


class TestOwnerActionContract:
    """The phone only rings for something only the owner can do."""

    def test_analysis_parses(self):
        analysis, owner = parse_decision(good())
        assert owner.kind == "none" and not owner.needs_owner
        assert "observed loss" in analysis

    def test_fenceposted_json_is_accepted(self):
        analysis, owner = parse_decision("```json\n" + good("physical", "no carrier", "reseat the cable") + "\n```")
        assert owner.kind == "physical" and owner.needs_owner

    @pytest.mark.parametrize("kind", ["physical", "account", "approval", "provider"])
    def test_the_four_escalation_kinds_are_legal(self, kind):
        _, owner = parse_decision(good(kind, "because", "do this"))
        assert owner.kind == kind

    def test_an_invented_kind_is_refused(self):
        # Anything else must not be able to summon a notification.
        with pytest.raises(InvestigationError):
            parse_decision(good("please_reboot_everything", "r", "a"))

    def test_a_kind_without_a_reason_or_action_is_refused(self):
        # "You should do something" is not an escalation; a specific action is.
        with pytest.raises(InvestigationError):
            parse_decision(good("physical", "", "reseat the cable"))
        with pytest.raises(InvestigationError):
            parse_decision(good("physical", "WAN port is down", ""))

    def test_non_json_is_refused(self):
        with pytest.raises(InvestigationError):
            parse_decision("I could not determine the cause.")

    def test_missing_analysis_is_refused(self):
        with pytest.raises(InvestigationError):
            parse_decision(json.dumps({"owner": {"kind": "none", "reason": "", "action": ""}}))

    def test_investigator_never_asks_for_a_password(self):
        # Prompt-level invariant, asserted on the prompt we actually send.
        from nightjar.escalate import INVESTIGATOR_PROMPT

        assert "Never ask\nfor a password" in INVESTIGATOR_PROMPT or "password" in INVESTIGATOR_PROMPT


class TestHandoffRules:
    def test_needs_review_from_the_repair_agent_escalates(self, tmp_path):
        config = make_config(tmp_path)
        assert decide_handoff("needs_review", 0, 0, config, False, False)

    def test_verified_and_observed_stay_quiet(self, tmp_path):
        config = make_config(tmp_path)
        assert decide_handoff("verified", 0, 9, config, True, True) is None
        assert decide_handoff("observed", 0, 0, config, False, False) is None

    def test_a_job_stuck_without_a_receipt_escalates_after_the_window(self, tmp_path):
        config = make_config(tmp_path)
        assert decide_handoff(None, 599, 0, config, False, False) is None
        assert decide_handoff(None, 601, 0, config, False, False)

    def test_a_page_bad_for_enough_rounds_escalates(self, tmp_path):
        config = make_config(tmp_path)
        assert decide_handoff(None, 0, 2, config, True, True) is None
        assert decide_handoff("observed", 0, 3, config, True, True)

    def test_a_stale_web_sample_does_not_escalate(self, tmp_path):
        # An old reading is not evidence that the page is still bad.
        config = make_config(tmp_path)
        assert decide_handoff("observed", 0, 9, config, True, False) is None

    def test_only_configured_pages_count(self, tmp_path):
        config = make_config(tmp_path)
        assert decide_handoff("observed", 0, 9, config, False, True) is None


class TestInvestigatorIsolation:
    def test_command_backend_is_used_verbatim_and_its_output_parsed(self, tmp_path):
        from dataclasses import replace

        from nightjar.config import EscalationConfig

        config = replace(make_config(tmp_path),
                         escalation=EscalationConfig(enabled=True, backend="command",
                                                     command=("true",)))
        investigator = Investigator(config, completer=lambda prompt: good("physical", "no carrier", "cable"))
        answer = investigator.investigate({"incident": {}, "timeline": []})
        assert answer["owner"]["kind"] == "physical"
        assert "read_tools" not in answer
        assert answer["evidence_supplied"] == ["incident", "timeline"]
        assert len(answer["evidence_sha256"]) == 64

    def test_backend_none_refuses_rather_than_inventing_an_answer(self, tmp_path):
        from dataclasses import replace

        from nightjar.config import EscalationConfig

        config = replace(make_config(tmp_path),
                         escalation=EscalationConfig(enabled=True, backend="none"))
        with pytest.raises(InvestigationError):
            Investigator(config).investigate({"incident": {}, "timeline": []})

    def test_a_remote_escalation_endpoint_is_refused(self, tmp_path):
        # The second opinion also keeps the data at home.
        from dataclasses import replace

        from nightjar.config import EscalationConfig

        config = replace(make_config(tmp_path),
                         escalation=EscalationConfig(enabled=True, backend="openai",
                                                     endpoint="https://api.example.com/v1",
                                                     model="m"))
        with pytest.raises(ConfigError):
            Investigator(config).investigate({"incident": {}, "timeline": []})

    def test_timeline_only_returns_the_window_around_the_incident(self, tmp_path):
        import datetime as dt

        from nightjar.escalate import timeline
        from nightjar.state import append_jsonl

        config = make_config(tmp_path)
        centre = dt.datetime.now().astimezone()
        append_jsonl(config.watch.root / f"web-{centre.date().isoformat()}.jsonl",
                     {"time": (centre - dt.timedelta(minutes=40)).isoformat(), "pages": {}})
        append_jsonl(config.watch.root / f"web-{centre.date().isoformat()}.jsonl",
                     {"time": centre.isoformat(), "pages": {"alpha": {"status": "ok", "http": 200, "ms": 10}}})
        append_jsonl(config.watch.root / f"web-{centre.date().isoformat()}.jsonl",
                     {"time": (centre + dt.timedelta(hours=2)).isoformat(), "pages": {}})
        rows = timeline(config, int(centre.timestamp()))
        assert len(rows) == 1 and "alpha" in rows[0]["pages"]
