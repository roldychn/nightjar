"""The repair agent: a model with six tools and no way to improvise a seventh.

Three ideas carry this module.

**1. The tool graph is a function, not a prompt.** ``allowed_tools()`` computes
what the model may call this turn from what it has already done. A model cannot
"verify" a repair it never attempted, cannot finish before it has looked at the
router, and cannot start a service the guard has not declared eligible. Those
are properties of the graph, so they hold even when the model does not want
them to. When exactly one tool is legal, ``tool_choice`` is forced — the model
is not asked to choose, only to fill in arguments.

**2. Argument schemas are generated per turn.** ``start_service`` is offered
with ``enum: [<the one service this incident is about>]``, so the model cannot
ask to restart something else even if it is talked into calling it.

**3. Every request is re-validated on our side.** The response is parsed, the
name is checked against the allowed set, the argument key-set must match
exactly, and the service must equal the incident's own kind. Three attempts,
then the job is retried later rather than executed on a malformed request.
Nothing is executed on the strength of the model's confidence.

The loop is also resumable: the model's request is persisted to sqlite
*before* the router is touched, so a crash between "the model asked for a
restart" and "the restart was verified" replays the same request instead of
asking the model again and taking a different action.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from typing import Any

from .config import ModelConfig

TOOL_DESCRIPTIONS = {
    "inspect_router": "Read current router faults and identify the service eligible for this incident.",
    "test_dns": "Compare workstation and router name resolution for two fixed public hostnames.",
    "test_web": "Test the configured real public pages through the workstation and inspect their content.",
    "start_service": "Start the confirmed stopped service for this incident. The router checks eligibility and cooldown.",
    "verify_service": "Read live service health and re-test every web page after the repair.",
    "finish": "Close this investigation with a short factual summary.",
}

INSTRUCTIONS = (
    "You are the home network repair agent running on the workstation. Complete the task with "
    "tools; each turn, read what the previous call actually returned before choosing the next one. "
    "Start by getting the facts. If this incident has an eligible service and it is faulted, call "
    "start_service for it, then call verify_service to check the effect. For a single-site or "
    "egress problem, cross-check test_web against router state: a page loading proves only that "
    "page loads. Claim a repair only on evidence. If no repair is available and the problem "
    "persists, say in your summary that a human should look."
)


class ContractError(ValueError):
    """The model produced something we refuse to execute."""


@dataclass(frozen=True)
class Call:
    id: str
    name: str
    arguments: dict

    def as_assistant_message(self) -> dict:
        return {"id": self.id[:128], "type": "function",
                "function": {"name": self.name, "arguments": json.dumps(self.arguments, ensure_ascii=False)}}

    def as_tool_message(self, result: dict) -> dict:
        return {"role": "tool", "tool_call_id": self.id,
                "content": json.dumps(result, ensure_ascii=False)}


def allowed_tools(done: dict, kind: str, verify_count: int, max_verify: int = 2) -> list[str]:
    """The whole policy of what the agent may attempt, as a pure function.

    ``done`` maps tool name -> its recorded result. Order is meaningful: it is
    also the preference order used when a choice is forced.
    """
    allowed: list[str] = []
    if "inspect_router" not in done:
        allowed.append("inspect_router")
    if "test_dns" not in done:
        allowed.append("test_dns")
    # Web testing is pointless work once a repair has been applied; verify does it.
    if "test_web" not in done and "start_service" not in done:
        allowed.append("test_web")
    if done.get("inspect_router", {}).get("eligible") == kind and "start_service" not in done:
        allowed.append("start_service")
    verification = done.get("verify_service", {})
    if "start_service" in done and (not verification or (verify_count < max_verify and (
            not verification.get("service_ok")
            or any(v.get("status") != "ok" for v in verification.get("pages", {}).values())))):
        allowed.append("verify_service")
    if "inspect_router" in done and ("verify_service" in done
                                     or ("test_web" in done and "start_service" not in done)):
        allowed.append("finish")
    return allowed


def tool_specs(allowed: list[str], kind: str) -> list[dict]:
    """JSON schemas for exactly this turn. ``start_service`` can only name one service."""
    specs = []
    for name in allowed:
        properties: dict = {}
        if name == "start_service":
            properties = {"service": {"type": "string", "enum": [kind]}}
        if name == "finish":
            properties = {"summary": {"type": "string",
                                      "description": "At most two sentences: what was observed and what happens next.",
                                      "maxLength": 180}}
        specs.append({"type": "function", "function": {
            "name": name, "description": TOOL_DESCRIPTIONS[name],
            "parameters": {"type": "object", "properties": properties,
                           "required": list(properties), "additionalProperties": False}}})
    return specs


def validate_completion(message: dict, allowed: list[str], kind: str) -> Call:
    """Accept at most one well-formed call, or refuse.

    A refusal is not a failure to be argued with: the caller retries the turn
    with a correction message and, after three refusals, defers the job.
    """
    calls = message.get("tool_calls") or []
    if len(calls) != 1:
        raise ContractError("expected exactly one tool call")
    call = calls[0]
    function = call.get("function") or {}
    name = function.get("name")
    try:
        arguments = json.loads(function.get("arguments") or "{}")
    except ValueError as exc:
        raise ContractError("arguments were not JSON") from exc
    expected = {"service"} if name == "start_service" else {"summary"} if name == "finish" else set()
    if name not in allowed:
        raise ContractError(f"tool {name!r} is not allowed this turn")
    if not isinstance(arguments, dict) or set(arguments) != expected:
        raise ContractError(f"arguments for {name!r} must be exactly {sorted(expected)}")
    if name == "start_service" and arguments["service"] != kind:
        raise ContractError("asked to start a service other than this incident's own")
    if name == "finish" and not isinstance(arguments["summary"], str):
        raise ContractError("summary must be a string")
    return Call(id=str(call.get("id", ""))[:128], name=name, arguments=arguments)


class ModelClient:
    """Minimal OpenAI-compatible chat client with the loopback default-deny.

    The default posture is that the model is local: a home network's fault
    telemetry, device names and traffic patterns are not something to POST to a
    third party for free. A remote endpoint requires an explicit opt-in and
    https. Prompts and completions are never logged.
    """

    def __init__(self, endpoint: str, model: str, api_key: str = "",
                 timeout: int = 35, thinking: bool = False, max_tokens: int = 512,
                 allow_remote: bool = False, opener: Any = None):
        ModelConfig(endpoint=endpoint.rstrip("/"), model=model,
                    allow_remote=allow_remote).validated()
        self.endpoint, self.model, self.api_key = endpoint.rstrip("/"), model, api_key
        self.timeout, self.thinking, self.max_tokens = timeout, thinking, max_tokens
        self._opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def choose(self, messages: list[dict], allowed: list[str], kind: str) -> Call:
        body = {
            "model": self.model,
            "messages": messages,
            "tools": tool_specs(allowed, kind),
            "tool_choice": ({"type": "function", "function": {"name": allowed[0]}}
                            if len(allowed) == 1 else "required"),
            "parallel_tool_calls": False,
            "temperature": 0,
            "max_tokens": 512 if "finish" in allowed else 220,
        }
        if not self.thinking:
            body["chat_template_kwargs"] = {"enable_thinking": False}
        request = urllib.request.Request(
            self.endpoint + "/chat/completions",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json",
                     **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})})
        with self._opener.open(request, timeout=self.timeout) as response:
            payload = json.load(response)
        message = payload["choices"][0]["message"]
        return validate_completion(message, allowed, kind)


def classify_outcome(results: dict, kind: str, site_names: set[str]) -> str:
    """Decide what may be claimed about this repair.

    ``verified`` is reserved: it requires the guard to have said ``started``, a
    live service check to pass, and *every* configured page to be ok. Anything
    weaker is reported as what it actually is. The failure mode this guards
    against is a watchdog that announces "fixed" because it restarted a
    service, while the user is still looking at a broken page.
    """
    verification = results.get("verify_service", {})
    pages = verification.get("pages", results.get("test_web", {}).get("pages", {}))
    web_ok = bool(site_names) and set(pages) == site_names and all(
        v.get("status") == "ok" for v in pages.values())
    applied = results.get("start_service", {}).get("router_receipt")
    facts = results.get("inspect_router", {}).get("facts", {})

    if applied == "started" and verification.get("service_ok") and web_ok:
        return "verified"
    if applied in ("stale", "already_recovered") and verification.get("service_ok") and web_ok:
        return "recovered_before_action"
    if (applied or not web_ok or facts.get(kind) == "fault"
            or facts.get("router") == "unreachable"
            or (kind.startswith("client:") and kind[7:] not in site_names)):
        return "needs_review"
    return "observed"
