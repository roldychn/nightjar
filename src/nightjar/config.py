"""Configuration: nothing identifying is compiled in.

The production deployment this grew out of had a router address, an airport
provider file, node UUIDs and a chat id written into the source. That is fine
on your own box and useless to anybody else, so here every one of them is
config. The library refuses to run with a half-filled config rather than
falling back to somebody else's defaults.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

LOOPBACK = {"127.0.0.1", "::1", "localhost"}
_SAFE_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")


class ConfigError(ValueError):
    """Raised for a config that would make the agent unsafe or meaningless."""


@dataclass(frozen=True)
class Site:
    """A page used as a truth probe.

    A 200 is not enough: a captive portal, a Cloudflare challenge and a
    rate-limit page all answer 200. Each site must declare a marker in its
    ``<title>`` and one in its body, and both have to be present.
    """

    name: str
    url: str
    title_marker: str
    body_marker: str


@dataclass(frozen=True)
class RouterConfig:
    host: str = ""
    ssh_user: str = "root"
    ssh_port: int = 22
    wan_iface: str = "eth0"
    lan_ifaces: tuple[str, ...] = ("eth1", "eth2")
    wan_expected_mbps: int = 1000
    lan_expected_mbps: int = 2500
    gateway_loss_alert_pct: float = 33.0
    gateway_latency_alert_ms: float = 100.0

    @property
    def ssh_target(self) -> str:
        return f"{self.ssh_user}@{self.host}"

    @property
    def all_ifaces(self) -> tuple[str, ...]:
        return (self.wan_iface, *self.lan_ifaces)


@dataclass(frozen=True)
class GuardConfig:
    """The router-side guard: the only thing the model is allowed to touch.

    ``services`` are restartable via ``/etc/init.d/<service> start`` and nothing
    else. The guard, not the model, owns eligibility, staleness and cooldown.
    """

    services: tuple[str, ...] = ("dnsmasq",)
    signals: tuple[str, ...] = ("wan", "lan", "dns", "internet")
    ram_dir: str = "/tmp/nightjar"
    disk_dir: str = ""            # persistent store; empty = RAM only
    debounce_seconds: int = 35
    cooldown_seconds: int = 1800
    event_retention_days: int = 30
    link_watch_state: str = "/tmp/nightjar-link-watch.state"


@dataclass(frozen=True)
class ModelConfig:
    endpoint: str = "http://127.0.0.1:8000/v1"
    model: str = ""
    api_key: str = ""
    allow_remote: bool = False     # loopback by default; remote needs https + opt-in
    timeout_seconds: int = 35
    thinking: bool = False
    max_tokens: int = 512

    def checked_endpoint(self) -> ModelConfig:
        """Default-deny on where network telemetry is allowed to go.

        Checked for every config, including observe-only ones: a typo that
        points the endpoint at a hosted API should fail at load time, not
        quietly start shipping fault telemetry and device names somewhere.
        """
        parts = urlsplit(self.endpoint)
        if parts.scheme != "http" or parts.hostname not in LOOPBACK:
            if not self.allow_remote:
                raise ConfigError(
                    f"model endpoint {self.endpoint!r} is not loopback; "
                    "set [model] allow_remote = true to accept it"
                )
            if parts.scheme != "https":
                raise ConfigError("a remote model endpoint must use https")
        return self

    def validated(self) -> ModelConfig:
        self.checked_endpoint()
        if not self.model:
            raise ConfigError("[model] model is required")
        return self


@dataclass(frozen=True)
class ProbeConfig:
    sites: tuple[Site, ...] = ()
    dns_targets: tuple[str, ...] = ()
    throughput_url: str = ""
    throughput_min_mbps: float = 20.0
    throughput_every_rounds: int = 4
    http_timeout_seconds: int = 7
    ping_targets: tuple[str, ...] = ()   # internet pings run on the router


@dataclass(frozen=True)
class EscalationConfig:
    enabled: bool = False
    backend: str = "openai"              # openai | command | none
    endpoint: str = ""                   # defaults to [model].endpoint
    model: str = ""                      # defaults to [model].model
    command: tuple[str, ...] = ()        # for backend = "command"
    min_pending_seconds: int = 600       # a job with no receipt this long escalates
    web_streak: int = 3                  # a page bad this many rounds escalates
    max_iterations: int = 6
    budget_seconds: int = 85


@dataclass(frozen=True)
class NotifyConfig:
    backend: str = "none"                # telegram | command | none
    token_env: str = "TELEGRAM_BOT_TOKEN"
    chat_env: str = "NIGHTJAR_CHAT_ID"
    env_file: str = ""                   # optional dotenv to read the two above from
    command: tuple[str, ...] = ()        # message passed as the single argument
    max_group: int = 3
    owner_receipt_days: int = 90         # stop re-offering a delivered case after this


@dataclass(frozen=True)
class EgressConfig:
    """Opt-in self-heal for OpenClash/mihomo users (see nightjar.egress)."""

    enabled: bool = False
    controller: str = "http://127.0.0.1:9090"
    secret_env: str = "NIGHTJAR_CLASH_SECRET"
    group: str = ""                      # selector to switch, e.g. "手动切换"
    fallback_node: str = ""              # node name to fall back to
    throughput_url: str = ""
    control_url: str = ""                # probe that uses a *different* group
    min_mbps: float = 20.0


@dataclass(frozen=True)
class WatchConfig:
    state_dir: str = "~/.local/state/nightjar"
    wifi_iface: str = ""                 # empty = skip the Wi-Fi probe
    wifi_manager: str = "nmcli"          # nmcli | none
    fail_threshold: int = 2              # consecutive failures before an ALERT
    stale_issue_rounds: int = 72         # keep an un-re-measured fault open this long
    re_alert_hours: int = 24             # STILL DOWN cadence while still broken
    retention_days: float = 14.0
    incident_keep: int = 30
    notify_cooldown_seconds: int = 1800
    notify_min_gap_seconds: int = 300
    diagnostics_min_gap_seconds: int = 600

    @property
    def root(self) -> Path:
        return Path(os.path.expanduser(self.state_dir))


@dataclass(frozen=True)
class Config:
    router: RouterConfig = field(default_factory=RouterConfig)
    guard: GuardConfig = field(default_factory=GuardConfig)
    model: ModelConfig = field(default_factory=ModelConfig)
    probe: ProbeConfig = field(default_factory=ProbeConfig)
    egress: EgressConfig = field(default_factory=EgressConfig)
    escalation: EscalationConfig = field(default_factory=EscalationConfig)
    notify: NotifyConfig = field(default_factory=NotifyConfig)
    watch: WatchConfig = field(default_factory=WatchConfig)
    source_path: str = ""

    def validated(self) -> Config:
        if not self.router.host:
            raise ConfigError("[router] host is required")
        self.model.checked_endpoint()
        if not self.router.lan_ifaces:
            raise ConfigError("[router] lan_ifaces must not be empty")
        if self.router.wan_iface in self.router.lan_ifaces:
            raise ConfigError("[router] wan_iface must not also be a lan_iface")
        if not (0 < self.router.wan_expected_mbps and 0 < self.router.lan_expected_mbps):
            raise ConfigError("expected link speeds must be positive")
        if not self.guard.services:
            raise ConfigError("[guard] services must not be empty")
        missing = [s for s in self.guard.services if s not in self.guard.signals]
        if missing:
            raise ConfigError(
                f"guard.services {missing} must also appear in guard.signals, "
                "otherwise the guard has no way to decide whether the service is down"
            )
        if any(not s or not _SAFE_NAME.fullmatch(s) for s in (*self.guard.services, *self.guard.signals)):
            raise ConfigError("guard service and signal names must match [a-z0-9_.-]+")
        if not self.probe.sites:
            raise ConfigError("at least one [[probe.sites]] entry is required")
        names = [s.name for s in self.probe.sites]
        if len(set(names)) != len(names):
            raise ConfigError("[[probe.sites]] names must be unique")
        if self.notify.backend not in ("telegram", "command", "none"):
            raise ConfigError("notify.backend must be telegram, command or none")
        if self.escalation.backend not in ("openai", "command", "none"):
            raise ConfigError("escalation.backend must be openai, command or none")
        if self.escalation.enabled and self.escalation.backend == "openai":
            endpoint = self.escalation.endpoint or self.model.endpoint
            model = self.escalation.model or self.model.model
            ModelConfig(endpoint=endpoint, model=model,
                        allow_remote=self.model.allow_remote).validated()
        return self


def _tuple(value: Any, default: tuple = ()) -> tuple:
    if value is None:
        return default
    if isinstance(value, str):
        return (value,)
    return tuple(value)


def load(path: str | os.PathLike[str]) -> Config:
    """Load and validate a TOML config file."""
    source = Path(os.path.expanduser(str(path)))
    if not source.exists():
        raise ConfigError(f"config file not found: {source}")
    raw = tomllib.loads(source.read_text(encoding="utf-8"))

    router_raw = raw.get("router", {})
    router = RouterConfig(
        host=str(router_raw.get("host", "")),
        ssh_user=str(router_raw.get("ssh_user", "root")),
        ssh_port=int(router_raw.get("ssh_port", 22)),
        wan_iface=str(router_raw.get("wan_iface", "eth0")),
        lan_ifaces=_tuple(router_raw.get("lan_ifaces"), ("eth1", "eth2")),
        wan_expected_mbps=int(router_raw.get("wan_expected_mbps", 1000)),
        lan_expected_mbps=int(router_raw.get("lan_expected_mbps", 2500)),
        gateway_loss_alert_pct=float(router_raw.get("gateway_loss_alert_pct", 33.0)),
        gateway_latency_alert_ms=float(router_raw.get("gateway_latency_alert_ms", 100.0)),
    )

    guard_raw = raw.get("guard", {})
    guard = GuardConfig(
        services=_tuple(guard_raw.get("services"), ("dnsmasq",)),
        signals=_tuple(
            guard_raw.get("signals"),
            ("wan", "lan", "dns", "internet", *(guard_raw.get("services") or [])),
        ),
        ram_dir=str(guard_raw.get("ram_dir", "/tmp/nightjar")),
        disk_dir=str(guard_raw.get("disk_dir", "")),
        debounce_seconds=int(guard_raw.get("debounce_seconds", 35)),
        cooldown_seconds=int(guard_raw.get("cooldown_seconds", 1800)),
        event_retention_days=int(guard_raw.get("event_retention_days", 30)),
        link_watch_state=str(guard_raw.get("link_watch_state", "/tmp/nightjar-link-watch.state")),
    )

    model_raw = raw.get("model", {})
    env_name = str(model_raw.get("api_key_env", "") or "")
    api_key = os.environ.get(env_name, "") if env_name else str(model_raw.get("api_key", ""))
    model = ModelConfig(
        endpoint=str(model_raw.get("endpoint", "http://127.0.0.1:8000/v1")).rstrip("/"),
        model=str(model_raw.get("model", "")),
        api_key=api_key,
        allow_remote=bool(model_raw.get("allow_remote", False)),
        timeout_seconds=int(model_raw.get("timeout_seconds", 35)),
        thinking=bool(model_raw.get("thinking", False)),
        max_tokens=int(model_raw.get("max_tokens", 512)),
    )

    probe_raw = raw.get("probe", {})
    sites = tuple(
        Site(
            name=str(s["name"]),
            url=str(s["url"]),
            title_marker=str(s["title_marker"]),
            body_marker=str(s["body_marker"]),
        )
        for s in probe_raw.get("sites", [])
    )
    probe = ProbeConfig(
        sites=sites,
        dns_targets=_tuple(probe_raw.get("dns_targets")),
        throughput_url=str(probe_raw.get("throughput_url", "")),
        throughput_min_mbps=float(probe_raw.get("throughput_min_mbps", 20.0)),
        throughput_every_rounds=int(probe_raw.get("throughput_every_rounds", 4)),
        http_timeout_seconds=int(probe_raw.get("http_timeout_seconds", 7)),
        ping_targets=_tuple(probe_raw.get("ping_targets")),
    )

    egress_raw = raw.get("egress", {})
    egress = EgressConfig(
        enabled=bool(egress_raw.get("enabled", False)),
        controller=str(egress_raw.get("controller", "http://127.0.0.1:9090")),
        secret_env=str(egress_raw.get("secret_env", "NIGHTJAR_CLASH_SECRET")),
        group=str(egress_raw.get("group", "")),
        fallback_node=str(egress_raw.get("fallback_node", "")),
        throughput_url=str(egress_raw.get("throughput_url", "")),
        control_url=str(egress_raw.get("control_url", "")),
        min_mbps=float(egress_raw.get("min_mbps", 20.0)),
    )

    esc_raw = raw.get("escalation", {})
    escalation = EscalationConfig(
        enabled=bool(esc_raw.get("enabled", False)),
        backend=str(esc_raw.get("backend", "openai")),
        endpoint=str(esc_raw.get("endpoint", "")).rstrip("/"),
        model=str(esc_raw.get("model", "")),
        command=_tuple(esc_raw.get("command")),
        min_pending_seconds=int(esc_raw.get("min_pending_seconds", 600)),
        web_streak=int(esc_raw.get("web_streak", 3)),
        max_iterations=int(esc_raw.get("max_iterations", 6)),
        budget_seconds=int(esc_raw.get("budget_seconds", 85)),
    )

    notify_raw = raw.get("notify", {})
    notify = NotifyConfig(
        backend=str(notify_raw.get("backend", "none")),
        token_env=str(notify_raw.get("token_env", "TELEGRAM_BOT_TOKEN")),
        chat_env=str(notify_raw.get("chat_env", "NIGHTJAR_CHAT_ID")),
        env_file=str(notify_raw.get("env_file", "")),
        command=_tuple(notify_raw.get("command")),
        max_group=int(notify_raw.get("max_group", 3)),
        owner_receipt_days=int(notify_raw.get("owner_receipt_days", 90)),
    )

    watch_raw = raw.get("watch", {})
    watch = WatchConfig(
        state_dir=str(watch_raw.get("state_dir", "~/.local/state/nightjar")),
        wifi_iface=str(watch_raw.get("wifi_iface", "")),
        wifi_manager=str(watch_raw.get("wifi_manager", "nmcli")),
        fail_threshold=int(watch_raw.get("fail_threshold", 2)),
        stale_issue_rounds=int(watch_raw.get("stale_issue_rounds", 72)),
        re_alert_hours=int(watch_raw.get("re_alert_hours", 24)),
        retention_days=float(watch_raw.get("retention_days", 14)),
        incident_keep=int(watch_raw.get("incident_keep", 30)),
        notify_cooldown_seconds=int(watch_raw.get("notify_cooldown_seconds", 1800)),
        notify_min_gap_seconds=int(watch_raw.get("notify_min_gap_seconds", 300)),
        diagnostics_min_gap_seconds=int(watch_raw.get("diagnostics_min_gap_seconds", 600)),
    )

    return Config(
        router=router, guard=guard, model=model, probe=probe, egress=egress,
        escalation=escalation, notify=notify, watch=watch,
        source_path=str(source),
    ).validated()


def env_values(config: NotifyConfig) -> dict[str, str]:
    """Read notification credentials from the environment, then an optional dotenv file.

    Tokens never travel in argv and never appear in a log line: the exception
    text from a failed urllib request contains the full bot-token URL, so the
    caller logs only the exception type.
    """
    values = {config.token_env: os.environ.get(config.token_env, ""),
              config.chat_env: os.environ.get(config.chat_env, "")}
    if config.env_file and all(not v for v in values.values()):
        path = Path(os.path.expanduser(config.env_file))
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return values
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            line = line.removeprefix("export ")
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if key in values and not values[key]:
                values[key] = value
    return values


def now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")
