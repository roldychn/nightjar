from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nightjar.config import (
    Config,
    EscalationConfig,
    GuardConfig,
    ModelConfig,
    NotifyConfig,
    ProbeConfig,
    RouterConfig,
    Site,
    WatchConfig,
)


@pytest.fixture
def tmp_state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def make_config(tmp_path, **overrides) -> Config:
    """A fully valid config pointed at a throwaway state directory."""
    base: dict = dict(
        router=RouterConfig(host="192.0.2.1", wan_iface="eth0", lan_ifaces=("eth1", "eth2"),
                            wan_expected_mbps=1000, lan_expected_mbps=2500),
        guard=GuardConfig(services=("dnsmasq",),
                          signals=("wan", "lan", "dns", "internet", "dnsmasq")),
        model=ModelConfig(endpoint="http://127.0.0.1:9/v1", model="test-model"),
        probe=ProbeConfig(
            sites=(Site("alpha", "https://alpha.example/", "Alpha", "alpha body"),
                   Site("beta", "https://beta.example/", "Beta", "beta body")),
            dns_targets=("alpha.example",)),
        escalation=EscalationConfig(enabled=True, min_pending_seconds=600, web_streak=3),
        notify=NotifyConfig(backend="none"),
        watch=WatchConfig(state_dir=str(tmp_path / "state"), fail_threshold=2, re_alert_hours=24),
    )
    base.update(overrides)
    return Config(**base).validated()


@pytest.fixture
def config(tmp_state):
    return make_config(tmp_state)


def snapshot_text(wan_carrier=1, wan_speed=1000, lan_speed=2500, ifaces=("eth0", "eth1", "eth2")) -> str:
    lines = ["META\tbootid-1\t1234.5\t2026-11-28T12:00:00+08:00"]
    for name in ifaces:
        if name == "eth0":
            lines.append(f"LINK\t{name}\t{wan_carrier}\t{wan_speed}\t0\t0")
        else:
            lines.append(f"LINK\t{name}\t1\t{lan_speed}\t0\t0")
    return "\n".join(lines)
