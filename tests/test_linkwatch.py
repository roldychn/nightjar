from __future__ import annotations

from conftest import snapshot_text

from nightjar.linkwatch import evaluate, parse_ping, parse_router_snapshot
from nightjar.shell import Result

IFACES = ("eth0", "eth1", "eth2")


def sample(router=None, wifi=True, loss=0.0, avg=5.0):
    return {"router": router, "wifi": {"connected": wifi}, "ping": {"loss_pct": loss, "avg_ms": avg}}


class TestSnapshotParsing:
    def test_parses_links_and_meta(self):
        parsed = parse_router_snapshot(snapshot_text(), IFACES)
        assert parsed["boot_id"] == "bootid-1"
        assert parsed["links"]["eth0"]["speed"] == 1000
        assert parsed["links"]["eth2"]["carrier"] == 1

    def test_incomplete_snapshot_is_an_error_not_a_partial_reading(self):
        # Two of three ports must not read as "everything else is fine".
        text = snapshot_text(ifaces=("eth0", "eth1"))
        try:
            parse_router_snapshot(text, IFACES)
        except ValueError as exc:
            assert "incomplete" in str(exc)
        else:
            raise AssertionError("expected ValueError")

    def test_missing_boot_id_is_rejected(self):
        text = "\n".join(l for l in snapshot_text().splitlines() if not l.startswith("META"))
        try:
            parse_router_snapshot(text, IFACES)
        except ValueError:
            return
        raise AssertionError("expected ValueError")

    def test_absurd_temperature_is_dropped(self):
        text = snapshot_text() + "\nTEMP\tsoc\t250000"
        assert parse_router_snapshot(text, IFACES)["temperatures_c"] == {}

    def test_ping_parser(self):
        text = ("3 packets transmitted, 3 received, 0% packet loss\n"
                "rtt min/avg/max/mdev = 1.100/2.500/9.000/1.2 ms")
        assert parse_ping(text) == {"loss_pct": 0.0, "avg_ms": 2.5, "max_ms": 9.0}

    def test_ping_parser_on_garbage(self):
        assert parse_ping("connect: network is unreachable")["loss_pct"] is None


class TestEvaluate:
    def test_healthy_produces_nothing(self):
        issues, streaks = evaluate(sample(parse_router_snapshot(snapshot_text(), IFACES)), {}, _cfg())
        assert issues == {} and set(streaks.values()) == {0}

    def test_wan_carrier_loss(self):
        router = parse_router_snapshot(snapshot_text(wan_carrier=0), IFACES)
        issues, _ = evaluate(sample(router), {}, _cfg())
        assert "wan_down" in issues

    def test_wan_renegotiated_down_is_an_issue_although_nothing_is_down(self):
        router = parse_router_snapshot(snapshot_text(wan_speed=100), IFACES)
        issues, _ = evaluate(sample(router), {}, _cfg())
        assert "wan_slow" in issues and "100" in issues["wan_slow"]

    def test_lan_renegotiated_to_100mbps_is_the_incident_that_motivated_this(self):
        text = "META\tb\t1\tx\nLINK\teth0\t1\t1000\t0\t0\nLINK\teth1\t1\t2500\t0\t0\nLINK\teth2\t1\t100\t0\t0"
        issues, _ = evaluate(sample(parse_router_snapshot(text, IFACES)), {}, _cfg())
        assert issues["lan_slow_eth2"].startswith("LAN eth2 renegotiated to 100 Mbps")

    def test_no_lan_carrier(self):
        text = "META\tb\t1\tx\nLINK\teth0\t1\t1000\t0\t0\nLINK\teth1\t0\t-1\t0\t0\nLINK\teth2\t0\t-1\t0\t0"
        issues, _ = evaluate(sample(parse_router_snapshot(text, IFACES)), {}, _cfg())
        assert "lan_down" in issues

    def test_a_single_dropped_ping_is_not_an_outage(self):
        _, streaks = evaluate(sample(loss=100.0), {}, _cfg())
        assert streaks["gateway_loss"] == 1
        issues, _ = evaluate(sample(loss=100.0), {"gateway_loss": 1}, _cfg())
        assert "gateway_loss" in issues

    def test_latency_needs_one_more_round_than_loss(self):
        issues, _ = evaluate(sample(avg=500.0), {}, _cfg())
        assert "gateway_latency" not in issues
        issues, _ = evaluate(sample(avg=500.0), {"gateway_latency": 1}, _cfg())
        assert "gateway_latency" not in issues
        issues, _ = evaluate(sample(avg=500.0), {"gateway_latency": 2}, _cfg())
        assert "gateway_latency" in issues

    def test_unreachable_router_is_reported_not_guessed_around(self):
        issues, streaks = evaluate(sample(None), {"router_unreachable": 1}, _cfg())
        assert "router_unreachable" in issues


def _cfg():
    from pathlib import Path

    from conftest import make_config

    return make_config(Path("/tmp/nonexistent-nightjar-test"))


class TestObserveCarriesForwardUnprovenFaults:
    """Missing telemetry must never be reported as a recovery."""

    def _observe(self, config, remote, ping):
        from nightjar.linkwatch import observe

        return observe(config,
                       ssh_runner=lambda *a, **k: remote,
                       command_runner=lambda *a, **k: ping)

    def test_a_fault_survives_a_round_that_could_not_measure_it(self, tmp_path):
        from conftest import make_config

        config = make_config(tmp_path)
        good_ping = Result(0, "0% packet loss\nrtt min/avg/max/mdev = 1/2/3/1 ms", "")
        first = self._observe(config, Result(0, snapshot_text(wan_carrier=0), ""), good_ping)
        assert "wan_down" in first["issues"]

        # Next round: the router is unreachable. No data is not proof of health.
        second = self._observe(config, Result(255, "", "ssh: connect failed"), good_ping)
        assert "wan_down" in second["issues"]

        # And only a real reading of the port coming back clears it.
        third = self._observe(config, Result(0, snapshot_text(), ""), good_ping)
        assert "wan_down" not in third["issues"]
