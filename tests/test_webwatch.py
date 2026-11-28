from __future__ import annotations

import datetime as dt
import json

from nightjar.config import Site
from nightjar.shell import Result
from nightjar.webwatch import classify, device_totals, interval_delta, probe

SITE = Site("alpha", "https://alpha.example/page", "Alpha", "alpha body")


def body(title="Alpha", extra="alpha body and more"):
    return f"<html><head><title>{title}</title></head><body>{extra}</body></html>"


class TestClassify:
    def test_ok(self):
        assert classify(200, SITE.url, body(), {}, SITE)["status"] == "ok"

    def test_a_200_that_is_not_the_page_is_not_ok(self):
        # A captive portal answers 200 with a login form. Calling that "up" is
        # how a watchdog ends up insisting the network is fine while the user
        # cannot load anything.
        assert classify(200, SITE.url, "<html><title>Login</title><p>wifi login</p></html>",
                        {}, SITE)["status"] == "unexpected_content"

    def test_missing_body_marker_is_not_ok(self):
        assert classify(200, SITE.url, body(extra="nothing relevant"), {}, SITE)["status"] \
            == "unexpected_content"

    def test_redirect_off_site_is_not_ok(self):
        assert classify(200, "https://other.example/", body(), {}, SITE)["status"] == "unexpected_content"

    def test_cloudflare_interstitial_is_a_challenge_not_an_outage(self):
        # Different diagnosis, different advice: this is upstream bot-walling.
        assert classify(200, SITE.url, body(title="Just a moment..."),
                        {"cf-mitigated": "challenge"}, SITE)["status"] == "challenge"

    def test_http_error(self):
        assert classify(503, SITE.url, "", {}, SITE)["status"] == "http_error"

    def test_headers_are_case_insensitive(self):
        assert classify(200, SITE.url, body(title="Just a moment..."),
                        {"CF-Mitigated": "challenge"}, SITE)["status"] == "challenge"

    def test_probe_never_raises_on_a_transport_failure(self):
        def boom(url, timeout):
            raise OSError("connection reset")

        row = probe(SITE, fetcher=boom)
        assert row["status"] == "network_error" and "OSError" in row["error"]


class TestDeviceAccounting:
    def _payload(self, boot="boot-1", rx=1000, tx=500):
        table = {"columns": ["mac", "rx_bytes", "tx_bytes"],
                 "data": [["AA:BB:CC:DD:EE:FF", rx, tx]]}
        return "\n".join([boot, json.dumps(table), "AA:BB:CC:DD:EE:FF 192.0.2.9 laptop"])

    def test_counts_are_labelled_from_dhcp(self):
        runner = lambda *_a, **_k: Result(0, self._payload(), "")
        usage = device_totals(_config(), runner)
        assert usage["boot"] == "boot-1"
        assert usage["devices"]["AA:BB:CC:DD:EE:FF"]["name"] == "laptop (192.0.2.9)"

    def test_a_failed_ssh_is_reported_not_raised(self):
        usage = device_totals(_config(), lambda *_a, **_k: Result(255, "", "ssh failed"))
        assert "error" in usage

    def test_garbage_payload_is_reported_not_raised(self):
        usage = device_totals(_config(), lambda *_a, **_k: Result(0, "boot\nnot json\n", ""))
        assert "error" in usage

    def test_delta_between_two_readings(self):
        old = {"boot": "b", "devices": {"m": {"name": "n", "up": 100, "down": 200}}}
        new = {"boot": "b", "devices": {"m": {"name": "n", "up": 300, "down": 200}}}
        now = dt.datetime.now().astimezone().isoformat()
        rows = interval_delta(old, new, now, now)["devices_by_usage"]
        assert rows == [{"name": "n", "mac": "m", "up": 200, "down": 0}]

    def test_no_delta_across_a_reboot(self):
        # Counters reset to zero on reboot; the naive diff would blame whoever
        # was downloading at that moment for downloading nothing.
        old = {"boot": "a", "devices": {"m": {"name": "n", "up": 100, "down": 200}}}
        new = {"boot": "b", "devices": {"m": {"name": "n", "up": 10, "down": 5}}}
        now = dt.datetime.now().astimezone().isoformat()
        assert interval_delta(old, new, now, now) == {}

    def test_no_negative_deltas(self):
        old = {"boot": "b", "devices": {"m": {"name": "n", "up": 900, "down": 0}}}
        new = {"boot": "b", "devices": {"m": {"name": "n", "up": 100, "down": 0}}}
        now = dt.datetime.now().astimezone().isoformat()
        assert interval_delta(old, new, now, now) == {}


class TestObserveStreaks:
    def test_a_challenged_page_does_not_become_an_alert(self, tmp_path):
        from conftest import make_config

        from nightjar.webwatch import observe

        config = make_config(tmp_path)

        def fetcher(url, timeout):
            return 200, url, "<title>Just a moment...</title>", {"cf-mitigated": "challenge"}

        first = observe(config, fetcher=fetcher,
                        ssh_runner=lambda *_a, **_k: Result(0, "b\n{\"columns\":[],\"data\":[]}\n", ""))
        assert all(s == 0 for s in first["row"]["streaks"].values())

    def test_streaks_reset_after_a_long_gap(self, tmp_path):
        # Nobody was watching: stale streaks would either re-alert on an old
        # fault or hide a new one.
        from conftest import make_config

        from nightjar.state import write_json
        from nightjar.webwatch import observe

        config = make_config(tmp_path)
        stale = dt.datetime.now().astimezone() - dt.timedelta(hours=3)
        write_json(config.watch.root / "web-latest.json",
                   {"time": stale.isoformat(timespec="seconds"), "streaks": {"alpha": 5, "beta": 5},
                    "usage": {"boot": "b", "devices": {}}})

        def fetcher(url, timeout):
            raise OSError("dead")

        result = observe(config, fetcher=fetcher,
                         ssh_runner=lambda *_a, **_k: Result(1, "", "nope"))
        assert result["row"]["streaks"]["alpha"] == 1


def _config():
    from pathlib import Path

    from conftest import make_config

    return make_config(Path("/tmp/nonexistent-nightjar-test"))
