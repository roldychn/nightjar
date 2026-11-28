from __future__ import annotations

import textwrap

import pytest
from conftest import make_config

from nightjar.config import ConfigError, env_values, load

GOOD = textwrap.dedent("""
    [router]
    host = "192.0.2.1"
    lan_ifaces = ["eth1", "eth2"]

    [guard]
    services = ["dnsmasq"]
    signals = ["wan", "lan", "dns", "internet", "dnsmasq"]

    [model]
    endpoint = "http://127.0.0.1:9/v1"
    model = "m"

    [[probe.sites]]
    name = "alpha"
    url = "https://alpha.example/"
    title_marker = "Alpha"
    body_marker = "alpha"

    [watch]
    state_dir = "%(state)s"
""")


def write(tmp_path, body: str):
    path = tmp_path / "config.toml"
    path.write_text(body % {"state": tmp_path / "state"}, encoding="utf-8")
    return path


class TestValidation:
    def test_a_good_config_loads(self, tmp_path):
        config = load(write(tmp_path, GOOD))
        assert config.router.host == "192.0.2.1"
        assert config.guard.services == ("dnsmasq",)

    def test_a_missing_file_is_a_clear_error(self, tmp_path):
        with pytest.raises(ConfigError, match="not found"):
            load(tmp_path / "nope.toml")

    def test_no_router_host_is_refused_rather_than_guessed(self, tmp_path):
        with pytest.raises(ConfigError, match="host"):
            load(write(tmp_path, GOOD.replace('host = "192.0.2.1"', 'host = ""')))

    def test_no_probe_sites_is_refused(self, tmp_path):
        # A watchdog with no truth probes is a link monitor wearing a costume.
        with pytest.raises(ConfigError, match="probe.sites"):
            load(write(tmp_path, GOOD.split("[[probe.sites]]")[0] + GOOD.split("[watch]")[1].join(["[watch]", ""])))

    def test_a_restartable_service_must_also_be_a_monitored_signal(self, tmp_path):
        with pytest.raises(ConfigError, match="signals"):
            load(write(tmp_path, GOOD.replace('services = ["dnsmasq"]', 'services = ["ghost"]')))

    def test_wan_and_lan_must_not_overlap(self, tmp_path):
        with pytest.raises(ConfigError, match="lan_iface"):
            load(write(tmp_path, GOOD.replace('lan_ifaces = ["eth1", "eth2"]',
                                              'lan_ifaces = ["eth0", "eth2"]')))

    def test_duplicate_site_names_are_refused(self, tmp_path):
        body = GOOD + '\n[[probe.sites]]\nname = "alpha"\nurl = "https://beta.example/"\n' \
                      'title_marker = "B"\nbody_marker = "b"\n'
        with pytest.raises(ConfigError, match="unique"):
            load(write(tmp_path, body))

    def test_a_service_name_that_is_not_a_shell_word_is_refused(self, tmp_path):
        # These names reach the router's ash script.
        with pytest.raises(ConfigError, match="a-z0-9"):
            load(write(tmp_path, GOOD.replace('services = ["dnsmasq"]', 'services = ["dnsmasq; rm -rf /"]')
                             .replace('signals = ["wan", "lan", "dns", "internet", "dnsmasq"]',
                                      'signals = ["wan", "dnsmasq; rm -rf /"]')))


class TestModelEndpointIsDefaultDeny:
    """Fault telemetry, device names and traffic patterns stay home by default."""

    def test_loopback_is_fine(self, tmp_path):
        load(write(tmp_path, GOOD))

    def test_a_remote_endpoint_is_refused_without_opt_in(self, tmp_path):
        with pytest.raises(ConfigError, match="not loopback"):
            load(write(tmp_path, GOOD.replace("http://127.0.0.1:9/v1", "https://api.example.com/v1")))

    def test_opt_in_still_requires_tls(self, tmp_path):
        base = GOOD.replace('model = "m"', 'model = "m"\nallow_remote = true')
        with pytest.raises(ConfigError, match="https"):
            load(write(tmp_path, base.replace("http://127.0.0.1:9/v1", "http://api.example.com/v1")))
        # ...and https plus an explicit opt-in is what we accept.
        load(write(tmp_path, base.replace("http://127.0.0.1:9/v1", "https://api.example.com/v1")))

    def test_an_observe_only_config_may_leave_the_model_blank(self, tmp_path):
        # A user who wants the watchdog but not the agent should not have to
        # invent a model name; the agent side is what refuses to run.
        from nightjar.agent import ModelClient

        config = load(write(tmp_path, GOOD.replace('model = "m"', 'model = ""')))
        assert config.model.model == ""
        with pytest.raises(ConfigError, match="model is required"):
            ModelClient("http://127.0.0.1:9/v1", "")

    def test_the_key_can_be_read_from_a_named_environment_variable(self, tmp_path):
        import os

        body = GOOD.replace('model = "m"', 'model = "m"\napi_key_env = "NIGHTJAR_TEST_KEY"')
        os.environ["NIGHTJAR_TEST_KEY"] = "k"
        try:
            assert load(write(tmp_path, body)).model.api_key == "k"
        finally:
            del os.environ["NIGHTJAR_TEST_KEY"]


class TestSecrets:
    def test_token_comes_from_the_environment(self, tmp_path):
        config = make_config(tmp_path)
        import os

        os.environ["TELEGRAM_BOT_TOKEN"] = "s3cret"
        try:
            values = env_values(config.notify)
            assert values["TELEGRAM_BOT_TOKEN"] == "s3cret"
        finally:
            del os.environ["TELEGRAM_BOT_TOKEN"]

    def test_token_can_come_from_a_dotenv_file(self, tmp_path):
        from dataclasses import replace

        from nightjar.config import NotifyConfig

        env = tmp_path / "bot.env"
        env.write_text('export TELEGRAM_BOT_TOKEN="tok"\nNIGHTJAR_CHAT_ID=42\n# comment\n', encoding="utf-8")
        notify = replace(NotifyConfig(), env_file=str(env))
        values = env_values(notify)
        assert values == {"TELEGRAM_BOT_TOKEN": "tok", "NIGHTJAR_CHAT_ID": "42"}

    def test_a_missing_dotenv_is_not_fatal(self, tmp_path):
        from dataclasses import replace

        from nightjar.config import NotifyConfig

        values = env_values(replace(NotifyConfig(), env_file=str(tmp_path / "absent")))
        assert values["TELEGRAM_BOT_TOKEN"] == ""

    def test_the_key_can_be_read_from_a_named_environment_variable(self, tmp_path):
        import os

        body = GOOD.replace('model = "m"', 'model = "m"\napi_key_env = "NIGHTJAR_TEST_KEY"')
        os.environ["NIGHTJAR_TEST_KEY"] = "k"
        try:
            assert load(write(tmp_path, body)).model.api_key == "k"
        finally:
            del os.environ["NIGHTJAR_TEST_KEY"]
