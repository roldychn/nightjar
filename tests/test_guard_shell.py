"""The guard is the trust boundary, so it is tested as one.

These run the real ``router/nightjar-guard`` under busybox ash (the shell that
will execute it on the router — not bash, which would let POSIX violations
pass) against a throwaway root, with ``NIGHTJAR_GUARD_INITD`` pointed at a stub
so the tests can see exactly which start commands were invoked.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

GUARD = Path(__file__).resolve().parents[1] / "router" / "nightjar-guard"
ASH = next((str(p) for p in ["/usr/bin/busybox", shutil.which("busybox") if shutil.which("busybox") else ""]
            if p and Path(p).exists()), None)


def shell():
    if ASH:
        return [ASH, "ash"]
    return ["/bin/sh"]


@pytest.fixture
def root(tmp_path):
    (tmp_path / "ram").mkdir()
    (tmp_path / "init.d").mkdir()
    (tmp_path / "events").mkdir(parents=True)
    (tmp_path / "disk").mkdir()
    (tmp_path / "mounts").write_text(f"/dev/test {tmp_path}/disk ext4 rw 0 0\n")
    return tmp_path


def write_checks(root: Path, body: str) -> Path:
    path = root / "checks.sh"
    path.write_text(body, encoding="utf-8")
    return path


def stub_initd(root: Path, service: str, exit_code: int = 0) -> Path:
    script = root / "init.d" / service
    script.write_text(
        f"#!/bin/sh\n"
        f"if [ \"$1\" = start ]; then echo start >> '{root}/calls.log'; exit {exit_code}; fi\n"
        f"exit 0\n", encoding="utf-8")
    script.chmod(0o755)
    return script


def env_for(root: Path, **extra) -> dict:
    env = {
        "PATH": os.environ.get("PATH", "/bin:/usr/bin"),
        "NIGHTJAR_GUARD_ENV": "/dev/null",
        "NIGHTJAR_GUARD_RAM": str(root / "ram"),
        "NIGHTJAR_GUARD_DISK": str(root / "disk"),
        "NIGHTJAR_GUARD_MOUNTS": str(root / "mounts"),
        "NIGHTJAR_GUARD_SIGNALS": "wan lan dns internet",
        "NIGHTJAR_GUARD_SERVICES": "myprobe",
        "NIGHTJAR_GUARD_DEBOUNCE": "0",
        "NIGHTJAR_GUARD_COOLDOWN": "1800",
        "NIGHTJAR_GUARD_CHECKS": str(root / "checks.sh"),
        "NIGHTJAR_GUARD_INITD": str(root / "init.d"),
        "NIGHTJAR_GUARD_LOCK": str(root / "guard.lock"),
        "NIGHTJAR_GUARD_ACT_LOCK": str(root / "act.lock"),
        "NIGHTJAR_GUARD_FLAG": str(root / "fault.flag"),
    }
    env.update(extra)
    return env


def guard(root: Path, *args: str, **extra) -> subprocess.CompletedProcess:
    return subprocess.run([*shell(), str(GUARD), *args], env=env_for(root, **extra),
                          capture_output=True, text=True, timeout=30)


ALWAYS_FAULTY = "bad_myprobe() { return 0; }\n"
NEVER_FAULTY = "bad_myprobe() { return 1; }\n"
FLAGGED = "bad_myprobe() { [ -f \"$NIGHTJAR_GUARD_FLAG\" ]; }\n"
# The built-in wan/lan/dns/internet probes would run real nslookup and ping on
# the test host, so every test pins them healthy and drives only myprobe.
CLEAR = "".join(f"bad_{s}() {{ return 1; }}\n" for s in ("wan", "lan", "dns", "internet"))


def check_file(body: str) -> str:
    return CLEAR + body


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


class TestFacts:
    def test_everything_clear_when_checks_pass(self, root):
        write_checks(root, check_file(NEVER_FAULTY))
        out = guard(root, "facts").stdout.split()
        assert out == ["wan", "clear", "lan", "clear", "dns", "clear", "internet", "clear",
                       "myprobe", "clear"]

    def test_faulty_service_reports_fault(self, root):
        write_checks(root, check_file(ALWAYS_FAULTY))
        assert "myprobe fault" in guard(root, "facts").stdout

    def test_an_unimplemented_signal_is_healthy_never_down(self, root):
        # An operator who adds a signal without writing its check must not get
        # a restart summoned for it.
        write_checks(root, check_file(NEVER_FAULTY))
        out = guard(root, "facts", NIGHTJAR_GUARD_SIGNALS="wan made_up").stdout
        assert "made_up clear" in out


class TestScanAndDebounce:
    def test_a_fault_younger_than_the_debounce_publishes_nothing(self, root):
        write_checks(root, check_file(ALWAYS_FAULTY))
        guard(root, "scan", NIGHTJAR_GUARD_DEBOUNCE="3600")
        assert guard(root, "active").stdout.strip() == ""
        assert guard(root, "events").stdout.strip() == ""

    def test_a_persistent_fault_publishes_an_incident(self, root):
        write_checks(root, check_file(ALWAYS_FAULTY))
        guard(root, "scan")
        active = guard(root, "active").stdout.strip()
        assert active.endswith(".myprobe") and boot_id() in active
        assert guard(root, "events").stdout.strip() == f"{active}\tmyprobe"

    def test_the_same_fault_does_not_publish_a_second_incident(self, root):
        write_checks(root, check_file(ALWAYS_FAULTY))
        guard(root, "scan")
        first = guard(root, "events").stdout
        guard(root, "scan")
        guard(root, "scan")
        assert guard(root, "events").stdout == first
        assert len(guard(root, "active").stdout.split()) == 1

    def test_a_healed_fault_clears_its_active_incident(self, root):
        write_checks(root, check_file(FLAGGED))
        flag = Path(env_for(root)["NIGHTJAR_GUARD_FLAG"])
        flag.touch()
        guard(root, "scan")
        assert guard(root, "active").stdout.strip()
        flag.unlink()
        guard(root, "scan")
        assert guard(root, "active").stdout.strip() == ""

    def test_events_never_lists_receipt_files(self, root):
        write_checks(root, check_file(ALWAYS_FAULTY))
        stub_initd(root, "myprobe")
        guard(root, "scan")
        incident = guard(root, "active").stdout.strip()
        guard(root, "apply", "myprobe", incident)
        listed = guard(root, "events").stdout.splitlines()
        assert all(not line.endswith(".done") and ".done" not in line for line in listed)


class TestApplyGates:
    def open_incident(self, root):
        write_checks(root, check_file(ALWAYS_FAULTY))
        stub_initd(root, "myprobe")
        guard(root, "scan")
        return guard(root, "active").stdout.strip()

    def test_a_service_outside_the_policy_is_a_usage_error(self, root):
        incident = self.open_incident(root)
        result = guard(root, "apply", "dropbear", incident.replace(".myprobe", ".dropbear"))
        assert result.returncode == 2
        assert not (root / "calls.log").exists()

    def test_an_id_from_another_signal_is_refused(self, root):
        self.open_incident(root)
        assert guard(root, "apply", "myprobe", "1700000000.abc.wan").returncode == 2

    def test_shell_metacharacters_in_the_id_are_refused(self, root):
        # The id is untrusted input from a machine running a language model.
        self.open_incident(root)
        for evil in ["1.$(touch /tmp/pwned).myprobe", "1.a;touch /tmp/pwned.myprobe",
                     "1.a`touch /tmp/pwned`.myprobe", "", "1.a.myprobe && rm -rf /"]:
            assert guard(root, "apply", "myprobe", evil).returncode == 2
        assert not Path("/tmp/pwned").exists()

    def test_a_fault_that_is_not_open_is_stale(self, root):
        write_checks(root, check_file(ALWAYS_FAULTY))
        stub_initd(root, "myprobe")
        assert guard(root, "apply", "myprobe", "1700000000.deadbeef.myprobe").stdout.strip() == "stale"
        assert not (root / "calls.log").exists()

    def test_a_valid_repair_starts_the_service_once(self, root):
        incident = self.open_incident(root)
        assert guard(root, "apply", "myprobe", incident).stdout.strip() == "started"
        assert (root / "calls.log").read_text().strip() == "start"

    def test_replaying_the_same_incident_replays_the_receipt_not_the_restart(self, root):
        # Two agents, or one agent after a crash: the router must not be
        # restarted twice because two callers wanted credit for the fix.
        incident = self.open_incident(root)
        guard(root, "apply", "myprobe", incident)
        assert guard(root, "apply", "myprobe", incident).stdout.strip() == "started"
        assert (root / "calls.log").read_text().splitlines() == ["start"]

    def test_a_service_that_healed_by_itself_is_not_restarted(self, root):
        incident = self.open_incident(root)
        # Flip the check healthy without clearing the incident book.
        write_checks(root, check_file(NEVER_FAULTY))
        assert guard(root, "apply", "myprobe", incident).stdout.strip() == "already_recovered"
        # The whole point of the re-check: the init script was never touched.
        assert not (root / "calls.log").exists()

    def test_cooldown_blocks_a_second_restart_of_the_same_service(self, root):
        incident = self.open_incident(root)
        guard(root, "apply", "myprobe", incident)
        # A genuinely new incident for the same service, inside the cooldown.
        ram = root / "ram"
        new_id = "1700000002." + boot_id() + ".myprobe"
        (ram / "myprobe.active").write_text(new_id)
        assert guard(root, "apply", "myprobe", new_id).stdout.strip() == "cooldown"
        assert len((root / "calls.log").read_text().splitlines()) == 1

    def test_the_cooldown_expires(self, root):
        incident = self.open_incident(root)
        guard(root, "apply", "myprobe", incident)
        (root / "disk" / "myprobe.last").write_text("1")          # ancient attempt
        new_id = "1700000003." + boot_id() + ".myprobe"
        (root / "ram" / "myprobe.active").write_text(new_id)
        assert guard(root, "apply", "myprobe", new_id).stdout.strip() == "started"

    def test_a_failed_start_is_reported_as_start_failed(self, root):
        write_checks(root, check_file(ALWAYS_FAULTY))
        stub_initd(root, "myprobe", exit_code=1)
        guard(root, "scan")
        incident = guard(root, "active").stdout.strip()
        assert guard(root, "apply", "myprobe", incident).stdout.strip() == "start_failed"

    def test_without_the_persistent_store_the_guard_refuses_to_act(self, root):
        # A cooldown that forgets itself on reboot is no cooldown at all: the
        # guard would restart the service forever. Refuse instead.
        incident = self.open_incident(root)
        (root / "disk" / "myprobe.last").write_text("1")
        result = guard(root, "apply", "myprobe", incident,
                       NIGHTJAR_GUARD_DISK=str(root / "not-mounted"))
        assert result.stdout.strip() == "no_persistent_guard"

    def test_the_guard_holds_a_lock_so_the_routers_own_watchdog_is_not_fought(self, root, monkeypatch):
        incident = self.open_incident(root)
        import fcntl

        act_lock = root / "act.lock"
        act_lock.touch()
        handle = act_lock.open("w")
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            assert guard(root, "apply", "myprobe", incident).stdout.strip() == "busy"
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
            handle.close()


class TestOperatorOverrides:
    def test_a_sourced_check_replaces_the_builtin(self, root):
        # The last definition wins, so the operator override goes last: this is
        # the mechanism that keeps vendor quirks out of the shipped script.
        write_checks(root, CLEAR + "bad_wan() { return 0; }\n" + NEVER_FAULTY)
        assert "wan fault" in guard(root, "facts").stdout

    def test_the_operator_environment_file_is_read(self, root):
        env_file = root / "env.sh"
        env_file.write_text('NIGHTJAR_GUARD_SERVICES="other"\n')
        write_checks(root, CLEAR + "bad_other() { return 0; }\n")
        out = guard(root, "facts", NIGHTJAR_GUARD_ENV=str(env_file), NIGHTJAR_GUARD_SERVICES="").stdout
        assert "other fault" in out

@pytest.mark.parametrize("disk_kind", ["empty", "unmounted", "tmpfs", "readonly", "root"])
def test_unusable_storage_never_starts(root, disk_kind):
    incident = TestApplyGates().open_incident(root)
    extra = {}
    if disk_kind == "empty":
        extra["NIGHTJAR_GUARD_DISK"] = ""
    else:
        mount = "/" if disk_kind == "root" else str(root / "disk")
        fs = "tmpfs" if disk_kind == "tmpfs" else "ext4"
        opts = "ro" if disk_kind == "readonly" else "rw"
        (root / "mounts").write_text("" if disk_kind == "unmounted" else
                                   f"/dev/test {mount} {fs} {opts} 0 0\n")
    assert guard(root, "apply", "myprobe", incident, **extra).stdout.strip() == "no_persistent_guard"
    assert not (root / "calls.log").exists()


def test_subdirectory_and_reboot_replay(root):
    sub = root / "disk" / "nightjar"
    sub.mkdir()
    write_checks(root, check_file(ALWAYS_FAULTY))
    stub_initd(root, "myprobe")
    extra = {"NIGHTJAR_GUARD_DISK": str(sub)}
    guard(root, "scan", **extra)
    incident = guard(root, "active", **extra).stdout.strip()
    assert guard(root, "apply", "myprobe", incident, **extra).stdout.strip() == "started"
    shutil.rmtree(root / "ram")
    assert guard(root, "apply", "myprobe", incident, **extra).stdout.strip() == "started"
    guard(root, "scan", **extra)
    new_id = "1700000002." + boot_id() + ".myprobe"
    (root / "ram" / "myprobe.active").write_text(new_id)
    assert guard(root, "apply", "myprobe", new_id, **extra).stdout.strip() == "cooldown"
    assert (root / "calls.log").read_text().splitlines() == ["start"]


@pytest.mark.parametrize("carrier,expected", [("0", "fault"), ("1", "clear"), ("missing", "fault")])
def test_builtin_wan_carrier(root, carrier, expected):
    # Intercept only the sysfs read, retaining the actual built-in predicate.
    write_checks(root, """cat() {
        case "$1" in
            /sys/class/net/*/carrier) [ "$CARRIER" != missing ] || return 1; echo "$CARRIER";;
            *) /bin/cat "$@";;
        esac
    }
    """)
    out = guard(root, "facts", NIGHTJAR_GUARD_SIGNALS="wan", NIGHTJAR_GUARD_SERVICES=" ",
                CARRIER=carrier)
    assert out.returncode == 0 and out.stdout.strip() == f"wan {expected}"
