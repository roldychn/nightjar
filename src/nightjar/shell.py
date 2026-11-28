"""Process and transport helpers.

Only two things here are security-relevant and both are deliberate:

* ``ssh`` builds the argument vector itself and passes the remote command as a
  single argv element. No user-supplied text is ever concatenated into the
  local command line.
* every runner returns ``{code, out, err}`` instead of raising, because the
  watchdog's job is to describe a broken network, not to crash on one.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass

from .config import RouterConfig


@dataclass(frozen=True)
class Result:
    code: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.code == 0


def run(argv: Sequence[str], timeout: float = 10, env: dict[str, str] | None = None) -> Result:
    try:
        proc = subprocess.run(
            list(argv), capture_output=True, text=True, timeout=timeout,
            env={**os.environ, "LC_ALL": "C", **(env or {})},
        )
    except subprocess.TimeoutExpired:
        return Result(-1, "", f"timeout after {timeout}s")
    except OSError as exc:
        return Result(-1, "", f"{type(exc).__name__}: {exc}")
    return Result(proc.returncode, proc.stdout, proc.stderr[-1500:])


def ssh_argv(config: RouterConfig, remote_command: str, extra: Sequence[str] = ()) -> list[str]:
    """Build an ssh invocation with the remote command kept as one argv element."""
    return [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=4",
        "-o", "ServerAliveInterval=3",
        "-o", "ServerAliveCountMax=1",
        "-o", "LogLevel=ERROR",
        *extra,
        "-p", str(config.ssh_port),
        config.ssh_target,
        remote_command,
    ]


def ssh(config: RouterConfig, remote_command: str, timeout: float = 12) -> Result:
    return run(ssh_argv(config, remote_command), timeout=timeout)


def curl_code(url: str, timeout: float = 10) -> str:
    """HTTP status of ``url`` with no proxy, or ``000``.

    ``000`` is a real answer, not an absence: it means the TCP/HTTP attempt
    produced nothing at all, which is exactly how a dead egress node presents.
    """
    result = run([
        "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
        "--noproxy", "*", "--max-time", str(int(timeout)), url,
    ], timeout=timeout + 5)
    return result.out.strip() or "000"


def download_speed(url: str, timeout: float = 30) -> float:
    """Downlink in Mbps, or -1 when the probe itself failed."""
    result = run([
        "curl", "-s", "-o", "/dev/null", "--noproxy", "*",
        "--max-time", str(int(timeout)), "-w", "%{speed_download}", url,
    ], timeout=timeout + 5)
    try:
        return float(result.out.strip()) * 8 / 1e6
    except ValueError:
        return -1.0


def http_get(url: str, timeout: float = 7, max_bytes: int = 96 * 1024):
    """Fetch without proxies so the probe measures the path the user uses.

    Returns ``(status, final_url, body, headers)``. HTTP error pages are
    returned rather than raised: a 403 page is evidence, not an exception.
    """
    import urllib.error
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, headers={"User-Agent": "nightjar/0.1 (+https://github.com/roldychn/nightjar)"})
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:      # a 4xx/5xx is data
        response = exc
    with response:
        body = response.read(max_bytes).decode("utf-8", errors="replace")
        headers = {k.lower(): v for k, v in response.headers.items()}
        return int(getattr(response, "status", getattr(response, "code", 0))), response.geturl(), body, headers
