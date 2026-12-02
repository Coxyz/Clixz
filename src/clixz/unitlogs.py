"""The journal of a host unit, for ``clixz-inspect`` (2.7).

A unit's logs are read only when its own ``unit.yaml`` says ``logs: true``:
the operator opens them by hand, as ``docker.logs`` does for containers. Every
argument is untrusted here (it comes from the MCP), so the name, ``tail`` and
``since`` are checked again, the descriptor is reread without following a link
(:func:`clixz.units.read_logs_flag`), and journalctl only ever receives unit
names that passed ``SYSTEMD_UNIT_RE`` after ``-u``.
"""

from __future__ import annotations

import subprocess

from . import runtime
from .config import Config
from .units import UNIT_NAME_RE, read_logs_flag

JOURNALCTL = "/usr/bin/journalctl"
TIMEOUT = 30
# Fixed: nothing of the caller's, nor of the account's, environment reaches journalctl.
ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": ""}


class LogsRefused(ValueError):
    """The logs are not given. The message is caller-facing: it never holds a file content."""


def _opt_in(config: Config, name: str) -> str:
    # The configured units.dir: on a host where it is not /opt/units, the hint must still lead somewhere.
    return (f"logs not allowed for {name}: only the operator opens them, by hand, "
            f"with `logs: true` in {config.units.dir}/{name}/unit.yaml")


def unit_logs(config: Config, name: object, *, tail: object = None, since: object = None,
              run=None, binary: str = JOURNALCTL) -> dict:
    # `run` defaults to subprocess.run, looked up at call time so a test can patch it.
    run = run or subprocess.run
    if not isinstance(name, str) or not UNIT_NAME_RE.fullmatch(name):
        raise LogsRefused(f"invalid unit name: {name!r}"[:200])
    try:
        tail_n = runtime.bounded_int(tail, "tail", runtime.DEFAULT_TAIL, runtime.MAX_TAIL)
        since_s = runtime.bounded_int(since, "since", None, runtime.MAX_SINCE)
    except ValueError as exc:
        raise LogsRefused(str(exc)) from None
    try:
        allowed, units = read_logs_flag(config.units.dir, name)
    except ValueError:
        # Whatever is wrong with the folder, the answer is the same and says nothing of its content.
        raise LogsRefused(_opt_in(config, name)) from None
    if not allowed:
        raise LogsRefused(_opt_in(config, name))

    argv = [binary]
    for unit in units:
        argv += ["-u", unit]
    argv += ["-n", str(tail_n)]
    if since_s is not None:
        argv += ["--since", f"-{since_s}s"]
    argv += ["-o", "short-iso", "--no-pager", "-q"]
    try:
        done = run(argv, capture_output=True, timeout=TIMEOUT, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        # The type of failure only: neither the output nor an error text is passed on.
        raise LogsRefused("journal unavailable") from None
    if done.returncode != 0:
        raise LogsRefused("journal unavailable")
    text = done.stdout.decode("utf-8", errors="replace") if isinstance(done.stdout, bytes) else ""
    view = runtime.bounded_lines(text, runtime.Redactor(None))
    return {"ok": True, "name": name, "units": list(units), "tail": tail_n, "since": since_s, **view}
