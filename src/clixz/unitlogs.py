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
import threading

from . import runtime
from .config import Config
from .units import UNIT_NAME_RE, read_logs_flag

JOURNALCTL = "/usr/bin/journalctl"
TIMEOUT = 30
# What is read of journalctl's output, at most. Every line the answer can hold fits: MAX_TAIL lines
# of MAX_LINE characters of at most 4 bytes in UTF-8 (8 MB). Past it lines are longer than shown
# anyway, and clixz-inspect must not hold an unbounded output in memory: the oldest bytes are
# dropped (the tail is what was asked for) and the answer marked truncated.
MAX_JOURNAL_BYTES = runtime.MAX_TAIL * runtime.MAX_LINE * 4
_CHUNK = 64 * 1024
# Fixed: nothing of the caller's, nor of the account's, environment reaches journalctl.
ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": ""}


class LogsRefused(ValueError):
    """The logs are not given. The message is caller-facing: it never holds a file content."""


def _opt_in(config: Config, name: str) -> str:
    # The configured units.dir: on a host where it is not /opt/units, the hint must still lead somewhere.
    return (f"logs not allowed for {name}: only the operator opens them, by hand, "
            f"with `logs: true` in {config.units.dir}/{name}/unit.yaml")


def _kill(proc) -> None:
    try:
        proc.kill()
    except OSError:
        pass  # already gone


def _read_journal(argv: list[str], popen) -> tuple[bytes, bool]:
    """The LAST ``MAX_JOURNAL_BYTES`` of journalctl's stdout, and whether older bytes were dropped.

    Read in chunks into a rolling buffer, never held whole: the tail is what was asked for, so the
    oldest bytes go first, and the partial line they leave at the start is dropped. A timer kills
    the process after ``TIMEOUT``. Any failure is LogsRefused("journal unavailable"), with no output,
    and the child is always reaped.
    """
    try:
        proc = popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL, env=ENV)
    except (OSError, subprocess.SubprocessError, ValueError):
        raise LogsRefused("journal unavailable") from None
    expired = threading.Event()

    def expire() -> None:
        expired.set()
        _kill(proc)

    timer = threading.Timer(TIMEOUT, expire)
    timer.daemon = True
    timer.start()
    buffer = bytearray()
    cut = False
    try:
        while True:
            chunk = proc.stdout.read(_CHUNK)
            if not chunk:
                break
            buffer += chunk
            if len(buffer) > MAX_JOURNAL_BYTES:
                cut = True
                del buffer[:len(buffer) - MAX_JOURNAL_BYTES]
        returncode = proc.wait(timeout=TIMEOUT)
    except (OSError, ValueError, subprocess.SubprocessError):
        _kill(proc)
        try:
            proc.wait(timeout=5)  # reaped: no zombie left in clixz-inspect
        except (OSError, subprocess.SubprocessError):
            pass
        raise LogsRefused("journal unavailable") from None
    finally:
        timer.cancel()
        try:
            proc.stdout.close()
        except OSError:
            pass
    if expired.is_set() or returncode != 0:
        raise LogsRefused("journal unavailable")
    data = bytes(buffer)
    if cut:
        data = data[data.find(b"\n") + 1:]  # no half line where the oldest bytes were dropped
    return data, cut


def unit_logs(config: Config, name: object, *, tail: object = None, since: object = None,
              popen=None, binary: str = JOURNALCTL) -> dict:
    # `popen` defaults to subprocess.Popen, looked up at call time so a test can patch it.
    popen = popen or subprocess.Popen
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
    # Neither the output nor an error text is passed on when journalctl fails.
    data, cut = _read_journal(argv, popen)
    view = runtime.bounded_lines(data.decode("utf-8", errors="replace"), runtime.Redactor(None))
    if cut:
        view["truncated"] = True
    return {"ok": True, "name": name, "units": list(units), "tail": tail_n, "since": since_s, **view}
