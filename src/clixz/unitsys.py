"""Read-only view of systemd and dpkg, for the host-units audit.

Only `systemctl show` and `dpkg -S` are ever run. `Environment` is requested only so `env_names` can
list the variable NAMES; its raw value must never leave the audit internals (it may hold secrets).
"""

from __future__ import annotations

import re
import shlex
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

EXEC_PROPS = (
    "ExecCondition",
    "ExecStartPre",
    "ExecStart",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
)
STATUS_PROPS = (
    "Id",
    "LoadState",
    "ActiveState",
    "SubState",
    "Result",
    "ExecMainStatus",
    "ExecMainStartTimestamp",
    "NRestarts",
    "MemoryCurrent",
    "CPUUsageNSec",
    "LastTriggerUSec",
    "NextElapseUSecRealtime",
    "NextElapseUSecMonotonic",
    "FragmentPath",
    "UnitFileState",
    "DropInPaths",
)
# EnvironmentFiles holds file paths, not values: only "is there one" is used (it may set PATH).
AUDIT_PROPS = STATUS_PROPS + EXEC_PROPS + (
    "Environment", "EnvironmentFiles", "TimersMonotonic", "TimersCalendar")

# A minimal, fixed environment: LC_ALL=C so the output is never localized (the host runs in French),
# no colour codes, and a PATH that holds nothing writable. Nothing is inherited from the caller.
_ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin", "SYSTEMD_COLORS": "0"}

# argv is anchored on the real terminator, not on the first " ; ": an argv such as
# `sh -c "ok ; curl evil"` must not be cut short and hide its tail from the audit. It runs greedily
# up to the LAST ` ; ignore_errors=yes|no ; start_time=` of the line (one block per line: `[^\n]`),
# so an argv that itself spells ` ; ignore_errors=no ; ` is kept whole too.
_EXEC_RE = re.compile(r"\{ path=([^\n]*?) ; argv\[\]=([^\n]*) ; ignore_errors=(?:yes|no) ; start_time=")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class ExecLine:
    prop: str
    path: str
    argv: tuple[str, ...]


class SystemdUnavailable(RuntimeError):
    """systemctl is missing, timed out or failed. Never carries the unit's properties."""


class DpkgUnavailable(RuntimeError):
    """dpkg failed (database error, lock, timeout). Never carries its output."""


def parse_show(text: str) -> dict[str, str]:
    """`Key=Value` lines. The value may contain `=`. systemd prints one line per Exec command, so a
    repeated key is joined with a newline instead of keeping only the last one."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or not key:
            continue
        out[key] = f"{out[key]}\n{value}" if key in out else value
    return out


def parse_exec(prop: str, value: str) -> list[ExecLine]:
    """One ExecLine per `{ path=… ; argv[]=… ; … }` block. Empty or unrecognised input gives [].
    systemd joins argv with plain spaces, so an element that itself contains spaces cannot be
    recovered: it comes back split into several words."""
    lines = []
    for m in _EXEC_RE.finditer(value or ""):
        lines.append(ExecLine(prop, m.group(1), tuple(m.group(2).split())))
    return lines


def env_names(value: str) -> list[str]:
    """Variable names from an `Environment=` value. The values are dropped here, on purpose."""
    try:
        words = shlex.split(value or "")
    except ValueError:
        words = (value or "").split()
    names = []
    for word in words:
        name = word.partition("=")[0]
        if _ENV_NAME.match(name):
            names.append(name)
    return names


class Systemd(Protocol):
    def show(self, unit: str, props: Sequence[str]) -> dict[str, str]: ...


class Systemctl:
    def __init__(self, binary: str = "/usr/bin/systemctl", timeout: float = 10):
        self.binary = binary
        self.timeout = timeout

    def show(self, unit: str, props: Sequence[str]) -> dict[str, str]:
        argv = [self.binary, "show", "--no-pager", "-p", ",".join(props), "--", unit]
        try:
            done = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                errors="replace",  # a decode error would carry the raw bytes in a traceback
                timeout=self.timeout,
                env=_ENV,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as e:
            # Only the exception type: no stdout/stderr, which could carry an Environment value.
            raise SystemdUnavailable(f"systemctl unavailable ({type(e).__name__})") from None
        if done.returncode != 0:
            raise SystemdUnavailable(f"systemctl show failed (exit {done.returncode})")
        return parse_show(done.stdout)


def dpkg_owned(
    paths: Sequence[str],
    *,
    binary: str = "/usr/bin/dpkg",
    timeout: float = 30,
    run=subprocess.run,
) -> set[str]:
    """The subset of `paths` that an installed package owns, from a single `dpkg -S`."""
    if not paths:
        return set()
    try:
        done = run(
            [binary, "-S", "--", *paths],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=_ENV,
            check=False,
        )
    except FileNotFoundError:
        return set()
    except (OSError, subprocess.SubprocessError) as e:
        raise DpkgUnavailable(f"dpkg unavailable ({type(e).__name__})") from None
    # 0 = all owned, 1 = some paths unowned (normal). Higher means a DB error or lock: an empty
    # answer would wrongly report every file as unpackaged, so say so instead.
    if done.returncode >= 2:
        raise DpkgUnavailable(f"dpkg -S failed (exit {done.returncode})")
    wanted = set(paths)
    owned = set()
    # "pkg[, pkg2]: /path". Exit 1 is normal when some paths belong to nobody. "diversion by …" lines
    # say a package moved the file aside, not that it owns it: skipped.
    for line in (done.stdout or "").splitlines():
        if line.startswith("diversion by "):
            continue
        path = line.partition(": ")[2]
        if path in wanted:
            owned.add(path)
    return owned
