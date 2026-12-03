"""The systemd side of the host-units audit (2.7): Exec targets, links, state, stray units.

Split from ``units.py`` for size; its public names are re-exported there. Everything systemd says
comes through ``unitsys`` (``systemctl show`` only). ``Environment`` is asked for in ``audit_unit``
alone, turned into variable names at once, and its value never stored, returned or printed.
"""

from __future__ import annotations

import calendar
import fnmatch
import os
import re
import stat
import time
from collections.abc import Sequence
from pathlib import Path

from .config import Config
from .runtime import clean
from .system import acl_state
from .units import (
    _DEFAULT_LEVELS,
    ACL_UNCHECKED,
    DESCRIPTOR_FILE,
    UNIT_NAME_RE,
    UnitDir,
    UnitFinding,
    UnitReport,
    _Auditor,
    audit_files,
    audit_units_dir,
    discover,
    resolve_unit,
)
from .unitsys import (
    AUDIT_PROPS,
    EXEC_PROPS,
    STATUS_PROPS,
    DpkgUnavailable,
    ExecLine,
    Systemd,
    SystemdUnavailable,
    dpkg_owned,
    env_names,
    parse_exec,
)

INTERPRETER_RE = re.compile(r"^(python3(\.\d+)?|bash|sh|dash|perl)$")
SYSTEM_BIN_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")
# Matched against variable NAMES only (spec, `unit-secret`); a value is never looked at.
SECRET_ENV_RE = re.compile(r"PASS|SECRET|TOKEN|KEY|CRED|AUTH|PRIVATE", re.IGNORECASE)
STRAY_SUFFIXES = (".service", ".timer", ".socket", ".path")
PIPX_DIR = "/opt/pipx"
TIMER_LATE_PERIODS = 3
CALENDAR_GRACE = 3600  # seconds a calendar timer's next elapse may lie in the past
MAX_TEXT = 300         # a path or a systemd value quoted in a message
MAX_STATUS_VALUE = 4096
# The .service of a timer is started by the timer: it need not be enabled itself.
TIMER_SERVICE_STATES = ("enabled", "static", "linked", "indirect")

# Per interpreter family: option letters that run code from elsewhere than a script file (inline
# code, a module, stdin), letters that take a value (attached or as the next word), and letters
# whose value can only be attached (perl: -Ilib, -MPOSIX).
_INLINE = {"python": "cm", "shell": "c", "perl": "eE"}
_STDIN = {"python": "", "shell": "s", "perl": ""}
_VALUED = {"python": "WX", "shell": "oO", "perl": ""}
_ATTACHED = {"python": "", "shell": "", "perl": "IMmxil0CDdV"}
_VALUED_LONG = {"python": ("--check-hash-based-pycs",), "shell": ("--rcfile", "--init-file"), "perl": ()}

# `env` options that take a value as the next word.
_ENV_VALUED_LONG = ("--unset", "--chdir")
_ENV_FLAGS_LONG = ("-", "--ignore-environment", "--null", "--debug")
# systemd's own PATH order for a bare name, /usr/local excepted (see _which).
_SEARCH_ORDER = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")
# Programs whose job is to run another command: what they run is out of the audit's sight.
LAUNCHERS = frozenset((
    "sudo", "su", "runuser", "setpriv", "doas", "nice", "ionice", "nohup", "stdbuf", "timeout", "flock",
    "chrt", "taskset", "systemd-run", "xargs", "busybox", "unshare", "nsenter", "chroot",
))

_PERIODIC_RE = re.compile(r"\b(?:OnUnitActiveUSec|OnUnitInactiveUSec)=([^;}]*)")
_NEXT_ELAPSE_RE = re.compile(r"\bnext_elapse=([^;}]*)")
# How `systemctl show` spells "no next elapse" (empty, n/a, a zero or infinite time).
NO_ELAPSE = ("", "n/a", "0", "infinity")
# A unit systemd still runs although its file is gone: `systemctl disable` of a linked unit
# removes the link, and the running unit is left LoadState=not-found.
ORPHAN_STATES = ("active", "activating", "reloading")
_DURATION_PART = re.compile(r"(\d+(?:\.\d+)?)([a-z]+)")
_DURATION_UNITS = {"us": 1e-6, "ms": 1e-3, "s": 1, "min": 60, "h": 3600, "d": 86400, "w": 604800,
                   "month": 2629800, "y": 31557600}

# audit_units(**paths) splits its keywords between the two callees.
_UNIT_KW = ("now", "etc_dir", "root_ids")
_STRAY_KW = ("dpkg", "etc_dir", "local_dirs")


def _short(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "…"


def _under(path: str, folder: str) -> bool:
    return path.startswith(folder.rstrip(os.sep) + os.sep)


def _family(name: str) -> str:
    if name.startswith("python"):
        return "python"
    return "perl" if name == "perl" else "shell"


def _interpreter_script(name: str, args: Sequence[str]) -> tuple[str | None, str]:
    """The script an interpreter runs (its first non-option argument), or None and why.

    Every way of running code that is not a script file (`-c`, `-m`, `-e`, `-s`, stdin) gives
    None: such code lives in no folder, so it cannot be vouched for.
    """
    family = _family(name)
    i = 0
    while i < len(args):
        word = args[i]
        if word == "--":
            return (args[i + 1], "") if i + 1 < len(args) else (None, "has no script after --")
        if word == "-":
            return None, "reads its code from standard input"
        if word.startswith("--"):
            i += 2 if word in _VALUED_LONG[family] else 1
            continue
        option = word.startswith("-") or (family == "shell" and word.startswith("+") and len(word) > 1)
        if not option:
            return word, ""
        skip_next = False
        for pos, letter in enumerate(word[1:], 1):
            if letter in _STDIN[family]:
                # `sh -s /opt/units/x/run.sh`: the code comes from stdin (StandardInputText=, maybe
                # from a drop-in); the path is only $1.
                return None, f"reads its code from standard input ({word[0]}{letter})"
            if letter in _INLINE[family]:
                return None, f"runs code given on its command line ({word[0]}{letter})"
            if letter in _VALUED[family]:
                skip_next = pos == len(word) - 1  # "-W ignore", not "-Wignore"
                break
            if letter in _ATTACHED[family]:
                break
        i += 2 if skip_next else 1
    return None, "has no script"


def _which(name: str) -> str | None:
    """A bare command name as systemd's PATH would find it, or None if it is not a system binary.

    systemd puts /usr/local first: a /usr/local copy shadows the system one, so it is refused.
    """
    for local in ("/usr/local/sbin", "/usr/local/bin"):
        if os.path.lexists(os.path.join(local, name)):
            return None
    for directory in _SEARCH_ORDER:
        candidate = os.path.join(directory, name)
        if os.path.lexists(candidate):
            return candidate
    return None


def _env_command(args: Sequence[str]) -> tuple[list[str] | None, str, bool]:
    """The command `env` runs (its argv), once its options and VAR=value words are skipped, or None
    and why; and whether a `PATH=` word was skipped (it decides what a bare name runs).

    Options are a closed list (-i, -0, -v, -u NAME, -C DIR, their long forms, - and --): any other
    may change what runs (-a/--argv0, signal options…) and is refused. `-S` splits a string into a
    command clixz cannot see whole: refused too.
    """
    sets_path = False
    i = 0
    while i < len(args):
        word = args[i]
        if word == "--":
            i += 1
            break
        if word in ("-S", "--split-string") or word.startswith(("--split-string=", "-S")):
            return None, "splits a string into a command (-S)", sets_path
        if word in _ENV_FLAGS_LONG:
            i += 1
            continue
        if word in _ENV_VALUED_LONG:
            i += 2
            continue
        if word.startswith(tuple(f"{opt}=" for opt in _ENV_VALUED_LONG)):
            i += 1
            continue
        if word.startswith("--"):
            return None, f"option {_short(word.partition('=')[0])!r} not understood", sets_path
        if word.startswith("-"):
            letters = word[1:]
            skip_next = False
            for pos, letter in enumerate(letters, 1):
                if letter == "S":
                    return None, "splits a string into a command (-S)", sets_path
                if letter in "uC":  # -u NAME, -C DIR: the value is the rest of the word or the next one
                    skip_next = pos == len(letters)
                    break
                if letter not in "i0v":
                    return None, f"option -{letter} not understood", sets_path
            i += 2 if skip_next else 1
            continue
        if "=" in word:  # VAR=value: an assignment, not the command (its value is never quoted)
            sets_path = sets_path or word.startswith("PATH=")
            i += 1
            continue
        break
    if i >= len(args):
        return None, "has no command to run", sets_path
    return list(args[i:]), "", sets_path


def _classify(target: str, args: Sequence[str], folder: str, depth: int = 0, *,
              path_overridable: bool = False) -> tuple[set[Path], list[str], list[str]]:
    """(scripts of the folder, reasons the line runs code from elsewhere, system binaries it runs).

    ``target`` is the program, ``args`` its arguments (argv[1:]). `env` is transparent: what it
    wraps is classified the same way. Any other launcher of ``LAUNCHERS`` is refused.
    ``path_overridable``: the unit sets PATH (Environment=PATH=…) or reads an EnvironmentFile=, so
    a bare name after env could resolve anywhere.
    """
    if not os.path.isabs(target):
        return set(), [f"runs {_short(target)!r}, which is not an absolute path"], []
    target = os.path.normpath(target)
    if _under(target, folder):
        return {Path(target)}, [], []
    parent, name = os.path.split(target)
    if parent not in SYSTEM_BIN_DIRS:
        return set(), [f"runs {_short(target)}, which is neither in {folder}/ nor a system binary "
                       f"({', '.join(SYSTEM_BIN_DIRS)})"], [target]
    if name == "env":
        command, why, sets_path = _env_command(args)
        if command is None:
            return set(), [f"env {why}: clixz cannot vouch for what it runs"], [target]
        if depth >= 4:
            return set(), ["env wraps env too many times"], [target]
        wrapped = command[0]
        if "/" not in wrapped:
            if sets_path or path_overridable:
                # env applies PATH=… before its execvp, and so does systemd for Environment=.
                return set(), ["env runs a bare command name with an overridable PATH (PATH=, "
                               "Environment=PATH or EnvironmentFile=): give it an absolute path"], [target]
            found = _which(wrapped)
            if found is None:
                return set(), [f"env runs {_short(wrapped)!r}, which is not a system binary of "
                               f"{', '.join(SYSTEM_BIN_DIRS)} (or a /usr/local copy shadows it)"], [target]
            wrapped = found
        scripts, outside, binaries = _classify(wrapped, command[1:], folder, depth + 1,
                                               path_overridable=path_overridable or sets_path)
        return scripts, outside, [target, *binaries]
    if name in LAUNCHERS:
        return set(), [f"{name} runs another command; clixz cannot vouch for it — accept it in "
                       "ignore.yaml if intended"], [target]
    if not INTERPRETER_RE.fullmatch(name):
        return set(), [], [target]
    script, why = _interpreter_script(name, args)
    if script is None:
        return set(), [f"{name} {why}: that code is in no unit folder"], [target]
    norm = os.path.normpath(script)
    if not os.path.isabs(script):
        # Not quoted: a relative word may be any argument (a value, a password), not a path.
        return set(), [f"{name} is handed a relative script: only an absolute path into {folder}/ "
                       "can be vouched for"], [target]
    if _under(norm, folder):
        return {Path(norm)}, [], [target]
    return set(), [f"{name} runs {_short(norm)}, which is not a script of {folder}/"], [target]


def _exec_targets(unit_dir: Path, lines: list[ExecLine], path_overridable: bool = False
                  ) -> tuple[set[Path], list[UnitFinding], list[str]]:
    folder = os.path.normpath(str(unit_dir))
    scripts: set[Path] = set()
    findings: list[UnitFinding] = []
    binaries: list[str] = []
    for line in lines:
        found, outside, used = _classify(line.path or "", line.argv[1:], folder,
                                         path_overridable=path_overridable)
        scripts |= found
        binaries += used
        for why in outside:
            findings.append(UnitFinding(unit_dir.name, "unit-exec-outside",
                                        _DEFAULT_LEVELS["unit-exec-outside"], str(unit_dir),
                                        f"{line.prop} {why}"))
    return scripts, findings, binaries


def exec_targets(unit_dir: Path, lines: list[ExecLine], *, path_overridable: bool = False
                 ) -> tuple[set[Path], list[UnitFinding]]:
    """The files of ``unit_dir`` that Exec lines run (role "script"), and the lines that run code
    from anywhere else (``unit-exec-outside``, at the rule's default level).

    Paths are normalised first, so ``<dir>/./run`` is the script ``<dir>/run`` and
    ``<dir>/../other/run`` is outside. A system binary (``SYSTEM_BIN_DIRS``) is fine, except an
    interpreter, which must be handed a script of the folder, and a launcher (sudo, timeout…),
    which runs a command clixz does not follow. `env` is looked through (``path_overridable``: see
    ``_classify``). Messages name paths
    only, never the rest of the command line, which may carry a secret.
    """
    scripts, findings, _ = _exec_targets(unit_dir, lines, path_overridable)
    return scripts, findings


def _link_chain(path: Path) -> list[Path]:
    """Each link of ``path``'s chain (/usr/bin/python3 → /etc/alternatives/… → …), its folder
    resolved: whoever can write one of those folders can swap the link."""
    links = []
    current = path
    for _ in range(40):  # the kernel's own limit on a link chain
        current = Path(os.path.realpath(current.parent)) / current.name
        try:
            if not os.path.islink(current):
                break
            links.append(current)
            current = Path(os.path.normpath(current.parent / os.readlink(current)))
        except OSError:
            break
    return links


def writable_by_non_root(path: Path, *, inside: Path | None = None, root_uid: int = 0,
                         root_gid: int = 0, on_acl_unknown=None) -> str | None:
    """The first path, from ``path`` up to "/", that an account other than root could modify, or None.

    Modifiable: owner uid not root, write for others, group write with a gid that is not root's,
    or an extended ACL. A path that cannot be checked counts as modifiable. A missing ``path`` is
    skipped here (its folder decides who could create it; ``audit_unit`` reports it as missing).

    Outside a unit folder links are resolved, the way /bin leads to /usr/bin, and the folder of
    every link in the chain is checked too (a link's own mode means nothing; its owner does). With
    ``inside`` (the unit folder holding ``path``) the part under it is walked as written and never
    followed: a link there is itself the offending path (and a ``unit-symlink``).

    ``root_uid``/``root_gid`` add a trusted id beside 0 — for tests only; callers leave them alone.
    """
    trusted_uids, trusted_gids = (0, root_uid), (0, root_gid)
    base: Path | None = None
    if inside is None:
        final = Path(os.path.realpath(path))
        chains = [[final, *final.parents]] + [[link, *link.parents] for link in _link_chain(path)]
    else:
        base = Path(os.path.realpath(inside.parent)) / inside.name
        lexical = base / path.relative_to(inside)
        chains = [[lexical, *lexical.parents]]

    def shown(p: Path) -> str:
        if base is not None and inside is not None and (p == base or _under(str(p), str(base))):
            return str(inside / p.relative_to(base))
        return str(p)

    acl: dict[Path, bool] = {}
    for chain in chains:
        child: os.stat_result | None = None  # the entry below on the chain (None: missing, or the leaf)
        for p in chain:
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                # Missing (the target, or folders above it): the first existing folder decides
                # who could create it, and that folder sees no existing child below it.
                child = None
                continue
            except OSError:
                return shown(p)
            mode = st.st_mode
            if stat.S_ISLNK(mode) and (inside is not None or p != chain[0]):
                return shown(p)
            if st.st_uid not in trusted_uids:
                return shown(p)
            if not stat.S_ISLNK(mode):
                if p not in acl:
                    state = acl_state(p)
                    if state is None and on_acl_unknown is not None:
                        # Unknown is not "no ACL": the caller says so, once per audit, as a
                        # `unit-acl` that cannot be audited. The mode and owner are still judged.
                        on_acl_unknown()
                    acl[p] = bool(state)
                writable = bool(mode & stat.S_IWOTH) or (bool(mode & stat.S_IWGRP)
                                                          and st.st_gid not in trusted_gids) or acl[p]
                # POSIX sticky bit: in such a folder only an entry's owner (or root) may rename or
                # delete it, so it is safe for an entry that exists and belongs to root — not for a
                # missing one, which anybody could create.
                sticky_ok = (stat.S_ISDIR(mode) and bool(mode & stat.S_ISVTX) and child is not None
                             and child.st_uid in trusted_uids)
                if writable and not sticky_ok:
                    return shown(p)
            child = st
    return None


def parse_duration(text: str) -> float | None:
    """Seconds in a systemd time span ("30s", "1min 30s", "2d"), or None (unparseable or zero)."""
    words = (text or "").split()
    if not words:
        return None
    total = 0.0
    for word in words:
        m = _DURATION_PART.fullmatch(word)
        if not m or m.group(2) not in _DURATION_UNITS:
            return None
        total += float(m.group(1)) * _DURATION_UNITS[m.group(2)]
    return total if total > 0 else None


def parse_timestamp(text: str) -> float | None:
    """Epoch seconds of a `systemctl show` timestamp under LC_ALL=C ("Wed 2026-12-02 11:45:00 CET"),
    or None ("n/a", empty, anything else). systemctl prints local time, and so does mktime here;
    the zone name is only trusted for UTC, since strptime's %Z knows little else."""
    parts = (text or "").split()
    if len(parts) not in (3, 4):
        return None
    try:
        tm = time.strptime(f"{parts[1]} {parts[2]}", "%Y-%m-%d %H:%M:%S")
        if len(parts) == 4 and parts[3] in ("UTC", "GMT"):
            return float(calendar.timegm(tm))
        return time.mktime(tm)
    except (ValueError, OverflowError):
        return None


def _span(seconds: float) -> str:
    seconds = int(seconds)
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def _no_next_run(props: dict[str, str]) -> bool:
    """True when systemd shows no next elapse at all: neither property nor any next_elapse= of the
    timer lists holds a value. Only the spellings of "nothing" count; any other text (even one we
    cannot parse) is taken as a next run, so that the rule never guesses."""
    values = [props.get("NextElapseUSecRealtime", ""), props.get("NextElapseUSecMonotonic", "")]
    for key in ("TimersMonotonic", "TimersCalendar"):
        values += _NEXT_ELAPSE_RE.findall(props.get(key, ""))
    return all(v.strip() in NO_ELAPSE for v in values)


def _timer_late(props: dict[str, str], now: float) -> str | None:
    """Why an active timer is late, or None. Anything unparseable gives None: no guessing."""
    if _no_next_run(props):
        if props.get("SubState", "") == "elapsed":
            # A one-shot timer (OnBootSec= or OnActiveSec= alone) stays active/elapsed once fired,
            # with nothing scheduled, by design: that is not lateness.
            return None
        # Seen on Boxyz: an active timer with nothing scheduled never fires again, whatever its period.
        return "active but has no next run (no next elapse, realtime or monotonic)"
    periodic = _PERIODIC_RE.findall(props.get("TimersMonotonic", ""))
    if periodic:
        periods = [p for p in (parse_duration(v) for v in periodic) if p]
        last = parse_timestamp(props.get("LastTriggerUSec", ""))
        if not periods or last is None:
            return None
        period = max(periods)  # the longest one: a warning must not be a false alarm
        if now - last > TIMER_LATE_PERIODS * period:
            return (f"last fired {_span(now - last)} ago, for a period of {_span(period)} "
                    f"(over {TIMER_LATE_PERIODS} periods)")
        return None
    due = parse_timestamp(props.get("NextElapseUSecRealtime", ""))
    if due is not None and now - due > CALENDAR_GRACE:
        return f"its next run was due {_span(now - due)} ago (over an hour)"
    return None


def _check_link(auditor: _Auditor, unit: UnitDir, name: str, etc_dir: Path) -> None:
    link = etc_dir / name
    expected = os.path.normpath(str(unit.path / name))
    hint = f" — run `sudo systemctl link {expected}`"
    try:
        st = os.lstat(link)
    except FileNotFoundError:
        auditor.add("unit-not-linked", link, f"is absent: {name} is not linked to {expected}{hint}")
        return
    except OSError as exc:
        auditor.add("unit-not-linked", link, f"cannot be read ({exc.strerror})")
        return
    if not stat.S_ISLNK(st.st_mode):
        auditor.add("unit-not-linked", link, f"is a copy, not a link to {expected}: the copy runs, "
                    f"not the unit folder's file{hint}")
        return
    try:
        target = os.readlink(link)
    except OSError as exc:
        auditor.add("unit-not-linked", link, f"cannot be read ({exc.strerror})")
        return
    if os.path.normpath(os.path.join(etc_dir, target)) != expected:
        auditor.add("unit-not-linked", link, f"is a link to {_short(target)}, not to {expected}{hint}")


def _check_enabled(auditor: _Auditor, kind: str, name: str, state: str, link: Path) -> None:
    """Spec: the .service of a daemon/oneshot, or the .timer of a timer, must be enabled; the
    .service of a timer may be static, linked or indirect; nothing else is checked."""
    if kind == "timer" and name.endswith(".service"):
        if state not in TIMER_SERVICE_STATES:
            auditor.add("unit-not-enabled", link, f"UnitFileState is {_short(state) or 'unknown'}; the "
                        f"service of a timer must be one of {', '.join(TIMER_SERVICE_STATES)}")
        return
    required = name.endswith(".timer") if kind == "timer" else name.endswith(".service")
    if required and state != "enabled":
        auditor.add("unit-not-enabled", link, f"UnitFileState is {_short(state) or 'unknown'}, "
                    f"not enabled — run `sudo systemctl enable {name}`")


def _check_running(auditor: _Auditor, unit: UnitDir, name: str, props: dict[str, str], env: list[str],
                   now: float) -> None:
    """Drop-ins, secret-looking variable names, failure, lateness: what `systemctl show` tells."""
    file = unit.path / name
    for dropin in props.get("DropInPaths", "").split():
        auditor.add("unit-dropin", Path(dropin), f"overrides {name}: a drop-in lives outside the unit "
                    "folder (its Exec lines are audited with the unit's)")
    for var in dict.fromkeys(env):
        if SECRET_ENV_RE.search(var):
            auditor.add("unit-secret", file, f"Environment variable {var} of {name} suggests a secret — "
                        "its value is never shown; prefer LoadCredential= with a root-only file")
    active, result = props.get("ActiveState", ""), props.get("Result", "")
    if active == "failed" or (result and result != "success"):
        auditor.add("unit-failed", file, f"{name}: ActiveState {_short(active)}, Result {_short(result)}")
    if name.endswith(".timer") and active == "active":
        late = _timer_late(props, now)
        if late:
            auditor.add("unit-timer-late", file, f"{name}: {late}")


def _apply_unit_ignores(config: Config, report: UnitReport) -> UnitReport:
    """Move what ignore.yaml accepts (`unit:` entries only) out of the findings, and so out of fixes.

    A `unit:` entry names a unit folder, so it only ever matches a finding of that unit. A
    host-wide finding (unit None: the units dir, a folder without descriptor, a stray file) is
    never matched: `unit: backup` must not hide /usr/local/bin/backup. Strays are silenced by
    ``units.stray_ignore`` (config.yaml) only.
    """
    kept = []
    for finding in report.findings:
        # A gap in the audit is not a deviation one can accept, nor is a host-wide finding.
        if finding.cannot_audit or finding.unit is None:
            kept.append(finding)
            continue
        entry = next((e for e in config.policy.ignores if e.matches_unit(finding.unit, finding.rule)), None)
        if entry is None:
            kept.append(finding)
        else:
            report.ignored.append((finding, entry.reason))
    report.findings = kept
    return report


def audit_unit(config: Config, unit: UnitDir, systemd: Systemd, *, now: float | None = None,
               etc_dir: Path = Path("/etc/systemd/system"),
               root_ids: tuple[int, int] = (0, 0)) -> UnitReport:
    """Every finding of one unit: descriptor, systemd view, Exec targets, then its files.

    ``Environment`` is fetched here only, turned into names at once, and its value dropped. When
    systemd cannot tell a unit's Exec lines (unavailable, unit not loaded), which file is a script
    is unknown, so ``audit_files`` proposes no chmod for the folder.

    ``root_ids`` adds a trusted (uid, gid) beside root's for the writability check. It exists for
    tests, which run unprivileged; the CLI and the MCP path never pass it.
    """
    now = time.time() if now is None else now
    auditor = _Auditor(config, unit.name, None)
    for problem in unit.problems:
        auditor.add("unit-descriptor", unit.path / DESCRIPTOR_FILE, problem)

    scripts: set[Path] | None = set() if unit.descriptor is not None else None
    found_scripts: set[Path] = set()
    binaries: list[str] = []
    for name in unit.descriptor.units if unit.descriptor is not None else ():
        _check_link(auditor, unit, name, etc_dir)
        try:
            props = systemd.show(name, AUDIT_PROPS)
        except SystemdUnavailable as exc:
            auditor.add("unit-not-loaded", unit.path / name, f"{name}: {exc}")
            scripts = None
            continue
        env = env_names(props.pop("Environment", ""))  # the value goes no further than this line
        # File paths only, but never output either: only whether there is one matters (it may set PATH).
        env_files = bool(props.pop("EnvironmentFiles", "").strip())
        load, active = props.get("LoadState", ""), props.get("ActiveState", "")
        if load == "not-found" and active in ORPHAN_STATES:
            # One finding per cause: an orphan is not also reported as not loaded.
            expected = os.path.normpath(str(unit.path / name))
            auditor.add("unit-orphan", unit.path / name,
                        f"{name}: LoadState is not-found but ActiveState is {active}: systemd still "
                        "runs it, its file or link is gone — probably removed by `systemctl disable`; "
                        f"relink it with `sudo systemctl link {expected}`")
            scripts = None
            continue
        if load != "loaded":
            auditor.add("unit-not-loaded", unit.path / name,
                        f"{name}: LoadState is {_short(load) or 'unknown'}, not loaded")
            scripts = None
            continue
        _check_enabled(auditor, unit.descriptor.kind, name, props.get("UnitFileState", ""), etc_dir / name)
        _check_running(auditor, unit, name, props, env, now)
        unit_lines = [line for prop in EXEC_PROPS for line in parse_exec(prop, props.get(prop, ""))]
        found, outside, used = _exec_targets(unit.path, unit_lines, "PATH" in env or env_files)
        for finding in outside:
            auditor.add(finding.rule, unit.path / name, f"{name}: {finding.message}")
        found_scripts |= found
        binaries += used
    if scripts is not None:
        scripts = found_scripts

    _check_writable(auditor, unit, binaries, found_scripts, root_ids)
    auditor.acl_gap(unit.path)
    report = UnitReport(unit.name, unit.path, unit.descriptor, auditor.findings, [])
    files = audit_files(config, unit, scripts)
    if any(_acl_gap(f) for f in report.findings):
        files = [f for f in files if not _acl_gap(f)]  # one ACL gap per audit, not one per walk
    report.findings += files
    return _apply_unit_ignores(config, report)


def _check_writable(auditor: _Auditor, unit: UnitDir, binaries: list[str], scripts: set[Path],
                    root_ids: tuple[int, int]) -> None:
    """``unit-exec-writable`` for every program and script an Exec line runs.

    A missing target is reported under the same rule (no fix): nothing vouches for what would
    run there, and systemd would run whatever appears.
    """
    folder = os.path.normpath(str(unit.path))
    targets = dict.fromkeys([*binaries, *(str(s) for s in sorted(scripts))])
    reported: set[str] = set()

    def acl_unknown() -> None:
        auditor.acl_unchecked = True  # reported by the audit's single ACL gap (audit_unit)

    for target in targets:
        inside = Path(folder) if _under(target, folder) else None  # normalised, like target
        offending = writable_by_non_root(Path(target), inside=inside, root_uid=root_ids[0],
                                         root_gid=root_ids[1], on_acl_unknown=acl_unknown)
        if not os.path.lexists(target):
            if target in reported:
                continue
            reported.add(target)
            message = f"{_short(target)} is run by systemd but is missing"
            if offending is not None:
                message += f", and {_short(offending)} lets a non-root account create it"
            auditor.add("unit-exec-writable", Path(target), message)
            continue
        if offending is None or offending in reported:
            continue
        reported.add(offending)
        message = f"{_short(offending)} is modifiable by a non-root account (owner, mode or ACL), and " \
                  f"{_short(target)} is run by systemd"
        if _under(offending, folder) or offending == folder:
            message += " — the unit-owner/unit-mode fixes correct it"
        auditor.add("unit-exec-writable", Path(offending), message)


def _entries(directory: Path) -> list[os.DirEntry]:
    try:
        return sorted(os.scandir(directory), key=lambda e: e.name)
    except OSError:
        return []


def _local_files(directory: Path, depth: int, keep_links_to: tuple[str, ...]) -> list[Path]:
    """Regular files and links of a /usr/local folder, ``depth`` levels down; a link into one of
    ``keep_links_to`` (pipx, the units dir) is known and skipped."""
    out: list[Path] = []
    for entry in _entries(directory):
        path = directory / entry.name
        try:
            if entry.is_symlink():
                target = os.path.normpath(os.path.join(directory, os.readlink(path)))
                if not any(target == d or _under(target, d) for d in keep_links_to):
                    out.append(path)
            elif entry.is_file(follow_symlinks=False):
                out.append(path)
            elif depth and entry.is_dir(follow_symlinks=False):
                out += _local_files(path, depth - 1, keep_links_to)
        except OSError:
            continue
    return out


def stray(config: Config, *, dpkg=dpkg_owned, etc_dir: Path = Path("/etc/systemd/system"),
          local_dirs: Sequence[Path] = (Path("/usr/local/bin"), Path("/usr/local/sbin"),
                                        Path("/usr/local/lib"))) -> list[UnitFinding]:
    """Home-made units and programs outside ``units.dir`` (``unit-stray``, host-wide).

    Regular unit files of ``etc_dir`` (a link, a /dev/null mask included, is not a home-made unit
    here) and files of ``local_dirs`` (one level down for a ``lib``) that no package owns, asked of
    dpkg in a single call. ``units.stray_ignore`` globs filter on the file name.
    """
    auditor = _Auditor(config, None, set())
    candidates = [etc_dir / e.name for e in _entries(etc_dir)
                  if e.name.endswith(STRAY_SUFFIXES) and _is_regular(e)]
    keep = (PIPX_DIR, os.path.normpath(str(config.units.dir)))
    for directory in local_dirs:
        candidates += _local_files(directory, 1 if directory.name == "lib" else 0, keep)
    candidates = [p for p in candidates
                  if not any(fnmatch.fnmatchcase(p.name, g) for g in config.units.stray_ignore)]
    if not candidates:
        return []
    try:
        owned = dpkg([str(p) for p in candidates])
    except DpkgUnavailable as exc:
        auditor.add("unit-stray", etc_dir, f"{exc}: dpkg could not tell which files belong to a "
                    "package, so the stray list is incomplete", cannot_audit=True)
        return auditor.findings
    for path in candidates:
        if str(path) not in owned:
            auditor.add("unit-stray", path, f"{_short(path.name)} belongs to no package and is outside "
                        f"{config.units.dir} — move it into a unit folder, or list it in "
                        "units.stray_ignore")
    return auditor.findings


def _is_regular(entry: os.DirEntry) -> bool:
    try:
        return entry.is_file(follow_symlinks=False)
    except OSError:
        return False


def _acl_gap(finding: UnitFinding) -> bool:
    return finding.rule == "unit-acl" and finding.cannot_audit and finding.message == ACL_UNCHECKED


def _bare_message(folder: Path) -> str:
    if os.path.islink(folder):
        return "is a symbolic link, not a unit folder (never followed)"
    if not UNIT_NAME_RE.fullmatch(folder.name):
        return "is not a valid unit name (^[a-z0-9][a-z0-9-]{0,63}$): not read as a unit"
    return f"has no {DESCRIPTOR_FILE}: not a unit"


def audit_units(config: Config, systemd: Systemd, name: str | None = None, *, include_stray: bool = True,
                **paths) -> list[UnitReport]:
    """One unit (``name``: ValueError if malformed, KeyError if unknown), or every unit followed by
    one host-wide report (name None): folders without descriptor, the units dir, stray units.

    ``include_stray=False`` skips the stray-unit search (and its dpkg call): a ``unit-stray``
    finding carries no fix, so a unit-fix plan, computed as root, has no use for it.

    ``paths`` are the keywords of ``audit_unit`` and ``stray`` (now, etc_dir, root_ids, dpkg,
    local_dirs), for tests only: the CLI and the MCP path pass none of them.
    """
    unknown = set(paths) - set(_UNIT_KW) - set(_STRAY_KW)
    if unknown:
        raise TypeError(f"unexpected keywords: {', '.join(sorted(unknown))}")
    unit_kw = {k: v for k, v in paths.items() if k in _UNIT_KW}
    if name is not None:
        return [audit_unit(config, resolve_unit(config, name), systemd, **unit_kw)]
    units, bare = discover(config)
    reports = [audit_unit(config, unit, systemd, **unit_kw) for unit in units]
    host = _Auditor(config, None, set())
    for folder in bare:
        host.add("unit-no-descriptor", folder, _bare_message(folder))
    # ACLs that cannot be checked are a property of the host, not of a unit: said once, here.
    for report in reports:
        kept = [f for f in report.findings if not _acl_gap(f)]
        host.acl_unchecked = host.acl_unchecked or len(kept) != len(report.findings)
        report.findings = kept
    findings = audit_units_dir(config)
    if any(_acl_gap(f) for f in findings):
        host.acl_unchecked = False
    host.acl_gap(config.units.dir)
    findings = host.findings + findings
    if include_stray:
        findings += stray(config, **{k: v for k, v in paths.items() if k in _STRAY_KW})
    reports.append(_apply_unit_ignores(config, UnitReport(None, config.units.dir, None, findings, [])))
    return reports


def _link_status(unit: UnitDir, name: str, etc_dir: Path) -> dict:
    """``link``: where ``etc_dir/<name>`` leads when it is a symbolic link (fully resolved), else
    None; ``linked``: whether that is the unit folder's own file. The folder is resolved but not
    the file in it, so a link in the folder that leads out of it is not "linked"."""
    try:
        if not os.path.islink(etc_dir / name):
            return {"link": None, "linked": False}
        target = os.path.realpath(etc_dir / name)
        expected = os.path.join(os.path.realpath(unit.path), name)
    except OSError:
        return {"link": None, "linked": False}
    return {"link": clean(target)[:MAX_STATUS_VALUE], "linked": target == expected}


def unit_status(unit: UnitDir, systemd: Systemd, *,
                etc_dir: Path = Path("/etc/systemd/system")) -> list[dict]:
    """``STATUS_PROPS`` of each systemd unit of the descriptor — a closed list, so Environment is
    never even asked for — and where its ``etc_dir`` entry links to. Values are bounded and
    stripped of control characters."""
    if unit.descriptor is None:
        return []
    rows: list[dict] = []
    for name in unit.descriptor.units:
        try:
            props = systemd.show(name, STATUS_PROPS)
        except SystemdUnavailable as exc:
            rows.append({"unit": name, "error": clean(str(exc))[:MAX_STATUS_VALUE],
                         **_link_status(unit, name, etc_dir)})
            continue
        row: dict = {"unit": name}
        for key in STATUS_PROPS:
            row[key] = clean(props.get(key, ""))[:MAX_STATUS_VALUE]
        row.update(_link_status(unit, name, etc_dir))
        rows.append(row)
    return rows


def read_uptime(path: str = "/proc/uptime") -> float | None:
    """Seconds since boot (the first field of /proc/uptime), or None where it cannot be read."""
    try:
        with open(path, encoding="ascii") as handle:
            return float(handle.read(64).split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _next_trigger(row: dict, now: float | None, uptime) -> str:
    """NextElapseUSecRealtime as is; else the monotonic next elapse turned into wall-clock time.

    systemd leaves the realtime value empty for a timer of OnUnitActiveSec=/OnBootSec= alone and
    gives the time since boot instead. Boot time is now - uptime; without an uptime the value stays
    empty rather than guessed. Formatted like systemd's realtime (LC_ALL=C, local time).
    """
    realtime = row.get("NextElapseUSecRealtime") or ""
    if realtime.strip():
        return realtime
    monotonic = parse_duration(row.get("NextElapseUSecMonotonic") or "")
    if monotonic is None:
        return realtime
    since_boot = uptime()
    if since_boot is None:
        return realtime
    now = time.time() if now is None else now
    try:
        return time.strftime("%a %Y-%m-%d %H:%M:%S %Z", time.localtime(now - since_boot + monotonic))
    except (OverflowError, ValueError, OSError):
        return ""  # out of the platform's time range: left empty rather than a crash of `unit ls`


def unit_summary(report: UnitReport, status: list[dict], *, now: float | None = None,
                 uptime=read_uptime) -> dict:
    """One `unit ls` row. The state is the main unit's: the .timer of a timer, else the .service.

    ``now`` and ``uptime`` (a callable giving seconds since boot, or None) are for tests."""
    descriptor = report.descriptor
    kind = descriptor.kind if descriptor else ""
    names = descriptor.units if descriptor else ()
    services = [n for n in names if n.endswith(".service")]
    timers = [n for n in names if n.endswith(".timer")]
    main = (timers if kind == "timer" else services or timers)[:1]
    by_unit = {row.get("unit"): row for row in status}
    main_row = by_unit.get(main[0], {}) if main else {}
    service_row = by_unit.get(services[0], {}) if services else {}
    if main_row.get("ActiveState"):
        state = f"{main_row['ActiveState']}/{main_row.get('SubState', '')}"
    else:
        state = "unknown"
    counts = {level: sum(f.level == level for f in report.findings) for level in ("error", "warn", "info")}
    return {
        "name": report.name,
        "kind": kind,
        "description": descriptor.description if descriptor else "",
        "state": state,
        "last_trigger": main_row.get("LastTriggerUSec") if kind == "timer" else None,
        "next_trigger": _next_trigger(main_row, now, uptime) if kind == "timer" else None,
        "restarts": service_row.get("NRestarts"),
        "findings": counts,
        "worst": report.worst,
    }
