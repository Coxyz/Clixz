"""Host units under ``units.dir`` (/opt/units): discovery and the ``unit.yaml`` descriptor (2.7).

A unit is a sub-folder holding a ``unit.yaml``. The folder name is the only
identifier accepted from outside, so it is checked against ``UNIT_NAME_RE``
before it ever touches a path. Nothing here follows a symlink: the units
folder belongs to root, but ``clixz-inspect`` reads it as an unprivileged
account and a link planted in it must not lead anywhere else.
"""

from __future__ import annotations

import grp
import os
import pwd
import re
import stat
from dataclasses import dataclass
from pathlib import Path

import yaml

from .config import Config
from .policy import order_fixes
from .rules import UNIT_RULES
from .system import acl_state, owner_ids

UNIT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
SYSTEMD_UNIT_RE = re.compile(r"^[a-z0-9][a-z0-9@._-]*\.(service|timer)$")
KINDS = ("timer", "daemon", "oneshot")
MAX_DESCRIPTOR = 64 * 1024
MAX_DESCRIPTION = 500
DESCRIPTOR_FILE = "unit.yaml"
DESCRIPTOR_KEYS = ("name", "description", "kind", "units", "schedule", "outputs", "used_by", "logs")


@dataclass(frozen=True)
class Descriptor:
    name: str
    description: str
    kind: str
    units: tuple[str, ...]
    schedule: str
    outputs: tuple[str, ...]
    used_by: tuple[str, ...]
    logs: bool


@dataclass(frozen=True)
class UnitDir:
    name: str
    path: Path
    descriptor: Descriptor | None
    problems: tuple[str, ...]


def _read_descriptor(folder_fd: int) -> object:
    """Parse ``unit.yaml`` from an open folder; ValueError on anything but a clean mapping.

    O_NOFOLLOW refuses a symlinked file, O_NONBLOCK keeps a FIFO from blocking
    the open, and the fstat then refuses anything that is not a regular file.
    One byte over the limit is read so that "too large" is told from "exactly full".
    """
    try:
        fd = os.open(DESCRIPTOR_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder_fd)
    except FileNotFoundError:
        raise ValueError(f"no {DESCRIPTOR_FILE}") from None
    except OSError as exc:
        raise ValueError(f"{DESCRIPTOR_FILE} cannot be opened ({exc.strerror})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{DESCRIPTOR_FILE} is not a regular file")
        data = os.read(fd, MAX_DESCRIPTOR + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_DESCRIPTOR:
        raise ValueError(f"{DESCRIPTOR_FILE} is too large (over {MAX_DESCRIPTOR // 1024} KiB)")
    try:
        loaded = yaml.safe_load(data.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError, RecursionError, ValueError):
        # RecursionError: a few KiB of "[" nest deeper than the interpreter allows.
        raise ValueError(f"{DESCRIPTOR_FILE} is not valid YAML") from None
    if not isinstance(loaded, dict):
        raise ValueError(f"{DESCRIPTOR_FILE} must be a mapping")
    return loaded


def _open_folder(path: str, dir_fd: int | None = None) -> int:
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        raise ValueError(f"cannot open unit folder ({exc.strerror})") from None


def _str_list(raw: dict, key: str, problems: list[str]) -> tuple[str, ...]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        problems.append(f"{key} must be a list of texts")
        return ()
    return tuple(value)


def _validate(raw: dict, folder: Path, folder_name: str) -> tuple[Descriptor | None, list[str]]:
    problems: list[str] = []
    for key in raw:
        if key not in DESCRIPTOR_KEYS:
            problems.append(f"unknown key {str(key)[:40]!r} (known: {', '.join(DESCRIPTOR_KEYS)})")

    name = raw.get("name")
    if name != folder_name:
        problems.append(f"name must be {folder_name!r}, not {name!r}"[:200])

    description = raw.get("description", "")
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
        problems.append(f"description must be a text of at most {MAX_DESCRIPTION} characters")
        description = ""

    kind = raw.get("kind")
    if kind not in KINDS:
        problems.append(f"kind must be one of {', '.join(KINDS)}")
        kind = ""

    units: tuple[str, ...] = ()
    listed = raw.get("units")
    if not isinstance(listed, list) or not listed:
        problems.append("units must be a non-empty list of <name>.service / <name>.timer")
    elif not all(isinstance(u, str) and SYSTEMD_UNIT_RE.fullmatch(u) for u in listed):
        problems.append("units must only hold <name>.service / <name>.timer file names")
    else:
        units = tuple(listed)
        for unit in units:
            # lexists: a dangling or foreign link is the audit's business (unit-symlink), not a missing file.
            if not os.path.lexists(folder / unit):
                problems.append(f"{unit} is not in the folder")
        if kind == "timer" and not any(u.endswith(".timer") for u in units):
            problems.append("a timer needs at least one .timer in units")

    schedule = raw.get("schedule", "")
    if not isinstance(schedule, str):
        problems.append("schedule must be a text")
        schedule = ""
    outputs = _str_list(raw, "outputs", problems)
    used_by = _str_list(raw, "used_by", problems)

    # Strict on purpose: "yes" or 1 would read as a grant to someone who wrote it loosely.
    structural = bool(problems)  # everything so far voids the descriptor; `logs` below does not
    logs = raw.get("logs", False)
    if not isinstance(logs, bool):
        problems.append("logs must be true or false (treated as false)")
        logs = False

    if structural:
        return None, problems
    return Descriptor(name=folder_name, description=description, kind=kind, units=units,
                      schedule=schedule, outputs=outputs, used_by=used_by, logs=logs), problems


def load_descriptor(folder: Path) -> tuple[Descriptor | None, list[str]]:
    """The validated descriptor of ``folder`` (None when invalid) and the problems found."""
    try:
        folder_fd = _open_folder(str(folder))
    except ValueError as exc:
        return None, [str(exc)]
    try:
        raw = _read_descriptor(folder_fd)
    except ValueError as exc:
        return None, [str(exc)]
    finally:
        os.close(folder_fd)
    return _validate(raw, folder, folder.name)  # type: ignore[arg-type]


def discover(config: Config) -> tuple[list[UnitDir], list[Path]]:
    """Every unit folder of ``units.dir`` (sorted by name) and the folders that have no unit.yaml.

    A symlinked folder, or one whose name is not a valid unit name, is listed
    as without descriptor and never opened.
    """
    base = config.units.dir
    try:
        entries = sorted(os.scandir(base), key=lambda e: e.name)
    except OSError:
        return [], []
    units: list[UnitDir] = []
    bare: list[Path] = []
    for entry in entries:
        path = base / entry.name
        try:
            is_dir = entry.is_dir(follow_symlinks=False)
            is_link = entry.is_symlink()
        except OSError:
            continue
        if is_link:
            bare.append(path)
            continue
        if not is_dir:
            continue
        if not UNIT_NAME_RE.fullmatch(entry.name) or not os.path.lexists(path / DESCRIPTOR_FILE):
            bare.append(path)
            continue
        descriptor, problems = load_descriptor(path)
        units.append(UnitDir(entry.name, path, descriptor, tuple(problems)))
    return units, bare


def resolve_unit(config: Config, name: object) -> UnitDir:
    """The unit called ``name``; ValueError for a malformed name, KeyError for an unknown one."""
    # A bool or an int is not a name, whatever its str() looks like.
    if not isinstance(name, str) or not UNIT_NAME_RE.fullmatch(name):
        raise ValueError("invalid unit name")
    units, _ = discover(config)
    for unit in units:
        if unit.name == name:
            return unit
    raise KeyError(f"Unknown unit '{name}'")


# ─── file audit: owner, mode, ACL, links (2.7) ───────────────────────────────

# File names that suggest a secret (spec, `unit-secret`). Only the name is
# looked at: the file is never opened, so its content cannot leak.
SECRET_FILE_RE = re.compile(r"^\.env$|\.key$|\.pem$|secret|token|passw", re.IGNORECASE)
# Everything runtime.clean would strip (C0 controls, DEL, so every terminal escape too), plus what it
# leaves: C1 controls (a terminal reads \x9b as an escape) and the invisible / bidirectional marks
# that make a text read differently from what it holds (unitview._INVISIBLE).
UNPRINTABLE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff"
                            r"\u00ad\u2060-\u2064\U000e0000-\U000e007f]")  # soft hyphen, joiners, tags
ACL_UNCHECKED = "ACLs could not be checked on this host (no POSIX ACL support seen, no getfacl)"
_LEVEL_RANK = {"error": 3, "warn": 2, "info": 1}
_DEFAULT_LEVELS = {r.id: r.level for r in UNIT_RULES}


@dataclass(frozen=True)
class UnitFinding:
    unit: str | None        # None: host-wide (the units dir itself, a stray unit)
    rule: str               # a UNIT_RULES id
    level: str              # "error" | "warn" | "info", from config.policy.lint.levels
    path: str
    message: str            # never a file content, never an env value
    fix: tuple[str, ...] | None = None
    # Part of the audit could not be done (unreadable folder, dpkg down). Such a finding is not
    # drift the operator may accept: neither a level `off` nor ignore.yaml removes it.
    cannot_audit: bool = False


@dataclass
class UnitReport:
    name: str | None
    path: Path
    descriptor: Descriptor | None
    findings: list[UnitFinding]
    ignored: list[tuple[UnitFinding, str]]

    @property
    def worst(self) -> str:
        # Accepted findings are out of the count, as for services.
        rank = max((_LEVEL_RANK.get(f.level, 0) for f in self.findings), default=0)
        return {3: "error", 2: "warn", 1: "info"}.get(rank, "ok")

    @property
    def fixes(self) -> list[list[str]]:
        # Only from `findings`: an accepted deviation is never "fixed" behind the operator's back.
        return order_fixes([list(f.fix) for f in self.findings if f.fix])


def fix_mode(current: int, rule: int) -> int:
    """The mode a fix sets: only removes bits, never adds one, never touches x.

    The x bits of the current mode are kept whatever the rule says, so a fix
    cannot stop a script from running; setuid/setgid/sticky always go.
    """
    return current & (rule | 0o111) & 0o777


def _owner_name(st: os.stat_result) -> str:
    try:
        user = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        user = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return f"{user}:{group}"


class _Auditor:
    """Collects the findings of one tree, dropping the rules set to ``off``."""

    def __init__(self, config: Config, unit: str | None, scripts: set[Path] | None) -> None:
        self.config = config
        self.unit = unit
        self.scripts = scripts
        self.owner = config.units.owner
        self.owner_ids = owner_ids(self.owner)
        self.levels = config.policy.lint.levels
        self.findings: list[UnitFinding] = []
        self.acl_unchecked = False

    def acl_gap(self, path: Path) -> None:
        """One ``unit-acl`` gap for the whole tree when ACLs could not be checked (``acl_state`` None)."""
        if self.acl_unchecked:
            self.add("unit-acl", path, ACL_UNCHECKED, cannot_audit=True)
            self.acl_unchecked = False

    def add(self, rule: str, path: Path, message: str, fix: tuple[str, ...] | None = None, *,
            cannot_audit: bool = False) -> None:
        level = self.levels.get(rule, _DEFAULT_LEVELS[rule])
        if level == "off":
            if not cannot_audit:  # neither checked nor fixed
                return
            level = _DEFAULT_LEVELS[rule]  # a gap in the audit is reported whatever the rule's level
        if UNPRINTABLE_RE.search(str(path)):
            # A fix's path goes raw into a plan's commands, which the model reads: a name holding
            # control or invisible characters never gets one. The operator renames it by hand.
            fix, cannot_audit = None, True
            message += (" — its name holds control or invisible characters: no fix is proposed, "
                        "rename it on the host")
        self.findings.append(UnitFinding(self.unit, rule, level, str(path), message, fix, cannot_audit))

    def path(self, path: Path, st: os.stat_result) -> None:
        """Audit one entry already lstat'ed. A symlink is reported and nothing else is done:
        chown, chmod and getfacl all follow links, and root must never act on a link's target.
        """
        if stat.S_ISLNK(st.st_mode):
            self.add("unit-symlink", path, "is a symbolic link — never followed; replace it with the real "
                     "file or directory (a virtualenv is not supported in a unit folder)")
            return
        is_dir = stat.S_ISDIR(st.st_mode)

        if self.owner_ids is None:
            self.add("unit-owner", path, f"owner is {_owner_name(st)}, expected {self.owner} "
                     "(which does not resolve on this host)")
        elif (st.st_uid, st.st_gid) != self.owner_ids:
            self.add("unit-owner", path, f"owner is {_owner_name(st)}, expected {self.owner}",
                     ("chown", self.owner, str(path)))

        acl = acl_state(path)
        if acl is None:
            self.acl_unchecked = True  # said once, by acl_gap(), not once per file
        elif acl:
            self.add("unit-acl", path, "carries an extended POSIX ACL", ("setfacl", "-b", str(path)))

        current = st.st_mode & 0o7777
        if is_dir:
            self._mode(path, current, self.config.units.mode("dir"), "dir", fixable=True)
            return
        if self.scripts is None:
            # Which file an Exec line targets is unknown, so is the role: judge
            # against the looser of the two rules (no false drift), propose no
            # chmod and say nothing about exec bits.
            rule = self.config.units.mode("script") | self.config.units.mode("file")
            self._mode(path, current, rule, "script or file", fixable=False)
        else:
            role = "script" if path in self.scripts else "file"
            self._mode(path, current, self.config.units.mode(role), role, fixable=True)
            if role == "file" and current & 0o111:
                self.add("unit-exec-bit", path, "is executable but no Exec line targets it — "
                         "reported only, the x bit is never touched")
        if SECRET_FILE_RE.search(path.name) and stat.S_ISREG(st.st_mode):
            self.add("unit-secret", path, f"file name {path.name!r} suggests a secret — a unit folder "
                     "holds code and text only; keep secrets out of it")

    def _mode(self, path: Path, current: int, rule: int, role: str, *, fixable: bool) -> None:
        new = fix_mode(current, rule)
        if new == current:  # stricter than the rule (a 600) is not drift
            return
        message = f"mode is {current:04o}, more permissive than the {role} rule {rule:03o}"
        if not fixable:
            message += " (no fix: systemd could not tell which files are scripts)"
        self.add("unit-mode", path, message, ("chmod", f"{new:04o}", str(path)) if fixable else None)


def audit_files(config: Config, unit: UnitDir, scripts: set[Path] | None) -> list[UnitFinding]:
    """Owner, mode, ACL, links and secret-named files of every entry of a unit folder.

    ``scripts`` are the files an Exec line targets (role "script"); None when
    systemd could not tell, in which case no chmod is proposed for files.
    The walk never follows a link: each entry is lstat'ed, and a link is
    reported (``unit-symlink``) without anything behind it being looked at.
    The units dir itself is not audited here: see ``audit_units_dir``.
    """
    auditor = _Auditor(config, unit.name, scripts)
    try:
        top = os.lstat(unit.path)
    except OSError as exc:
        # Nothing of the folder can be audited: say so rather than report a clean unit.
        auditor.add("unit-mode", unit.path, f"unreadable: {exc.strerror or type(exc).__name__} — "
                    "the unit folder could not be audited", cannot_audit=True)
        return auditor.findings
    auditor.path(unit.path, top)
    if not stat.S_ISDIR(top.st_mode):
        return auditor.findings
    def unreadable(exc: OSError) -> None:
        # os.walk skips a folder it cannot list without a word: what is in it would go unaudited,
        # so the gap itself is a finding. No fix: clixz cannot tell what the right mode is.
        auditor.add("unit-mode", Path(exc.filename or unit.path),
                    f"unreadable: {exc.strerror or type(exc).__name__} — its content could not be audited",
                    cannot_audit=True)

    # followlinks=False: a link to a directory is listed in dirnames but not entered.
    for dirpath, dirnames, filenames in os.walk(unit.path, onerror=unreadable, followlinks=False):
        dirnames.sort()
        for name in dirnames + sorted(filenames):
            path = Path(dirpath) / name
            try:
                st = os.lstat(path)
            except OSError:
                continue  # gone since the listing
            auditor.path(path, st)
    auditor.acl_gap(unit.path)
    return auditor.findings


def audit_units_dir(config: Config) -> list[UnitFinding]:
    """The units dir itself, audited as a "dir" with ``unit=None``. Missing: nothing to say here.

    Kept apart from ``audit_files`` so that a per-unit report does not carry a
    host-wide finding; ``audit_units`` (all units) adds it once.
    """
    auditor = _Auditor(config, None, set())
    path = config.units.dir
    try:
        st = os.lstat(path)
    except OSError:
        return []
    auditor.path(path, st)
    auditor.acl_gap(path)
    return auditor.findings


def read_logs_flag(units_dir: Path, name: str) -> tuple[bool, tuple[str, ...]]:
    """For clixz-inspect: ``(logs is True, the unit files)`` of one unit, or ValueError.

    The folder is opened relative to ``units_dir`` with O_NOFOLLOW and the file
    relative to the folder, so no component can be swapped for a link between
    the check and the read. Unit names that do not match SYSTEMD_UNIT_RE are
    dropped, since they will be handed to journalctl; if none is left, refuse.
    """
    if not isinstance(name, str) or not UNIT_NAME_RE.fullmatch(name):
        raise ValueError("invalid unit name")
    base_fd = _open_folder(str(units_dir))
    try:
        folder_fd = _open_folder(name, dir_fd=base_fd)
        try:
            raw = _read_descriptor(folder_fd)
            # Revalidate here, on the side that reads journals: a descriptor naming
            # another folder's or the host's units (sshd.service) must not pass.
            if raw.get("name") != name:
                raise ValueError("descriptor name does not match the folder")
            listed = raw.get("units")
            units = tuple(u for u in listed if isinstance(u, str) and SYSTEMD_UNIT_RE.fullmatch(u)) \
                if isinstance(listed, list) else ()
            if not units:
                raise ValueError("no valid unit in the descriptor")
            for unit in units:
                try:
                    regular = stat.S_ISREG(os.stat(unit, dir_fd=folder_fd, follow_symlinks=False).st_mode)
                except OSError:
                    regular = False
                if not regular:
                    raise ValueError(f"{unit} is not a regular file of the folder")
        finally:
            os.close(folder_fd)
    finally:
        os.close(base_fd)
    return raw.get("logs") is True, units
