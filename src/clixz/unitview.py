"""What ``clixz unit …`` shows of the host units, shaped for JSON (2.7).

These payloads are what the MCP tools hand to a model (``clixz-mcpd`` runs
``clixz unit <verb> --json``), so every string that comes from disk or from
systemd — a path, a descriptor field, a finding message, the README — is
stripped of control characters and bounded here, whatever its producer
already did. The rich output of the CLI is rendered from the same payloads.
Nothing here asks systemd for ``Environment``: the properties are closed
lists (``STATUS_PROPS`` in ``unitaudit.unit_status``, ``EXEC_PROPS`` below).
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Iterable
from pathlib import Path

from .config import Config
from .runtime import clean
from .unitaudit import exec_targets, unit_summary
from .units import Descriptor, UnitDir, UnitFinding, UnitReport, _owner_name
from .unitsys import EXEC_PROPS, Systemd, SystemdUnavailable, parse_exec

MAX_FIELD = 200          # a schedule, one output or used_by entry, a systemd value in a summary
MAX_DESCRIPTION = 500
MAX_ITEMS = 50           # outputs / used_by entries
MAX_PATH = 1024
MAX_MESSAGE = 1000
MAX_STATUS = 4096
MAX_README = 64 * 1024   # bytes, once encoded as UTF-8
MAX_FILES = 1000         # entries listed by `unit show`
MAX_FINDINGS = 500       # findings (and ignored ones) listed per report
README = "README.md"

# runtime.clean leaves these: C1 controls (a terminal reads \x9b as an escape) and the
# invisible / bidirectional marks that make a text read differently from what it holds.
_INVISIBLE = re.compile("[\x80-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff"
                        "\u00ad\u2060-\u2064\U000e0000-\U000e007f]")  # soft hyphen, joiners, tags
_BREAKS = re.compile(r"[\t\n\r\x0b\x0c]+")


def _cut(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[:limit - 1] + "…"


def text(value: object, limit: int = MAX_FIELD) -> str:
    """One line of disk- or systemd-originated text: no control character, at most ``limit`` chars.

    Line breaks become spaces: a newline in a file name must not forge a line of output.
    """
    return _cut(_BREAKS.sub(" ", _INVISIBLE.sub("", clean(str(value)))), limit)


def block(value: str) -> str:
    """A multi-line text (README, a journal line): line breaks and tabs kept, nothing else."""
    return _INVISIBLE.sub("", clean(value))


def _name(value: str | None) -> str | None:
    """A unit name (regex-checked upstream, cleaned all the same), None kept: it means host-wide."""
    return None if value is None else text(value, MAX_FIELD)


def _texts(values: Iterable[object], limit: int = MAX_FIELD) -> list[str]:
    return [text(v, limit) for v in list(values)[:MAX_ITEMS]]


# ─── findings ────────────────────────────────────────────────────────────────

def finding_json(finding: UnitFinding) -> dict:
    return {
        "unit": _name(finding.unit),
        "rule": finding.rule,
        "level": finding.level,
        "path": text(finding.path, MAX_PATH),
        "message": text(finding.message, MAX_MESSAGE),
        # Display only: a unit-fix plan is always recomputed from the disk, never taken from here.
        "fix": [text(arg, MAX_PATH) for arg in finding.fix] if finding.fix else None,
        "cannot_audit": finding.cannot_audit,
    }


def report_json(report: UnitReport) -> dict:
    out = {
        # None: the host-wide report (units dir, folders without unit.yaml, strays).
        "name": _name(report.name),
        "path": text(report.path, MAX_PATH),
        "worst": report.worst,
        "findings": [finding_json(f) for f in report.findings[:MAX_FINDINGS]],
        "ignored": [{**finding_json(f), "reason": text(reason, MAX_MESSAGE)}
                    for f, reason in report.ignored[:MAX_FINDINGS]],
    }
    hidden = max(0, len(report.findings) - MAX_FINDINGS) + max(0, len(report.ignored) - MAX_FINDINGS)
    if hidden:
        out["truncated"] = hidden
    return out


def check_payload(reports: list[UnitReport], note: str | None = None) -> dict:
    """``clixz unit check`` and the ``units`` key of ``clixz check``. Counts cover every finding."""
    findings = [f for r in reports for f in r.findings]
    payload: dict = {
        "units": [report_json(r) for r in reports],
        "summary": {
            "errors": sum(f.level == "error" for f in findings),
            "warnings": sum(f.level == "warn" for f in findings),
            "infos": sum(f.level == "info" for f in findings),
            "ignored": sum(len(r.ignored) for r in reports),
        },
    }
    if note:
        payload["note"] = note
    return payload


def missing_dir_note(config: Config) -> str | None:
    """The note given instead of an audit when ``units.dir`` is absent from the host (spec: no error)."""
    if os.path.lexists(config.units.dir):
        return None
    return f"{text(config.units.dir, MAX_PATH)} does not exist on this host: no unit folder to list"


# ─── ls, status ──────────────────────────────────────────────────────────────

def summary_json(report: UnitReport, status: list[dict]) -> dict:
    row = unit_summary(report, status)
    row["name"] = _name(row["name"])
    for key, limit in (("description", MAX_DESCRIPTION), ("state", MAX_FIELD),
                       ("last_trigger", MAX_FIELD), ("next_trigger", MAX_FIELD), ("restarts", MAX_FIELD)):
        if row.get(key) is not None:
            row[key] = text(row[key], limit)
    return row


def ls_payload(config: Config, reports: list[UnitReport], statuses: dict[str, list[dict]],
               bare: list[Path]) -> dict:
    payload: dict = {
        "dir": text(config.units.dir, MAX_PATH),
        "units": [summary_json(r, statuses.get(r.name, [])) for r in reports if r.name is not None],
        "without_descriptor": [text(p, MAX_PATH) for p in bare[:MAX_FINDINGS]],
    }
    note = missing_dir_note(config)
    if note:
        payload["note"] = note
    return payload


def _status_value(value: object) -> object:
    # `linked` is a bool and `link` may be null: kept as such, every other value is text.
    return value if value is None or isinstance(value, bool) else text(value, MAX_STATUS)


def status_payload(name: str, rows: list[dict]) -> dict:
    return {"name": text(name, MAX_FIELD),
            "units": [{key: _status_value(value) for key, value in row.items()} for row in rows]}


# ─── show ────────────────────────────────────────────────────────────────────

def descriptor_json(descriptor: Descriptor | None) -> dict | None:
    if descriptor is None:
        return None
    return {
        "name": descriptor.name,
        "description": text(descriptor.description, MAX_DESCRIPTION),
        "kind": descriptor.kind,
        "units": list(descriptor.units),  # SYSTEMD_UNIT_RE-checked file names
        "schedule": text(descriptor.schedule, MAX_FIELD),
        "outputs": _texts(descriptor.outputs),
        "used_by": _texts(descriptor.used_by),
        "logs": descriptor.logs,
    }


def _scripts(unit: UnitDir, systemd: Systemd) -> set[Path] | None:
    """The files Exec lines run (role "script"), or None when systemd cannot tell."""
    if unit.descriptor is None:
        return None
    lines = []
    for name in unit.descriptor.units:
        try:
            props = systemd.show(name, EXEC_PROPS)  # Exec lines only: never Environment
        except SystemdUnavailable:
            return None
        lines += [line for prop in EXEC_PROPS for line in parse_exec(prop, props.get(prop, ""))]
    return exec_targets(unit.path, lines)[0]


def _role(path: Path, st: os.stat_result, scripts: set[Path] | None) -> str:
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    if not stat.S_ISREG(st.st_mode):
        return "other"
    if scripts is None:
        return "script or file"
    return "script" if path in scripts else "file"


def _files(unit: UnitDir, scripts: set[Path] | None) -> tuple[list[dict], bool]:
    """Every entry of the folder, lstat'ed: no link is followed, nothing is opened."""
    paths = [unit.path]
    for dirpath, dirnames, filenames in os.walk(unit.path, followlinks=False):
        dirnames.sort()
        paths += [Path(dirpath) / n for n in dirnames + sorted(filenames)]
        if len(paths) > MAX_FILES:
            break
    rows = []
    for path in paths[:MAX_FILES]:
        try:
            st = os.lstat(path)
        except OSError:
            continue  # gone since the listing
        rows.append({"path": text(path, MAX_PATH), "owner": text(_owner_name(st)),
                     "mode": f"{st.st_mode & 0o7777:04o}", "role": _role(path, st, scripts)})
    return rows, len(paths) > MAX_FILES


def read_readme(folder: Path) -> tuple[str | None, bool]:
    """``(README.md, truncated)`` of a unit folder — the only file content clixz ever shows.

    Folder and file are opened with O_NOFOLLOW (a link to /etc/shadow gives None),
    O_NONBLOCK keeps a FIFO from hanging, and anything but a regular file gives None.
    """
    try:
        folder_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return None, False
    try:
        try:
            fd = os.open(README, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder_fd)
        except OSError:
            return None, False
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None, False
            data = b""
            while len(data) <= MAX_README:  # one byte over tells "too large" from "exactly full"
                chunk = os.read(fd, MAX_README + 1 - len(data))
                if not chunk:
                    break
                data += chunk
        finally:
            os.close(fd)
    except OSError:
        return None, False
    finally:
        os.close(folder_fd)
    shown = block(data[:MAX_README].decode("utf-8", errors="replace"))
    # A replacement character is 3 bytes: cut again, on a character boundary, to hold the bound.
    shown = shown.encode("utf-8")[:MAX_README].decode("utf-8", errors="ignore")
    return shown, len(data) > MAX_README


def show_payload(unit: UnitDir, systemd: Systemd) -> dict:
    files, files_truncated = _files(unit, _scripts(unit, systemd))
    readme, readme_truncated = read_readme(unit.path)
    payload = {
        "name": unit.name,
        "path": text(unit.path, MAX_PATH),
        "descriptor": descriptor_json(unit.descriptor),
        "problems": _texts(unit.problems, MAX_MESSAGE),
        "files": files,
        "readme": readme,
        "readme_truncated": readme_truncated,
    }
    if files_truncated:
        payload["files_truncated"] = True
    return payload
