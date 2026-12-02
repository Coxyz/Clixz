"""The executor of unit fixes: a closed list, revalidated just before each gesture (2.7).

It runs as root inside ``clixz-apply``, behind a plan an Internet-facing MCP
can ask for, on folders that another account may be able to write (that is
precisely what is being fixed). So it trusts nothing it is handed and nothing
on disk:

- three verbs only, each with one shape: ``chown <units.owner> <path>``,
  ``chmod 0NNN <path>``, ``setfacl -b <path>``;
- the path is ``units.dir`` or lies under ``units.dir/<name>/``;
- no binary is run (``chmod``/``chown``/``setfacl`` follow links): every
  component is opened from ``units.dir`` down with ``O_NOFOLLOW``, and the
  change goes through the descriptor (on Linux, an ``O_PATH`` descriptor
  reached by ``/proc/self/fd``), so a link planted between the audit and the
  fix leads nowhere;
- nothing is ever opened for writing, and a mode only ever loses bits.
"""

from __future__ import annotations

import errno
import os
import re
import stat
import sys
from collections.abc import Sequence

from .config import Config, units_dir_issue
from .policy import ApplyResult
from .system import owner_ids
from .units import UNIT_NAME_RE

# Four octal digits with a leading 0: setuid/setgid/sticky can never be set.
_MODE_RE = re.compile(r"^0[0-7]{3}$")
_MAX_PATH = 4096
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# Fallback off Linux (dev machine, tests) where O_PATH does not exist.
# O_NONBLOCK: a FIFO swapped in after the lstat must not hang the open.
# O_NOCTTY: a terminal must never become clixz-apply's controlling tty.
_LEAF_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
_PROC_FD = "/proc/self/fd"
_ACL_ACCESS = "system.posix_acl_access"
_ACL_DEFAULT = "system.posix_acl_default"


class UnitFixRefused(ValueError):
    """A command outside the closed list, or one the disk no longer allows."""


def _units_base(config: Config) -> str:
    base = str(config.units.dir)
    # The same predicate as the config loader, again: a Config built some other
    # way must not put a system tree, the service tree or the plans under root's hand.
    problem = units_dir_issue(base, config.root_dir, config.state.dir)
    if problem:
        raise UnitFixRefused(problem)
    return base


def _relative_parts(config: Config, path: str) -> list[str]:
    """The components of ``path`` under ``units.dir`` ([] for units.dir itself), or refused."""
    if not path or len(path) > _MAX_PATH or "\0" in path:
        raise UnitFixRefused("invalid path")
    # A path that normpath would change ("a//b", "a/./b", "a/../b", "a/") is not
    # silently repaired: the audit never produces one, so it is not ours.
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        raise UnitFixRefused("the path is not absolute and normalised")
    base = _units_base(config)
    if path == base:
        return []
    if not path.startswith(base + "/"):
        raise UnitFixRefused(f"{path} is outside {base}")
    parts = path[len(base) + 1:].split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise UnitFixRefused("invalid path component")
    if not UNIT_NAME_RE.fullmatch(parts[0]):
        raise UnitFixRefused(f"{parts[0]!r} is not a valid unit name")
    return parts


def _allowed_mode_bits(config: Config) -> int:
    """The loosest mode any rule can lead to: a fix keeps x but never goes past ``rule | 0o111``.

    The command carries no role (dir, script, file), so the executor cannot
    pick the one rule that applies: its ceiling is the union of all the rules.
    That is only a ceiling. What actually protects is that a chmod may only
    remove bits from the mode read on the open descriptor, checked at the gesture.
    """
    bits = 0
    for role in config.units.rules:
        bits |= config.units.mode(role)
    return (bits | 0o111) & 0o755


def check_command(config: Config, command: Sequence[str]) -> None:
    """Refuse (UnitFixRefused) anything that is not one of the three fix shapes.

    Shape only: verb, arguments, owner, mode string and path prefix. The disk
    is not touched; ``apply_unit_fixes`` does the descriptor checks.
    """
    if isinstance(command, (str, bytes)) or not isinstance(command, (list, tuple)):
        raise UnitFixRefused("a command is a list of texts")
    if len(command) != 3 or not all(isinstance(arg, str) for arg in command):
        raise UnitFixRefused("a command is three texts: verb, argument, path")
    verb, arg, path = command
    if verb == "chown":
        if arg != config.units.owner:
            raise UnitFixRefused(f"the owner must be {config.units.owner}")
    elif verb == "chmod":
        if not _MODE_RE.fullmatch(arg):
            raise UnitFixRefused("the mode must be four octal digits starting with 0")
        new = int(arg, 8)
        if new & 0o022:
            raise UnitFixRefused("the mode gives write to the group or others")
        if new & ~_allowed_mode_bits(config):
            raise UnitFixRefused("the mode goes beyond the units rules")
    elif verb == "setfacl":
        if arg != "-b":
            raise UnitFixRefused("setfacl only ever runs with -b")
    else:
        raise UnitFixRefused(f"unknown verb {verb!r}")
    _relative_parts(config, path)


def _use_o_path() -> bool:
    return sys.platform == "linux" and hasattr(os, "O_PATH")


def _open_target(config: Config, parts: list[str]) -> tuple[int, os.stat_result, bool]:
    """Open the target without following any link, from ``units.dir`` down: ``(fd, fstat, path_only)``.

    Every directory is opened relative to its parent's descriptor with
    O_NOFOLLOW, so no component can be a link, whatever happens to the paths
    between two calls. The leaf is lstat'ed first so that a device or socket is
    refused early, then checked again on the descriptor.

    On Linux the leaf is opened with O_PATH (``path_only`` is True). An O_PATH
    open does not run the file's open handler. Between the lstat and the open, a
    writer could swap in a device node, and a real open of it by root has side
    effects (/dev/watchdog arms, a tape rewinds). An O_PATH open of it does nothing.
    Elsewhere (macOS: dev machine and tests) the leaf is opened read-only and
    non-blocking.
    """
    fd = os.open(_units_base(config), _DIR_FLAGS)
    try:
        for part in parts[:-1]:
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        if not parts:  # units.dir itself: a directory, opened as such, no open handler to fear
            return fd, os.fstat(fd), False
        leaf = parts[-1]
        before = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
        if not (stat.S_ISREG(before.st_mode) or stat.S_ISDIR(before.st_mode)):
            raise UnitFixRefused("not a regular file or a directory")
        is_dir = os.O_DIRECTORY if stat.S_ISDIR(before.st_mode) else 0
        path_only = _use_o_path()
        flags = (os.O_PATH | os.O_NOFOLLOW if path_only else _LEAF_FLAGS) | is_dir
        child = os.open(leaf, flags, dir_fd=fd)
        os.close(fd)
        fd = child
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
            raise UnitFixRefused("the path changed while it was being opened")
        return fd, st, path_only
    except BaseException:
        os.close(fd)
        raise


def _proc_path(fd: int) -> str:
    """``/proc/self/fd/<fd>``, the way to act on an O_PATH descriptor.

    fchmod, fchown and fremovexattr fail with EBADF on an O_PATH descriptor on
    older kernels. chmod/chown/removexattr on the /proc magic link reach the
    very inode the descriptor holds, never a path looked up again. Without
    /proc the command fails: falling back to a real open would bring the
    device-node race back.
    """
    path = f"{_PROC_FD}/{fd}"
    if not os.path.lexists(path):
        raise UnitFixRefused(f"{_PROC_FD} is unavailable")
    return path


def _remove_acl(target: int | str, is_dir: bool) -> None:
    removexattr = getattr(os, "removexattr", None)
    # POSIX ACLs as xattrs are a Linux thing; elsewhere the names mean nothing.
    if sys.platform != "linux" or removexattr is None:
        raise UnitFixRefused("ACL removal unsupported here")
    for name in (_ACL_ACCESS, _ACL_DEFAULT) if is_dir else (_ACL_ACCESS,):
        try:
            removexattr(target, name)
        except OSError as exc:
            # No such ACL, or a filesystem without ACLs: nothing to remove.
            if exc.errno not in (errno.ENODATA, errno.ENOTSUP, getattr(errno, "ENOATTR", errno.ENODATA)):
                raise


def _apply_one(config: Config, command: list[str]) -> None:
    verb, arg, path = command
    parts = _relative_parts(config, path)
    if verb == "chown":
        ids = owner_ids(arg)
        if ids is None:
            raise UnitFixRefused(f"{arg} does not resolve on this host")
    fd, st, path_only = _open_target(config, parts)
    try:
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise UnitFixRefused("not a regular file or a directory")
        # A hard link planted by a writer of the folder would carry root's change
        # to another inode (/etc/shadow, say). A directory cannot be hard-linked.
        if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
            raise UnitFixRefused("the file has several hard links")
        new = 0
        if verb == "chmod":
            current = st.st_mode & 0o7777
            # A fix never removes x: the x bits read on the open descriptor now, not
            # at the audit, are kept, so a file made executable since the plan stays
            # so. An x bit the command has and the file lacks is refused just below.
            new = int(arg, 8) | (current & 0o111)
            # Re-checked just before the gesture: only removal, and never past the rules.
            if new & ~current:
                raise UnitFixRefused(f"{arg} would add bits to the current mode {current:04o}")
            if new & 0o022 or new & ~_allowed_mode_bits(config):
                raise UnitFixRefused(f"{new:04o} goes beyond the units rules")
        if path_only:
            proc = _proc_path(fd)
            if verb == "chown":
                os.chown(proc, *ids)
            elif verb == "chmod":
                os.chmod(proc, new)
            else:
                _remove_acl(proc, stat.S_ISDIR(st.st_mode))
        elif verb == "chown":
            os.fchown(fd, *ids)
        elif verb == "chmod":
            os.fchmod(fd, new)
        else:
            _remove_acl(fd, stat.S_ISDIR(st.st_mode))
    finally:
        os.close(fd)


def _as_listed(command: object) -> list[str]:
    """A printable, bounded list for ``ApplyResult.failed``, whatever was handed in."""
    if isinstance(command, (list, tuple)):
        return [str(arg)[:200] for arg in command]
    return [str(command)[:200]]


# Not policy's order (setfacl, chown, chmod): a unit file may belong to an
# account that is not root, and that owner could put an ACL back between the
# setfacl and the chown. chown first takes the file away from it; setfacl then
# goes before chmod, because on a path with an ACL chmod would set the mask.
_UNIT_ORDER = {"chown": 0, "setfacl": 1, "chmod": 2}


def order_unit_fixes(commands: list[list[str]]) -> list[list[str]]:
    """Deduplicated, in ``_UNIT_ORDER``: what a unit-fix plan shows is what runs."""
    unique: list[list[str]] = []
    for command in commands:
        if command not in unique:
            unique.append(command)
    return sorted(unique, key=lambda c: (_UNIT_ORDER[c[0]], len(c[-1]), c[-1]))


def apply_unit_fixes(config: Config, commands: list[list[str]]) -> ApplyResult:
    """Apply the unit fixes that pass the closed list; every other one lands in ``failed``.

    One refused or failed command does not stop the others. They run chown,
    then setfacl, then chmod (``_UNIT_ORDER``).
    """
    result = ApplyResult()
    valid: list[list[str]] = []
    for command in commands:
        try:
            check_command(config, command)
        except UnitFixRefused as exc:
            result.failed.append((_as_listed(command), str(exc)))
            continue
        valid.append(list(command))
    for command in order_unit_fixes(valid):
        try:
            _apply_one(config, command)
        except UnitFixRefused as exc:
            result.failed.append((command, str(exc)))
        except OSError as exc:
            result.failed.append((command, exc.strerror or type(exc).__name__))
        except Exception as exc:  # noqa: BLE001 - one bad command must never stop the others
            # The type name only: a message could carry values we do not want in a plan's output.
            result.failed.append((command, type(exc).__name__))
        else:
            result.executed.append(command)
    return result
