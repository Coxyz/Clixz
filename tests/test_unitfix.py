"""The closed-list executor of unit fixes: no link followed, no bit added, nothing written (2.7)."""

from __future__ import annotations

import errno
import grp
import hashlib
import os
import pwd
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _tempunits import allow_temp_units_dir
from clixz.config import UNITS_DIR_FORBIDDEN, Config, StateConfig, UnitsConfig
from clixz.unitfix import UnitFixRefused, apply_unit_fixes, check_command


def _me() -> str:
    return f"{pwd.getpwuid(os.getuid()).pw_name}:{grp.getgrgid(os.getgid()).gr_name}"


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


class UnitFixTests(unittest.TestCase):
    def setUp(self) -> None:
        allow_temp_units_dir(self)
        self._tmp = tempfile.TemporaryDirectory()
        self.top = Path(self._tmp.name)
        self.units = self.top / "units"
        self.units.mkdir()
        self.folder = self.units / "boxyz-collect"
        self.folder.mkdir()
        os.chmod(self.folder, 0o775)  # not the umask's (007 on Boxyz would give 0770)
        self.file = self.folder / "run.sh"
        self.file.write_text("#!/bin/sh\necho hello\n")
        os.chmod(self.file, 0o775)
        self.outside = self.top / "outside.txt"
        self.outside.write_text("not a unit file\n")
        os.chmod(self.outside, 0o664)
        self.config = Config(root_dir=Path("/srv/docker"), categories={},
                             units=UnitsConfig(dir=self.units, owner=_me()))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _refused(self, command: list[str]) -> None:
        result = apply_unit_fixes(self.config, [command])
        self.assertEqual(result.executed, [], command)
        self.assertEqual(len(result.failed), 1, command)
        self.assertEqual(result.failed[0][0], list(command))
        self.assertTrue(result.failed[0][1], "a refusal carries a reason")

    # ─── what works ───────────────────────────────────────────────────────────

    def test_chmod_applied(self) -> None:
        before = _digest(self.file)
        result = apply_unit_fixes(self.config, [["chmod", "0755", str(self.file)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(result.executed, [["chmod", "0755", str(self.file)]])
        self.assertEqual(_mode(self.file), 0o755)
        self.assertEqual(_digest(self.file), before)

    def test_chmod_on_units_dir_and_unit_folder(self) -> None:
        os.chmod(self.units, 0o775)
        os.chmod(self.folder, 0o775)
        result = apply_unit_fixes(self.config, [["chmod", "0755", str(self.units)],
                                                ["chmod", "0755", str(self.folder)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(_mode(self.units), 0o755)
        self.assertEqual(_mode(self.folder), 0o755)

    def test_chmod_in_a_sub_folder(self) -> None:
        sub = self.folder / "lib"
        sub.mkdir()
        f = sub / "helper.py"
        f.write_text("x = 1\n")
        os.chmod(f, 0o664)
        result = apply_unit_fixes(self.config, [["chmod", "0644", str(f)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(_mode(f), 0o644)

    def test_chown_applied(self) -> None:
        result = apply_unit_fixes(self.config, [["chown", _me(), str(self.file)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(result.executed, [["chown", _me(), str(self.file)]])
        st = os.lstat(self.file)
        self.assertEqual((st.st_uid, st.st_gid), (os.getuid(), os.getgid()))

    def test_a_refusal_does_not_stop_the_rest(self) -> None:
        result = apply_unit_fixes(self.config, [["rm", str(self.file)],
                                                ["chmod", "0755", str(self.file)]])
        self.assertEqual(result.executed, [["chmod", "0755", str(self.file)]])
        self.assertEqual([c for c, _ in result.failed], [["rm", str(self.file)]])

    def test_acl_removed_before_chmod(self) -> None:
        calls: list[str] = []

        def removexattr(fd, name):
            calls.append(f"removexattr {name}")
            if name == "system.posix_acl_default":
                raise OSError(errno.ENODATA, "No data available")

        real_fchmod, real_chmod = os.fchmod, os.chmod

        # macOS goes through fchmod, Linux through chmod on /proc/self/fd (O_PATH): either is "the chmod".
        def fchmod(fd, mode):
            calls.append("fchmod")
            real_fchmod(fd, mode)

        def chmod(path, mode, **kwargs):
            calls.append("fchmod")
            real_chmod(path, mode, **kwargs)

        with mock.patch("clixz.unitfix.sys.platform", "linux"), \
                mock.patch("os.removexattr", removexattr, create=True), \
                mock.patch("os.fchmod", fchmod), mock.patch("os.chmod", chmod):
            result = apply_unit_fixes(self.config, [["chmod", "0755", str(self.folder)],
                                                    ["setfacl", "-b", str(self.folder)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(calls, ["removexattr system.posix_acl_access",
                                 "removexattr system.posix_acl_default", "fchmod"])

    def test_acl_on_a_file_has_no_default_acl(self) -> None:
        names: list[str] = []
        with mock.patch("clixz.unitfix.sys.platform", "linux"), \
                mock.patch("os.removexattr", lambda fd, name: names.append(name), create=True):
            result = apply_unit_fixes(self.config, [["setfacl", "-b", str(self.file)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(names, ["system.posix_acl_access"])

    def test_acl_error_other_than_absent_is_a_failure(self) -> None:
        def removexattr(fd, name):
            raise OSError(errno.EPERM, "Operation not permitted")

        with mock.patch("clixz.unitfix.sys.platform", "linux"), \
                mock.patch("os.removexattr", removexattr, create=True):
            result = apply_unit_fixes(self.config, [["setfacl", "-b", str(self.file)]])
        self.assertEqual(result.executed, [])
        self.assertEqual(len(result.failed), 1)

    # ─── refusals ─────────────────────────────────────────────────────────────

    def test_refuses_outside_units_dir(self) -> None:
        for path in ("/etc/passwd", f"{self.units}/../outside.txt", f"{self.units}-evil/x/f",
                     f"{self.units}/boxyz-collect/../../outside.txt", "relative/path",
                     f"{self.units}/Bad_Name/run.sh", f"{self.units}/boxyz-collect//run.sh",
                     f"{self.units}/boxyz-collect/./run.sh", f"{self.units}/boxyz-collect/run.sh/",
                     f"{self.units}/boxyz-collect/run\0.sh", "/"):
            with self.subTest(path=path):
                self._refused(["chmod", "0644", path])
        self.assertEqual(_mode(self.outside), 0o664)
        self.assertEqual(_mode(self.file), 0o775)

    def test_units_dir_at_root_is_refused(self) -> None:
        config = Config(root_dir=Path("/srv/docker"), categories={},
                        units=UnitsConfig(dir=Path("/"), owner=_me()))
        with self.assertRaises(UnitFixRefused):
            check_command(config, ["chmod", "0644", "/etc"])

    def test_a_bad_units_dir_is_refused_by_the_executor(self) -> None:
        # Defence in depth: a Config built without load_config (or a predicate bypassed) must not act.
        for units_dir in ("/etc", "/usr/local/x", "/var/lib/x", "/opt/my units", "/opt/../etc",
                          "//etc", "//var/lib/x", "//"):
            config = Config(root_dir=Path("/srv/docker"), categories={},
                            units=UnitsConfig(dir=Path(units_dir), owner=_me()))
            with self.subTest(units_dir=units_dir), self.assertRaises(UnitFixRefused), \
                    mock.patch("clixz.config.UNITS_DIR_FORBIDDEN", UNITS_DIR_FORBIDDEN):
                # A normalised target path, so that the refusal comes from units.dir itself.
                check_command(config, ["chmod", "0644", f"{os.path.normpath(units_dir).rstrip('/')}/x/f"])
        overlapping = (
            Config(root_dir=self.top, categories={}, units=UnitsConfig(dir=self.units, owner=_me())),
            Config(root_dir=self.folder, categories={}, units=UnitsConfig(dir=self.units, owner=_me())),
            Config(root_dir=Path("/srv/docker"), categories={}, state=StateConfig(dir=self.folder),
                   units=UnitsConfig(dir=self.units, owner=_me())),
        )
        for config in overlapping:
            with self.subTest(root=config.root_dir, state=config.state.dir):
                result = apply_unit_fixes(config, [["chmod", "0755", str(self.file)]])
                self.assertEqual(result.executed, [])
                self.assertIn("overlaps", result.failed[0][1])
        # The real list, unpatched: the temp dir (/tmp, /var/folders) is refused as units.dir.
        with mock.patch("clixz.config.UNITS_DIR_FORBIDDEN", UNITS_DIR_FORBIDDEN):
            result = apply_unit_fixes(self.config, [["chmod", "0755", str(self.file)]])
        self.assertEqual(result.executed, [])
        self.assertEqual(_mode(self.file), 0o775)

    def test_chmod_keeps_x_bits_changed_since_the_audit(self) -> None:
        # The rule never touches x: a file made executable between the audit and the apply stays so.
        os.chmod(self.file, 0o664)
        check_command(self.config, ["chmod", "0644", str(self.file)])  # the plan, at the audit
        os.chmod(self.file, 0o775)
        result = apply_unit_fixes(self.config, [["chmod", "0644", str(self.file)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(_mode(self.file), 0o755)

    def test_unit_fixes_run_chown_then_setfacl_then_chmod(self) -> None:
        # The old owner could re-add an ACL between setfacl and chown: the chown goes first.
        calls: list[str] = []
        real_fchmod, real_chmod, real_fchown, real_chown = os.fchmod, os.chmod, os.fchown, os.chown

        def fchmod(fd, mode):
            calls.append("chmod")
            real_fchmod(fd, mode)

        def chmod(path, mode, **kwargs):
            calls.append("chmod")
            real_chmod(path, mode, **kwargs)

        def fchown(fd, uid, gid):
            calls.append("chown")
            real_fchown(fd, uid, gid)

        def chown(path, uid, gid, **kwargs):
            calls.append("chown")
            real_chown(path, uid, gid, **kwargs)

        with mock.patch("clixz.unitfix.sys.platform", "linux"), \
                mock.patch("os.removexattr", lambda fd, name: calls.append("setfacl"), create=True), \
                mock.patch("os.fchmod", fchmod), mock.patch("os.chmod", chmod), \
                mock.patch("os.fchown", fchown), mock.patch("os.chown", chown):
            result = apply_unit_fixes(self.config, [["chmod", "0755", str(self.file)],
                                                    ["setfacl", "-b", str(self.file)],
                                                    ["chown", _me(), str(self.file)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(calls, ["chown", "setfacl", "chmod"])

    def test_refuses_through_symlink(self) -> None:
        link = self.folder / "link.sh"
        os.symlink(self.outside, link)
        self._refused(["chmod", "0644", str(link)])
        self._refused(["chown", _me(), str(link)])
        with mock.patch("clixz.unitfix.sys.platform", "linux"), \
                mock.patch("os.removexattr", mock.Mock(), create=True) as rx:
            self._refused(["setfacl", "-b", str(link)])
        rx.assert_not_called()
        self.assertEqual(_mode(self.outside), 0o664)

    def test_refuses_a_file_replaced_by_a_link_after_the_plan(self) -> None:
        check_command(self.config, ["chmod", "0644", str(self.file)])  # the plan was fine
        self.file.unlink()
        os.symlink(self.outside, self.file)
        self._refused(["chmod", "0644", str(self.file)])
        self.assertEqual(_mode(self.outside), 0o664)

    def test_refuses_a_linked_intermediate_dir(self) -> None:
        elsewhere = self.top / "elsewhere"
        elsewhere.mkdir()
        target = elsewhere / "f"
        target.write_text("x\n")
        os.chmod(target, 0o664)
        os.symlink(elsewhere, self.folder / "sub")
        self._refused(["chmod", "0644", str(self.folder / "sub" / "f")])
        self.assertEqual(_mode(target), 0o664)

    def test_refuses_a_linked_unit_folder(self) -> None:
        elsewhere = self.top / "real-unit"
        elsewhere.mkdir()
        target = elsewhere / "f"
        target.write_text("x\n")
        os.chmod(target, 0o664)
        os.symlink(elsewhere, self.units / "linked")
        self._refused(["chmod", "0644", str(self.units / "linked" / "f")])
        self._refused(["chmod", "0755", str(self.units / "linked")])
        self.assertEqual(_mode(target), 0o664)

    def test_refuses_a_linked_units_dir(self) -> None:
        real = self.top / "real-units"
        (real / "boxyz-collect").mkdir(parents=True)
        target = real / "boxyz-collect" / "f"
        target.write_text("x\n")
        os.chmod(target, 0o664)
        linked = self.top / "linked-units"
        os.symlink(real, linked)
        config = Config(root_dir=Path("/srv/docker"), categories={},
                        units=UnitsConfig(dir=linked, owner=_me()))
        result = apply_unit_fixes(config, [["chmod", "0644", str(linked / "boxyz-collect" / "f")]])
        self.assertEqual(result.executed, [])
        self.assertEqual(_mode(target), 0o664)

    def test_refuses_a_hard_link(self) -> None:
        # A writer of the folder could hard-link /etc/shadow into it: root's change would land there.
        hard = self.folder / "hard"
        os.link(self.outside, hard)
        self._refused(["chmod", "0644", str(hard)])
        self._refused(["chown", _me(), str(hard)])
        with mock.patch("clixz.unitfix.sys.platform", "linux"), \
                mock.patch("os.removexattr", mock.Mock(), create=True) as rx:
            self._refused(["setfacl", "-b", str(hard)])
        rx.assert_not_called()
        self.assertEqual(_mode(self.outside), 0o664)

    def test_refuses_unknown_verb_and_options(self) -> None:
        p = str(self.file)
        for command in (["rm", p], ["chmod", "-R", "0755", p], ["chown", "nobody:nogroup", p],
                        ["setfacl", "-m", "u:x:rwx", p], ["setfacl", "-b"], ["chmod", "0755"], [],
                        ["chmod", "0755", p, p], ["CHMOD", "0755", p], ["chown", f" {_me()}", p]):
            with self.subTest(command=command):
                self._refused(command)
        self.assertEqual(_mode(self.file), 0o775)

    def test_refuses_non_strings(self) -> None:
        for command in (["chmod", 0o755, str(self.file)], ["chmod", "0755", self.file],
                        "chmod 0755 x", ("chmod", "0755", None)):
            with self.subTest(command=command), self.assertRaises(UnitFixRefused):
                check_command(self.config, command)
        result = apply_unit_fixes(self.config, [["chmod", 0o755, str(self.file)], "chmod", None,
                                                ["chmod", "x" * 1000, str(self.file)]])
        self.assertEqual(result.executed, [])
        self.assertEqual(len(result.failed), 4)
        for listed, _ in result.failed:
            self.assertTrue(all(isinstance(a, str) and len(a) <= 200 for a in listed), listed)
        self.assertEqual(_mode(self.file), 0o775)

    def test_an_unexpected_error_does_not_stop_the_rest(self) -> None:
        other = self.folder / "other.sh"
        other.write_text("x\n")
        os.chmod(other, 0o775)
        with mock.patch("clixz.unitfix.owner_ids", side_effect=RuntimeError("secret-value")):
            result = apply_unit_fixes(self.config, [["chown", _me(), str(self.file)],
                                                    ["chmod", "0755", str(other)]])
        self.assertEqual(result.failed, [(["chown", _me(), str(self.file)], "RuntimeError")])
        self.assertEqual(result.executed, [["chmod", "0755", str(other)]])
        self.assertNotIn("secret-value", repr(result.failed))

    def test_refuses_malformed_modes(self) -> None:
        for mode in ("755", "00755", "0755 ", "4755", "1755", "0o755", "0758", "u-w", "+0755", "07 5"):
            with self.subTest(mode=mode):
                self._refused(["chmod", mode, str(self.file)])
        self.assertEqual(_mode(self.file), 0o775)

    def test_refuses_adding_bits(self) -> None:
        os.chmod(self.file, 0o755)
        self._refused(["chmod", "0777", str(self.file)])
        self._refused(["chmod", "0757", str(self.file)])
        os.chmod(self.file, 0o600)
        self._refused(["chmod", "0644", str(self.file)])
        self.assertEqual(_mode(self.file), 0o600)

    def test_refuses_group_or_other_write_even_if_present(self) -> None:
        os.chmod(self.file, 0o777)
        self._refused(["chmod", "0775", str(self.file)])
        self._refused(["chmod", "0757", str(self.file)])
        self.assertEqual(_mode(self.file), 0o777)

    def test_refuses_a_mode_beyond_the_rules(self) -> None:
        # rules are 755/644 (+x kept): owner write is allowed, but nothing past `rule | 0o111`.
        config = Config(root_dir=Path("/srv/docker"), categories={},
                        units=UnitsConfig(dir=self.units, owner=_me(),
                                          rules={"dir": "500", "script": "500", "file": "400"}))
        os.chmod(self.file, 0o744)
        result = apply_unit_fixes(config, [["chmod", "0744", str(self.file)]])
        self.assertEqual(result.executed, [])
        self.assertEqual(_mode(self.file), 0o744)

    def test_refuses_fifo(self) -> None:
        fifo = self.folder / "pipe"
        os.mkfifo(fifo)
        os.chmod(fifo, 0o664)
        self._refused(["chmod", "0644", str(fifo)])
        self._refused(["chown", _me(), str(fifo)])
        self.assertEqual(_mode(fifo), 0o664)

    def test_refuses_fifo_swapped_in_after_the_lstat(self) -> None:
        # The lstat pre-check is lied to (a FIFO swapped in between lstat and open):
        # the open must not hang (O_NONBLOCK) and the fstat on the descriptor refuses.
        fifo = self.folder / "pipe"
        os.mkfifo(fifo)
        os.chmod(fifo, 0o664)
        real_stat = os.stat

        def lying_stat(path, *args, **kwargs):
            st = real_stat(path, *args, **kwargs)
            if path == "pipe":
                fields = list(st)
                fields[0] = stat.S_IFREG | 0o664
                return os.stat_result(fields)
            return st

        with mock.patch("os.stat", lying_stat):
            self._refused(["chmod", "0644", str(fifo)])
        self.assertEqual(_mode(fifo), 0o664)

    def test_missing_path_is_a_failure(self) -> None:
        self._refused(["chmod", "0644", str(self.folder / "gone")])
        self._refused(["chmod", "0644", str(self.units / "no-such-unit" / "f")])

    def test_owner_that_does_not_resolve(self) -> None:
        config = Config(root_dir=Path("/srv/docker"), categories={},
                        units=UnitsConfig(dir=self.units, owner="no-such-user-x:no-such-group-x"))
        result = apply_unit_fixes(config, [["chown", "no-such-user-x:no-such-group-x", str(self.file)]])
        self.assertEqual(result.executed, [])
        self.assertEqual(len(result.failed), 1)

    def test_acl_removal_without_removexattr(self) -> None:
        with mock.patch("clixz.unitfix.sys.platform", "linux"):
            if hasattr(os, "removexattr"):
                with mock.patch.object(os, "removexattr"):
                    del os.removexattr
                    result = apply_unit_fixes(self.config, [["setfacl", "-b", str(self.file)]])
            else:
                result = apply_unit_fixes(self.config, [["setfacl", "-b", str(self.file)]])
        self.assertEqual(result.executed, [])
        self.assertEqual(len(result.failed), 1)
        self.assertIn("unsupported", result.failed[0][1])

    def test_acl_removal_off_linux(self) -> None:
        with mock.patch("clixz.unitfix.sys.platform", "darwin"), \
                mock.patch("os.removexattr", mock.Mock(), create=True) as rx:
            result = apply_unit_fixes(self.config, [["setfacl", "-b", str(self.file)]])
        rx.assert_not_called()
        self.assertEqual(result.executed, [])
        self.assertIn("unsupported", result.failed[0][1])

    def test_no_write_open(self) -> None:
        flags: list[int] = []
        real_open = os.open

        def recording_open(path, flag, *args, **kwargs):
            flags.append(flag)
            return real_open(path, flag, *args, **kwargs)

        os.chmod(self.folder, 0o775)
        with mock.patch("os.open", recording_open), \
                mock.patch("clixz.unitfix.sys.platform", "linux"), \
                mock.patch("os.removexattr", mock.Mock(), create=True):
            result = apply_unit_fixes(self.config, [["chmod", "0755", str(self.file)],
                                                    ["chown", _me(), str(self.file)],
                                                    ["setfacl", "-b", str(self.file)],
                                                    ["chmod", "0755", str(self.folder)]])
        self.assertEqual(result.failed, [])
        self.assertTrue(flags)
        forbidden = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        for flag in flags:
            self.assertEqual(flag & forbidden, 0, oct(flag))
            self.assertTrue(flag & os.O_NOFOLLOW, oct(flag))


# An O_PATH value no real platform flag uses: the simulated open strips it before the real call.
_FAKE_O_PATH = 1 << 40


class LinuxOPathTests(unittest.TestCase):  # not a UnitFixTests subclass: its tests would run twice
    """The Linux branch (O_PATH + /proc/self/fd), simulated so that it runs on macOS too.

    O_PATH is faked: the open still happens for real, read-only and non-blocking,
    so the fstat and the descriptor are genuine. /dev/fd stands in for
    /proc/self/fd (it exists on macOS and Linux), and chmod/chown on it are
    turned into fchmod/fchown of the descriptor, which is what the kernel does.
    """

    setUp = UnitFixTests.setUp
    tearDown = UnitFixTests.tearDown
    _refused = UnitFixTests._refused

    def _simulate(self, proc_fd: str = "/dev/fd"):
        self.opens: list[tuple[str, int]] = []
        self.acts: list[tuple[str, str]] = []
        real_open, real_fchmod, real_fchown = os.open, os.fchmod, os.fchown

        def fake_open(path, flags, *args, **kwargs):
            self.opens.append((str(path), flags))
            if flags & _FAKE_O_PATH:
                flags = (flags & ~_FAKE_O_PATH) | os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY
            return real_open(path, flags, *args, **kwargs)

        def on_proc(name, real):
            def act(path, *args):
                self.acts.append((name, path))
                self.assertTrue(path.startswith(proc_fd + "/"), path)
                real(int(path.rsplit("/", 1)[1]), *args)
            return act

        stack = [
            mock.patch("clixz.unitfix.sys.platform", "linux"),
            mock.patch("os.O_PATH", _FAKE_O_PATH, create=True),
            mock.patch("clixz.unitfix._PROC_FD", proc_fd),
            mock.patch("os.open", fake_open),
            mock.patch("os.chmod", on_proc("chmod", real_fchmod)),
            mock.patch("os.chown", on_proc("chown", real_fchown)),
            mock.patch("os.removexattr", on_proc("removexattr", lambda fd, name: None), create=True),
            mock.patch("os.fchmod", mock.Mock(side_effect=AssertionError("fchmod on an O_PATH fd"))),
            mock.patch("os.fchown", mock.Mock(side_effect=AssertionError("fchown on an O_PATH fd"))),
        ]
        for patcher in stack:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _leaf_opens(self, name: str) -> list[int]:
        return [flags for path, flags in self.opens if path == name]

    def test_chmod_through_proc(self) -> None:
        before = _digest(self.file)
        self._simulate()
        result = apply_unit_fixes(self.config, [["chmod", "0755", str(self.file)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(_mode(self.file), 0o755)
        self.assertEqual(_digest(self.file), before)
        self.assertEqual([a for a, _ in self.acts], ["chmod"])
        leaf = self._leaf_opens("run.sh")
        self.assertEqual(len(leaf), 1)
        self.assertTrue(leaf[0] & _FAKE_O_PATH and leaf[0] & os.O_NOFOLLOW, oct(leaf[0]))

    def test_chmod_of_a_dir_through_proc(self) -> None:
        sub = self.folder / "lib"
        sub.mkdir()
        os.chmod(sub, 0o775)
        self._simulate()
        result = apply_unit_fixes(self.config, [["chmod", "0755", str(sub)]])
        self.assertEqual(result.failed, [])
        self.assertEqual(_mode(sub), 0o755)
        (flags,) = self._leaf_opens("lib")
        self.assertTrue(flags & _FAKE_O_PATH and flags & os.O_DIRECTORY and flags & os.O_NOFOLLOW)

    def test_chown_and_acl_through_proc(self) -> None:
        self._simulate()
        result = apply_unit_fixes(self.config, [["chown", _me(), str(self.file)],
                                                ["setfacl", "-b", str(self.file)]])
        self.assertEqual(result.failed, [])
        self.assertEqual([a for a, _ in self.acts], ["chown", "removexattr"])

    def test_leaf_never_opened_without_o_path(self) -> None:
        self._simulate()
        apply_unit_fixes(self.config, [["chmod", "0755", str(self.file)],
                                       ["chown", _me(), str(self.file)],
                                       ["setfacl", "-b", str(self.file)]])
        leaf = self._leaf_opens("run.sh")
        self.assertEqual(len(leaf), 3)
        self.assertTrue(all(flags & _FAKE_O_PATH for flags in leaf))

    def test_no_proc_is_a_failure_without_fallback(self) -> None:
        self._simulate(proc_fd="/nonexistent-proc/self/fd")
        result = apply_unit_fixes(self.config, [["chmod", "0755", str(self.file)]])
        self.assertEqual(result.executed, [])
        self.assertEqual(len(result.failed), 1)
        self.assertIn("unavailable", result.failed[0][1])
        self.assertEqual(self.acts, [])
        self.assertTrue(all(flags & _FAKE_O_PATH for flags in self._leaf_opens("run.sh")))
        self.assertEqual(_mode(self.file), 0o775)

    def test_device_like_swap_is_refused_on_the_o_path_fstat(self) -> None:
        # The lstat sees a regular file, the O_PATH open lands on a FIFO: refused before any act.
        fifo = self.folder / "pipe"
        os.mkfifo(fifo)
        os.chmod(fifo, 0o664)
        real_stat = os.stat

        def lying_stat(path, *args, **kwargs):
            st = real_stat(path, *args, **kwargs)
            if path == "pipe":
                fields = list(st)
                fields[0] = stat.S_IFREG | 0o664
                return os.stat_result(fields)
            return st

        self._simulate()
        with mock.patch("os.stat", lying_stat):
            self._refused(["chmod", "0644", str(fifo)])
        self.assertEqual(self.acts, [])
        self.assertTrue(all(flags & _FAKE_O_PATH for flags in self._leaf_opens("pipe")))
        self.assertEqual(_mode(fifo), 0o664)

    def test_hard_link_and_added_bits_refused(self) -> None:
        hard = self.folder / "hard"
        os.link(self.outside, hard)
        os.chmod(self.file, 0o700)
        self._simulate()
        self._refused(["chmod", "0644", str(hard)])
        self._refused(["chmod", "0755", str(self.file)])  # well-formed, but adds r-x to group/others
        self.assertEqual(self.acts, [])
        self.assertEqual(_mode(self.outside), 0o664)
        self.assertEqual(_mode(self.file), 0o700)


if __name__ == "__main__":
    unittest.main()
