"""Discovery of /opt/units and validation of each unit.yaml (2.7)."""

from __future__ import annotations

import calendar
import dataclasses
import grp
import json
import os
import pwd
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from clixz.config import Config, UnitsConfig
from clixz.policy import order_fixes
from clixz.rules import UNIT_RULES, Ignore, LintRules, Policy
from clixz.unitaudit import (
    _check_enabled,
    audit_unit,
    audit_units,
    exec_targets,
    parse_duration,
    parse_timestamp,
    stray,
    unit_status,
    unit_summary,
    writable_by_non_root,
)
from clixz.units import (
    MAX_DESCRIPTOR,
    Descriptor,
    UnitFinding,
    UnitReport,
    _Auditor,
    audit_files,
    audit_units_dir,
    discover,
    fix_mode,
    load_descriptor,
    read_logs_flag,
    resolve_unit,
)
from clixz.unitsys import DpkgUnavailable, ExecLine, SystemdUnavailable, parse_show
from clixz.unitview import block, status_payload
from clixz.unitview import text as view_text

VALID = """\
name: boxyz-networks
description: Keeps the docker networks in line.
kind: timer
units:
  - boxyz-networks.service
  - boxyz-networks.timer
schedule: every 5 minutes
outputs:
  - /var/log/boxyz-networks.log
used_by:
  - clixz
logs: true
"""


def _config(directory: Path) -> Config:
    return Config(root_dir=Path("/srv/docker"), categories={}, units=UnitsConfig(dir=directory))


def _make(root: Path, name: str, text: str | None = VALID, files: tuple[str, ...] = (
        "boxyz-networks.service", "boxyz-networks.timer")) -> Path:
    folder = root / name
    folder.mkdir()
    for f in files:
        (folder / f).write_text("[Unit]\n")
    if text is not None:
        (folder / "unit.yaml").write_text(text)
    return folder


class TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)


class DiscoveryTests(TmpCase):
    def test_discovers_folders_with_descriptor(self) -> None:
        _make(self.root, "boxyz-networks")
        units, bare = discover(_config(self.root))
        self.assertEqual([u.name for u in units], ["boxyz-networks"])
        self.assertEqual(bare, [])
        self.assertEqual(units[0].problems, ())
        self.assertIsNotNone(units[0].descriptor)

    def test_folder_without_descriptor_listed(self) -> None:
        _make(self.root, "boxyz-networks")
        (self.root / "empty").mkdir()
        (self.root / "Bad_Name").mkdir()
        (self.root / "file.txt").write_text("x")
        units, bare = discover(_config(self.root))
        self.assertEqual([u.name for u in units], ["boxyz-networks"])
        self.assertEqual(sorted(p.name for p in bare), ["Bad_Name", "empty"])

    def test_missing_units_dir_is_empty(self) -> None:
        self.assertEqual(discover(_config(self.root / "nope")), ([], []))

    def test_symlinked_folder_is_not_followed(self) -> None:
        real = self.root / "elsewhere"
        real.mkdir()
        _make(real, "boxyz-networks")
        units_dir = self.root / "units"
        units_dir.mkdir()
        os.symlink(real / "boxyz-networks", units_dir / "boxyz-networks")
        units, bare = discover(_config(units_dir))
        self.assertEqual(units, [])
        self.assertEqual([p.name for p in bare], ["boxyz-networks"])

    def test_units_sorted_by_name(self) -> None:
        for n in ("zeta", "alpha"):
            _make(self.root, n, VALID.replace("boxyz-networks", n), (f"{n}.service", f"{n}.timer"))
        units, _ = discover(_config(self.root))
        self.assertEqual([u.name for u in units], ["alpha", "zeta"])


class DescriptorTests(TmpCase):
    def _load(self, text: str | None, name: str = "boxyz-networks", **kw):
        folder = _make(self.root, name, text, **kw)
        return load_descriptor(folder)

    def test_descriptor_valid(self) -> None:
        descriptor, problems = self._load(VALID)
        self.assertEqual(problems, [])
        self.assertEqual(descriptor, Descriptor(
            name="boxyz-networks", description="Keeps the docker networks in line.", kind="timer",
            units=("boxyz-networks.service", "boxyz-networks.timer"), schedule="every 5 minutes",
            outputs=("/var/log/boxyz-networks.log",), used_by=("clixz",), logs=True))

    def _refused(self, text: str | None, needle: str, **kw) -> None:
        descriptor, problems = self._load(text, **kw)
        self.assertIsNone(descriptor)
        self.assertTrue(any(needle in p for p in problems), problems)

    def test_name_differs_from_folder(self) -> None:
        self._refused(VALID.replace("name: boxyz-networks", "name: other"), "name")

    def test_name_missing_is_refused(self) -> None:
        self._refused(VALID.replace("name: boxyz-networks\n", ""), "name")

    def test_unknown_kind(self) -> None:
        self._refused(VALID.replace("kind: timer", "kind: cron"), "kind")

    def test_empty_units(self) -> None:
        self._refused(VALID.split("units:")[0] + "units: []\nlogs: true\nkind: timer\n", "units")

    def test_unit_file_absent(self) -> None:
        self._refused(VALID, "boxyz-networks.timer", files=("boxyz-networks.service",))

    def test_timer_without_timer_file(self) -> None:
        text = VALID.replace("  - boxyz-networks.timer\n", "")
        self._refused(text, ".timer")

    def test_daemon_needs_no_timer(self) -> None:
        text = VALID.replace("  - boxyz-networks.timer\n", "").replace("kind: timer", "kind: daemon")
        descriptor, problems = self._load(text)
        self.assertEqual(problems, [])
        self.assertEqual(descriptor.kind, "daemon")

    def test_unit_file_name_is_validated(self) -> None:
        self._refused(VALID.replace("boxyz-networks.timer", "../x.timer"), "units")

    def test_unknown_key(self) -> None:
        self._refused(VALID + "extra: 1\n", "extra")

    def test_description_too_long(self) -> None:
        self._refused(VALID.replace("Keeps the docker networks in line.", "x" * 501), "description")

    def test_wrong_types(self) -> None:
        self._refused(VALID.replace("schedule: every 5 minutes", "schedule: [a]"), "schedule")

    def test_outputs_must_be_strings(self) -> None:
        self._refused(VALID.replace("  - clixz", "  - 3"), "used_by")

    def test_logs_not_a_bool(self) -> None:
        for bad in ('"yes"', "1", "null"):
            with self.subTest(bad=bad):
                root = Path(tempfile.mkdtemp(dir=self._tmp.name))
                folder = _make(root, "boxyz-networks", VALID.replace("logs: true", f"logs: {bad}"))
                descriptor, problems = load_descriptor(folder)
                self.assertIsNotNone(descriptor)
                self.assertFalse(descriptor.logs)
                self.assertTrue(any("logs" in p for p in problems), problems)

    def test_logs_defaults_to_false_without_problem(self) -> None:
        descriptor, problems = self._load(VALID.replace("logs: true\n", ""))
        self.assertEqual(problems, [])
        self.assertFalse(descriptor.logs)

    def test_file_too_large(self) -> None:
        self._refused(VALID + "# " + "x" * MAX_DESCRIPTOR + "\n", "large")

    def test_not_a_mapping(self) -> None:
        self._refused("- a\n- b\n", "mapping")

    def test_invalid_yaml(self) -> None:
        self._refused("a: [\n", "YAML")

    def test_no_descriptor(self) -> None:
        folder = self.root / "empty"
        folder.mkdir()
        descriptor, problems = load_descriptor(folder)
        self.assertIsNone(descriptor)
        self.assertTrue(problems)

    def test_descriptor_symlink_is_refused(self) -> None:
        folder = _make(self.root, "boxyz-networks", None)
        (self.root / "real.yaml").write_text(VALID)
        os.symlink(self.root / "real.yaml", folder / "unit.yaml")
        descriptor, problems = load_descriptor(folder)
        self.assertIsNone(descriptor)
        self.assertTrue(problems)


class ResolveTests(TmpCase):
    def test_resolve_unit(self) -> None:
        _make(self.root, "boxyz-networks")
        unit = resolve_unit(_config(self.root), "boxyz-networks")
        self.assertEqual(unit.name, "boxyz-networks")
        self.assertEqual(unit.path, self.root / "boxyz-networks")

    def test_resolve_unit_refuses(self) -> None:
        config = _config(self.root)
        for bad in ("../etc", "Boxyz", "", "a/b", True, 42, None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                resolve_unit(config, bad)

    def test_trailing_newline_is_not_a_name(self) -> None:
        # `$` alone matches before a final "\n": the name regexes are applied with fullmatch.
        name = "boxyz-networks\n"
        folder = _make(self.root, "boxyz-networks")
        (self.root / name).mkdir()
        (self.root / name / "unit.yaml").write_text(VALID)
        config = _config(self.root)
        with self.assertRaises(ValueError):
            resolve_unit(config, name)
        with self.assertRaises(ValueError):
            read_logs_flag(self.root, name)
        units, bare = discover(config)
        self.assertEqual([folder], [u.path for u in units])
        self.assertIn(self.root / name, bare)
        # Same for a systemd unit file name in the descriptor (it ends up after journalctl's -u).
        (folder / "unit.yaml").write_text(VALID.replace(
            "  - boxyz-networks.timer", '  - "boxyz-networks.timer\\n"'))
        descriptor, problems = load_descriptor(folder)
        self.assertIsNone(descriptor)
        self.assertTrue(any("file names" in p for p in problems), problems)

    def test_resolve_unknown(self) -> None:
        with self.assertRaises(KeyError):
            resolve_unit(_config(self.root), "ghost")

    def test_resolve_folder_without_descriptor(self) -> None:
        (self.root / "bare").mkdir()
        with self.assertRaises(KeyError):
            resolve_unit(_config(self.root), "bare")


class ReadLogsFlagTests(TmpCase):
    def test_read_logs_flag(self) -> None:
        _make(self.root, "boxyz-networks")
        self.assertEqual(read_logs_flag(self.root, "boxyz-networks"),
                         (True, ("boxyz-networks.service", "boxyz-networks.timer")))

    def test_logs_yes_is_false(self) -> None:
        _make(self.root, "boxyz-networks", VALID.replace("logs: true", 'logs: "yes"'))
        flag, units = read_logs_flag(self.root, "boxyz-networks")
        self.assertFalse(flag)
        self.assertTrue(units)

    def test_invalid_unit_names_are_dropped(self) -> None:
        text = VALID.replace("  - boxyz-networks.timer", "  - ../../etc/passwd.service\n  - Bad.timer")
        _make(self.root, "boxyz-networks", text)
        self.assertEqual(read_logs_flag(self.root, "boxyz-networks"), (True, ("boxyz-networks.service",)))

    def test_no_valid_unit_is_refused(self) -> None:
        text = VALID.split("units:")[0] + "units:\n  - Bad.timer\nlogs: true\n"
        _make(self.root, "boxyz-networks", text)
        with self.assertRaises(ValueError):
            read_logs_flag(self.root, "boxyz-networks")

    def test_descriptor_symlink_is_refused(self) -> None:
        folder = _make(self.root, "boxyz-networks", None)
        (self.root / "real.yaml").write_text(VALID)
        os.symlink(self.root / "real.yaml", folder / "unit.yaml")
        with self.assertRaises(ValueError):
            read_logs_flag(self.root, "boxyz-networks")

    def test_folder_symlink_is_refused(self) -> None:
        real = self.root / "elsewhere"
        real.mkdir()
        _make(real, "boxyz-networks")
        units_dir = self.root / "units"
        units_dir.mkdir()
        os.symlink(real / "boxyz-networks", units_dir / "boxyz-networks")
        with self.assertRaises(ValueError):
            read_logs_flag(units_dir, "boxyz-networks")

    def test_fifo_is_refused_without_blocking(self) -> None:
        folder = _make(self.root, "boxyz-networks", None)
        os.mkfifo(folder / "unit.yaml")
        with self.assertRaises(ValueError):
            read_logs_flag(self.root, "boxyz-networks")

    def test_oversized_is_refused(self) -> None:
        _make(self.root, "boxyz-networks", VALID + "# " + "x" * MAX_DESCRIPTOR + "\n")
        with self.assertRaises(ValueError):
            read_logs_flag(self.root, "boxyz-networks")

    def test_deeply_nested_yaml_is_refused(self) -> None:
        folder = _make(self.root, "boxyz-networks", "[" * 30000)
        descriptor, problems = load_descriptor(folder)
        self.assertIsNone(descriptor)
        self.assertTrue(problems)
        self.assertEqual(len(discover(_config(self.root))[0]), 1)
        with self.assertRaises(ValueError):
            read_logs_flag(self.root, "boxyz-networks")

    def test_name_must_match_folder(self) -> None:
        _make(self.root, "boxyz-networks", VALID.replace("name: boxyz-networks", "name: other"))
        with self.assertRaises(ValueError):
            read_logs_flag(self.root, "boxyz-networks")

    def test_listed_unit_must_be_a_file_of_the_folder(self) -> None:
        _make(self.root, "boxyz-networks", VALID.replace("  - boxyz-networks.timer", "  - sshd.service"))
        with self.assertRaises(ValueError):
            read_logs_flag(self.root, "boxyz-networks")

    def test_listed_unit_symlink_is_refused(self) -> None:
        folder = _make(self.root, "boxyz-networks", files=("boxyz-networks.service",))
        os.symlink("/etc/hostname", folder / "boxyz-networks.timer")
        with self.assertRaises(ValueError):
            read_logs_flag(self.root, "boxyz-networks")

    def test_bad_name_and_missing(self) -> None:
        for bad in ("../x", "Boxyz", "", "ghost"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                read_logs_flag(self.root, bad)

    def test_not_a_mapping_or_bad_units(self) -> None:
        _make(self.root, "a", "- x\n")
        _make(self.root, "b", "logs: true\nunits: nope\n")
        for name in ("a", "b"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                read_logs_flag(self.root, name)


def _me(path: Path) -> str:
    """The owner a fresh file under ``path`` gets, so the audit runs unprivileged.

    The group comes from the folder, not os.getgid(): on macOS a new file takes
    its parent's group.
    """
    st = os.stat(path)
    return f"{pwd.getpwuid(st.st_uid).pw_name}:{grp.getgrgid(st.st_gid).gr_name}"


def _root_owner() -> str:
    return f"{pwd.getpwuid(0).pw_name}:{grp.getgrgid(0).gr_name}"


class FileAuditTests(TmpCase):
    def setUp(self) -> None:
        super().setUp()
        # getfacl is absent on macOS and may see a CI tmpdir's ACL on Linux: decide it here.
        patcher = mock.patch("clixz.units.acl_state", return_value=False)
        self.acl = patcher.start()
        self.addCleanup(patcher.stop)
        self.folder = _make(self.root, "boxyz-networks")
        (self.folder / "run.sh").write_text("#!/bin/sh\n")
        os.chmod(self.folder, 0o755)
        for name in ("unit.yaml", "boxyz-networks.service", "boxyz-networks.timer"):
            os.chmod(self.folder / name, 0o644)
        os.chmod(self.folder / "run.sh", 0o755)
        self.scripts = {self.folder / "run.sh"}

    def _config(self, owner: str | None = None, levels: dict[str, str] | None = None) -> Config:
        lint = LintRules(levels={r.id: r.level for r in UNIT_RULES} | (levels or {}))
        return Config(root_dir=Path("/srv/docker"), categories={},
                      units=UnitsConfig(dir=self.root, owner=owner or _me(self.folder)),
                      policy=Policy(lint=lint))

    def _audit(self, scripts: set[Path] | None | str = "default", **kw) -> list[UnitFinding]:
        config = self._config(**kw)
        unit = discover(config)[0][0]
        return audit_files(config, unit, self.scripts if scripts == "default" else scripts)

    @staticmethod
    def _by(findings: list[UnitFinding], rule: str, path: Path | None = None) -> list[UnitFinding]:
        return [f for f in findings if f.rule == rule and (path is None or f.path == str(path))]

    def test_clean_tree_no_finding(self) -> None:
        self.assertEqual(self._audit(), [])

    def test_a_path_with_control_characters_gets_no_fix(self) -> None:
        # A fix's path goes raw into a plan's commands, which the model reads: a name that
        # runtime.clean would alter (or a C1 / bidi mark) is reported as unauditable, never fixed.
        for name in ("evil\x1b[2J.txt", "bell\x07.txt", "new\nline.txt", "c1\x9b.txt", "bidi\u202e.txt",
                     "shy\u00ad.txt", "joiner\u2060.txt", "invisible\u2064.txt", "tag\U000e0041.txt",
                     "tag-end\U000e007f.txt"):
            path = self.folder / name
            path.write_text("x")
            os.chmod(path, 0o666)
            with self.subTest(name=name):
                found = [f for f in self._audit() if f.path == str(path)]
                self.assertEqual(["unit-mode"], [f.rule for f in found])
                self.assertIsNone(found[0].fix)
                self.assertTrue(found[0].cannot_audit)
            path.unlink()
        # A plain name keeps its fix.
        plain = self.folder / "plain.txt"
        plain.write_text("x")
        os.chmod(plain, 0o666)
        [found] = self._by(self._audit(), "unit-mode", plain)
        self.assertEqual(("chmod", "0644", str(plain)), found.fix)
        self.assertFalse(found.cannot_audit)

    def test_wrong_owner(self) -> None:
        owner = _root_owner()
        if owner == _me(self.folder):
            self.skipTest("running as root")
        findings = self._by(self._audit(owner=owner), "unit-owner", self.folder / "run.sh")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].level, "error")
        self.assertEqual(findings[0].unit, "boxyz-networks")
        self.assertEqual(findings[0].fix, ("chown", owner, str(self.folder / "run.sh")))

    def test_owner_that_does_not_resolve_has_no_fix(self) -> None:
        findings = self._by(self._audit(owner="clixz-no-such-user:clixz-no-such-group"), "unit-owner")
        self.assertTrue(findings)
        for f in findings:
            self.assertIsNone(f.fix)
            self.assertIn("does not resolve", f.message)

    def test_group_writable_script(self) -> None:
        script = self.folder / "run.sh"
        os.chmod(script, 0o775)
        findings = self._by(self._audit(), "unit-mode", script)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].level, "error")
        self.assertEqual(findings[0].fix, ("chmod", "0755", str(script)))

    def test_file_664_becomes_644_and_755_file_keeps_x(self) -> None:
        plain, helper = self.folder / "boxyz-networks.service", self.folder / "helper.sh"
        os.chmod(plain, 0o664)
        helper.write_text("#!/bin/sh\n")
        os.chmod(helper, 0o775)
        findings = self._audit()
        self.assertEqual(self._by(findings, "unit-mode", plain)[0].fix, ("chmod", "0644", str(plain)))
        self.assertEqual(self._by(findings, "unit-mode", helper)[0].fix, ("chmod", "0755", str(helper)))
        exec_bit = self._by(findings, "unit-exec-bit", helper)
        self.assertEqual(len(exec_bit), 1)
        self.assertEqual(exec_bit[0].level, "info")
        self.assertIsNone(exec_bit[0].fix)
        # The script an Exec line targets is not "an executable no Exec line targets".
        self.assertEqual(self._by(findings, "unit-exec-bit", self.folder / "run.sh"), [])

    def test_stricter_mode_is_not_drift(self) -> None:
        for name in (".env", "token.key"):
            (self.folder / name).write_text("SUPERSECRETVALUE\n")
            os.chmod(self.folder / name, 0o600)
        findings = self._audit()
        self.assertEqual(self._by(findings, "unit-mode"), [])
        secrets = self._by(findings, "unit-secret")
        self.assertEqual(sorted(f.path for f in secrets),
                         sorted(str(self.folder / n) for n in (".env", "token.key")))
        for f in secrets:
            self.assertEqual(f.level, "warn")
            self.assertIsNone(f.fix)
            self.assertIn(Path(f.path).name, f.message)
            self.assertNotIn("SUPERSECRETVALUE", f.message)

    def test_secret_names(self) -> None:
        names = ("cert.PEM", "My_Secret.txt", "api-token", "passwords.txt", "id.key")
        harmless = ("environment.txt", "keys.md", "env", "run.py")
        for name in names + harmless:
            (self.folder / name).write_text("x\n")
            os.chmod(self.folder / name, 0o644)
        reported = {Path(f.path).name for f in self._by(self._audit(), "unit-secret")}
        self.assertEqual(reported, set(names))

    def test_setuid_is_drift(self) -> None:
        script = self.folder / "run.sh"
        os.chmod(script, 0o4755)
        if os.stat(script).st_mode & 0o4000 == 0:
            self.skipTest("this filesystem refuses setuid for an unprivileged user")
        findings = self._by(self._audit(), "unit-mode", script)
        self.assertEqual(findings[0].fix, ("chmod", "0755", str(script)))

    def test_sticky_dir_is_drift(self) -> None:
        sub = self.folder / "lib"
        sub.mkdir()
        os.chmod(sub, 0o1755)
        findings = self._by(self._audit(), "unit-mode", sub)
        self.assertEqual(findings[0].fix, ("chmod", "0755", str(sub)))

    def test_symlink_reported_never_fixed(self) -> None:
        target_dir = self.root / "elsewhere"
        target_dir.mkdir()
        (target_dir / "inner").write_text("x")
        os.chmod(target_dir / "inner", 0o777)
        target_file = self.root / "outside.sh"
        target_file.write_text("x")
        os.chmod(target_file, 0o777)
        os.symlink(target_file, self.folder / "link.sh")
        os.symlink(target_dir, self.folder / "venv")
        findings = self._audit(owner=_root_owner())
        for link in (self.folder / "link.sh", self.folder / "venv"):
            at_link = [f for f in findings if f.path == str(link)]
            self.assertEqual([f.rule for f in at_link], ["unit-symlink"], at_link)
            self.assertEqual(at_link[0].level, "error")
            self.assertIsNone(at_link[0].fix)
        self.assertFalse([f for f in findings if f.path.startswith(str(target_dir))
                          or f.path == str(target_file)])
        checked = {str(c.args[0]) for c in self.acl.call_args_list}
        self.assertNotIn(str(self.folder / "link.sh"), checked)
        self.assertNotIn(str(self.folder / "venv"), checked)

    def test_acl_fix_before_chmod(self) -> None:
        script = self.folder / "run.sh"
        os.chmod(script, 0o775)
        self.acl.return_value = True
        findings = self._audit()
        acl = self._by(findings, "unit-acl", script)
        self.assertEqual(acl[0].fix, ("setfacl", "-b", str(script)))
        self.assertEqual(acl[0].level, "error")
        fixes = order_fixes([list(f.fix) for f in findings if f.path == str(script) and f.fix])
        self.assertEqual([f[0] for f in fixes], ["setfacl", "chmod"])

    def test_no_chmod_when_systemd_unknown(self) -> None:
        plain = self.folder / "boxyz-networks.service"
        os.chmod(plain, 0o664)
        owner = _root_owner()
        if owner == _me(self.folder):
            self.skipTest("running as root")
        findings = self._audit(scripts=None, owner=owner)
        mode = self._by(findings, "unit-mode", plain)
        self.assertEqual(len(mode), 1)
        self.assertIsNone(mode[0].fix)
        self.assertEqual(self._by(findings, "unit-owner", plain)[0].fix, ("chown", owner, str(plain)))
        # Without systemd nobody knows which file an Exec line targets.
        self.assertEqual(self._by(findings, "unit-exec-bit"), [])

    def test_level_off_silences(self) -> None:
        helper = self.folder / "helper.sh"
        helper.write_text("#!/bin/sh\n")
        os.chmod(helper, 0o755)
        self.assertTrue(self._by(self._audit(), "unit-exec-bit"))
        self.assertEqual(self._by(self._audit(levels={"unit-exec-bit": "off"}), "unit-exec-bit"), [])

    def test_level_off_fixes_nothing(self) -> None:
        os.chmod(self.folder / "run.sh", 0o777)
        self.assertEqual(self._by(self._audit(levels={"unit-mode": "off"}), "unit-mode"), [])

    def test_level_comes_from_lint(self) -> None:
        os.chmod(self.folder / "run.sh", 0o777)
        findings = self._by(self._audit(levels={"unit-mode": "warn"}), "unit-mode")
        self.assertEqual(findings[0].level, "warn")
        self.assertIsNotNone(findings[0].fix)

    def test_unit_folder_itself_is_audited(self) -> None:
        os.chmod(self.folder, 0o775)
        findings = self._by(self._audit(), "unit-mode", self.folder)
        self.assertEqual(findings[0].fix, ("chmod", "0755", str(self.folder)))

    def test_units_dir_is_audited_as_dir(self) -> None:
        os.chmod(self.root, 0o777)
        findings = audit_units_dir(self._config())
        self.assertEqual([(f.unit, f.rule, f.path, f.fix) for f in findings],
                         [(None, "unit-mode", str(self.root), ("chmod", "0755", str(self.root)))])

    def test_units_dir_symlink_is_reported(self) -> None:
        link = Path(self._tmp.name + "-link")
        os.symlink(self.root, link)
        self.addCleanup(link.unlink)
        config = self._config()
        config = Config(root_dir=config.root_dir, categories={}, policy=config.policy,
                        units=UnitsConfig(dir=link, owner=config.units.owner))
        findings = audit_units_dir(config)
        self.assertEqual([(f.rule, f.fix) for f in findings], [("unit-symlink", None)])

    def test_missing_units_dir_gives_nothing(self) -> None:
        config = self._config()
        config = Config(root_dir=config.root_dir, categories={}, policy=config.policy,
                        units=UnitsConfig(dir=self.root / "nope", owner=config.units.owner))
        self.assertEqual(audit_units_dir(config), [])

    def test_fix_mode(self) -> None:
        for current, rule, expected in ((0o775, 0o755, 0o755), (0o600, 0o644, 0o600),
                                        (0o777, 0o644, 0o755), (0o4755, 0o755, 0o755),
                                        (0o644, 0o755, 0o644), (0o1777, 0o755, 0o755)):
            with self.subTest(current=oct(current), rule=oct(rule)):
                self.assertEqual(fix_mode(current, rule), expected)


class UnitReportTests(unittest.TestCase):
    def _finding(self, rule: str, level: str, fix: tuple[str, ...] | None = None) -> UnitFinding:
        return UnitFinding(unit="u", rule=rule, level=level, path="/opt/units/u/x", message="m", fix=fix)

    def test_worst(self) -> None:
        report = UnitReport(name="u", path=Path("/opt/units/u"), descriptor=None, findings=[], ignored=[])
        self.assertEqual(report.worst, "ok")
        report.findings.append(self._finding("unit-exec-bit", "info"))
        self.assertEqual(report.worst, "info")
        report.findings.append(self._finding("unit-secret", "warn"))
        self.assertEqual(report.worst, "warn")
        report.findings.append(self._finding("unit-mode", "error"))
        self.assertEqual(report.worst, "error")

    def test_ignored_does_not_count_nor_fix(self) -> None:
        ignored = self._finding("unit-mode", "error", ("chmod", "0755", "/opt/units/u/x"))
        report = UnitReport(name="u", path=Path("/opt/units/u"), descriptor=None, findings=[],
                            ignored=[(ignored, "accepted")])
        self.assertEqual(report.worst, "ok")
        self.assertEqual(report.fixes, [])

    def test_fixes_are_ordered(self) -> None:
        report = UnitReport(name="u", path=Path("/opt/units/u"), descriptor=None, findings=[
            self._finding("unit-mode", "error", ("chmod", "0755", "/opt/units/u/x")),
            self._finding("unit-owner", "error", ("chown", "root:root", "/opt/units/u/x")),
            self._finding("unit-acl", "error", ("setfacl", "-b", "/opt/units/u/x")),
            self._finding("unit-symlink", "error"),
        ], ignored=[])
        self.assertEqual([f[0] for f in report.fixes], ["setfacl", "chown", "chmod"])


def _exec(path: str, *args: str) -> str:
    """One Exec block in the `systemctl show` format (see tests/test_unitsys.py)."""
    argv = " ".join((path, *args))
    return (f"{{ path={path} ; argv[]={argv} ; ignore_errors=no ; start_time=[n/a] ; "
            "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }")


def _stamp(t: float) -> str:
    """A timestamp as systemctl prints it under LC_ALL=C (local time)."""
    return time.strftime("%a %Y-%m-%d %H:%M:%S %Z", time.localtime(t))


class FakeSystemd:
    """`systemctl show`, answered from per-unit dicts. Only the requested properties are returned,
    like the real thing, so a caller asking for STATUS_PROPS never sees Environment."""

    def __init__(self, props: dict[str, dict[str, str]] | None = None) -> None:
        self.props = props or {}
        self.error: Exception | None = None
        self.calls: list[tuple[str, tuple[str, ...]]] = []

    def show(self, unit: str, props) -> dict[str, str]:
        self.calls.append((unit, tuple(props)))
        if self.error is not None:
            raise self.error
        known = self.props.get(unit, {"Id": unit, "LoadState": "not-found", "ActiveState": "inactive"})
        return {k: v for k, v in known.items() if k in props}


class SystemdAuditTests(TmpCase):
    def setUp(self) -> None:
        super().setUp()
        # One decision for both the file audit and the Exec-target writability check.
        self.acl = mock.Mock(return_value=False)
        for target in ("clixz.units.acl_state", "clixz.unitaudit.acl_state"):
            patcher = mock.patch(target, new=self.acl)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.units = self.root / "units"
        self.units.mkdir()
        self.etc = self.root / "etc"
        self.etc.mkdir()
        self.ignores: tuple[Ignore, ...] = ()
        self.now = time.time()

    def _unit(self, kind: str = "daemon", name: str = "x") -> Path:
        files = [f"{name}.service"] + ([f"{name}.timer"] if kind == "timer" else [])
        folder = self.units / name
        folder.mkdir()
        for f in files:
            (folder / f).write_text("[Unit]\n")
            os.chmod(folder / f, 0o644)
            os.symlink(folder / f, self.etc / f)
        (folder / "run.sh").write_text("#!/bin/sh\n")
        os.chmod(folder / "run.sh", 0o755)
        (folder / "unit.yaml").write_text(
            f"name: {name}\nkind: {kind}\nunits:\n" + "".join(f"  - {f}\n" for f in files))
        os.chmod(folder / "unit.yaml", 0o644)
        os.chmod(folder, 0o755)
        os.chmod(self.units, 0o755)
        st = os.stat(folder)
        self.root_ids = (st.st_uid, st.st_gid)
        self.folder = folder
        self.fake = FakeSystemd({
            f"{name}.service": {
                "Id": f"{name}.service", "LoadState": "loaded", "ActiveState": "active",
                "SubState": "running", "Result": "success", "UnitFileState": "enabled",
                "DropInPaths": "", "NRestarts": "2", "FragmentPath": str(self.etc / f"{name}.service"),
                "ExecStart": _exec(str(folder / "run.sh")), "Environment": "LANG=C",
                "TimersMonotonic": "", "TimersCalendar": "",
            },
        })
        if kind == "timer":
            self.fake.props[f"{name}.service"].update(UnitFileState="static", ActiveState="inactive",
                                                      SubState="dead")
            self.fake.props[f"{name}.timer"] = {
                "Id": f"{name}.timer", "LoadState": "loaded", "ActiveState": "active",
                "SubState": "waiting", "Result": "success", "UnitFileState": "enabled",
                "DropInPaths": "", "LastTriggerUSec": _stamp(self.now - 10),
                "NextElapseUSecRealtime": "", "NextElapseUSecMonotonic": "1min",
                "TimersMonotonic": "{ OnUnitActiveUSec=30s ; next_elapse=1min ; }",
                "TimersCalendar": "",
            }
        return folder

    def _config(self, levels: dict[str, str] | None = None) -> Config:
        lint = LintRules(levels={r.id: r.level for r in UNIT_RULES} | (levels or {}))
        return Config(root_dir=Path("/srv/docker"), categories={},
                      units=UnitsConfig(dir=self.units, owner=_me(self.folder)),
                      policy=Policy(lint=lint, ignores=self.ignores))

    def _report(self, **kw):
        config = self._config()
        unit = resolve_unit(config, self.folder.name)
        return audit_unit(config, unit, self.fake, now=self.now, etc_dir=self.etc,
                          root_ids=self.root_ids, **kw)

    def _rules(self, report) -> list[str]:
        return [f.rule for f in report.findings]

    def _show(self, unit: str = "x.service") -> dict[str, str]:
        return self.fake.props[unit]

    def test_clean_unit_has_no_finding(self) -> None:
        self._unit()
        report = self._report()
        self.assertEqual(report.findings, [], report.findings)
        self.assertEqual(report.name, "x")

    def test_linked_unit_is_clean(self) -> None:
        self._unit()
        rules = self._rules(self._report())
        self.assertNotIn("unit-not-linked", rules)
        self.assertNotIn("unit-not-enabled", rules)

    def test_copied_unit_is_not_linked(self) -> None:
        self._unit()
        (self.etc / "x.service").unlink()
        (self.etc / "x.service").write_text("[Unit]\n")
        found = [f for f in self._report().findings if f.rule == "unit-not-linked"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].level, "error")
        self.assertIn("copy", found[0].message)

    def test_link_elsewhere_is_not_linked(self) -> None:
        self._unit()
        (self.etc / "x.service").unlink()
        os.symlink(self.root / "elsewhere.service", self.etc / "x.service")
        self.assertIn("unit-not-linked", self._rules(self._report()))
        (self.etc / "x.service").unlink()
        self.assertIn("unit-not-linked", self._rules(self._report()))  # absent

    def test_relative_link_into_the_folder_is_linked(self) -> None:
        self._unit()
        (self.etc / "x.service").unlink()
        os.symlink(os.path.relpath(self.folder / "x.service", self.etc), self.etc / "x.service")
        self.assertNotIn("unit-not-linked", self._rules(self._report()))

    def test_not_enabled_daemon(self) -> None:
        self._unit()
        self._show()["UnitFileState"] = "linked"
        found = [f for f in self._report().findings if f.rule == "unit-not-enabled"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].level, "warn")

    def test_timer_service_may_be_static(self) -> None:
        self._unit("timer")
        self.assertEqual(self._report().findings, [])
        for state in ("linked", "indirect"):
            self._show()["UnitFileState"] = state
            self.assertEqual(self._rules(self._report()), [])
        self._show("x.timer")["UnitFileState"] = "disabled"
        found = [f for f in self._report().findings if f.rule == "unit-not-enabled"]
        self.assertEqual([f.path for f in found], [str(self.etc / "x.timer")])

    def test_exec_outside(self) -> None:
        self._unit()
        self._show()["ExecStart"] = _exec("/opt/repos/x/run")
        found = [f for f in self._report().findings if f.rule == "unit-exec-outside"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].level, "error")
        self.assertIn("/opt/repos/x/run", found[0].message)

        self._show()["ExecStart"] = _exec("/usr/bin/python3", "-I", str(self.folder / "run.sh"))
        self.assertNotIn("unit-exec-outside", self._rules(self._report()))
        self._show()["ExecStart"] = _exec("/usr/bin/python3", "-c", "print(1)")
        self.assertIn("unit-exec-outside", self._rules(self._report()))
        self._show()["ExecStart"] = _exec("/usr/bin/docker", "network", "ls")
        self.assertNotIn("unit-exec-outside", self._rules(self._report()))

    def test_interpreter_script_counts_as_script(self) -> None:
        folder = self._unit()
        (folder / "run.py").write_text("print(1)\n")
        os.chmod(folder / "run.py", 0o775)
        self._show()["ExecStart"] = _exec("/usr/bin/python3", "-I", str(folder / "run.py"))
        report = self._report()
        mode = [f for f in report.findings if f.rule == "unit-mode" and f.path == str(folder / "run.py")]
        self.assertEqual(mode[0].fix, ("chmod", "0755", str(folder / "run.py")))
        # run.sh is no longer an Exec target: an executable file nothing targets.
        self.assertIn(("unit-exec-bit", str(folder / "run.sh")),
                      [(f.rule, f.path) for f in report.findings])

    def test_exec_targets(self) -> None:
        folder = self._unit()
        run = str(folder / "run.py")
        cases = {
            (("/usr/bin/python3", "-I", run),): ({run}, 0),
            (("/usr/bin/python3", "-W", "ignore", "-u", run),): ({run}, 0),
            (("/usr/bin/python3", "-Wignore", "--", run),): ({run}, 0),
            (("/usr/bin/python3.11", "-B", run, "--flag"),): ({run}, 0),
            (("/bin/bash", "-e", "-o", "pipefail", run),): ({run}, 0),
            (("/usr/bin/python3", "-c", "import os"),): (set(), 1),
            (("/usr/bin/python3", "-Ic", "import os"),): (set(), 1),
            (("/usr/bin/python3", "-m", "http.server"),): (set(), 1),
            (("/bin/bash", "-ec", "rm -rf /"),): (set(), 1),
            (("/usr/bin/perl", "-e", "1"),): (set(), 1),
            (("/usr/bin/python3", "run.py"),): (set(), 1),               # relative: unknown folder
            (("/usr/bin/python3", "-"),): (set(), 1),                    # stdin
            (("/usr/bin/python3",),): (set(), 1),                        # no script at all
            (("/usr/bin/python3", "/opt/other/run.py"),): (set(), 1),
            (("/usr/local/bin/python3", run),): (set(), 1),              # not a system interpreter
            ((str(folder / "." / "run.sh"),),): ({str(folder / "run.sh")}, 0),
            ((str(folder / ".." / "y" / "run.sh"),),): (set(), 1),
            (("/usr/bin/docker", "network", "ls"),): (set(), 0),
            (("/bin/bash", "-s", run),): (set(), 1),                     # code from stdin, run is $1
            (("/bin/sh", "-es", run),): (set(), 1),
            (("/bin/sh", "+o", "posix", run),): ({run}, 0),
            (("/usr/bin/env", "-i", "LANG=C", "/usr/bin/python3", "-I", run),): ({run}, 0),
            (("/usr/bin/env", "-u", "HOME", "--chdir=/", "--", "sh", run),): ({run}, 0),
            (("/usr/bin/env", "-C", "/", "SECRET=x", "/opt/repos/x/run"),): (set(), 1),
            (("/usr/bin/env", "python3", "-c", "1"),): (set(), 1),
            (("/usr/bin/env", "no-such-command-clixz"),): (set(), 1),
            (("/usr/bin/env", "./run.py"),): (set(), 1),
            (("/usr/bin/env", "LANG=C"),): (set(), 1),                   # no command at all
            (("/usr/bin/env", "-S", "python3 -I x"),): (set(), 1),
            (("/usr/bin/env", "--split-string=sh run"),): (set(), 1),
            (("/usr/bin/env", "-iS", "sh"),): (set(), 1),
            (("/usr/bin/sudo", "-u", "nobody", run),): (set(), 1),
            (("/usr/bin/timeout", "10", run),): (set(), 1),
            (("/usr/bin/env", "nice", run),): (set(), 1),                # a launcher behind env
            (("/usr/bin/env", "PATH=/srv/x", "python3", run),): (set(), 1),  # (a) PATH= skipped
            # PATH= set by an outer env reaches the inner env's execvp.
            (("/usr/bin/env", "PATH=/srv/x", "/usr/bin/env", "python3", run),): (set(), 1),
            (("/usr/bin/env", "LANG=C", "/usr/bin/env", "sh", run),): ({run}, 0),
            (("/usr/bin/env", "PATH=/srv/x", "/usr/bin/python3", run),): ({run}, 0),  # absolute: fine
            (("/usr/bin/env", "-a", "x", "/usr/bin/python3", run),): (set(), 1),
            (("/usr/bin/env", "--argv0=x", "/usr/bin/python3", run),): (set(), 1),
            (("/usr/bin/env", "--block-signal", "/usr/bin/python3", run),): (set(), 1),
            (("/usr/bin/env", "-iv", "--null", "--debug", "-", "/usr/bin/python3", run),): ({run}, 0),
            (("/usr/bin/env", "-uHOME", "-C/", "--unset", "X", "/usr/bin/python3", run),): ({run}, 0),
            (("/sbin/ip", "link"),): (set(), 0),
        }
        for argvs, (scripts, outside) in cases.items():
            lines = [ExecLine("ExecStart", argv[0], argv) for argv in argvs]
            with self.subTest(argv=argvs):
                got_scripts, findings = exec_targets(folder, lines)
                self.assertEqual({str(p) for p in got_scripts}, scripts)
                self.assertEqual(len(findings), outside, findings)
                for f in findings:
                    self.assertEqual(f.rule, "unit-exec-outside")
        # Inline code is named as such, and the code itself never appears in the message.
        _, findings = exec_targets(folder, [ExecLine("ExecStart", "/bin/sh", ("/bin/sh", "-c", run))])
        self.assertIn("command line (-c)", findings[0].message)
        _, findings = exec_targets(folder, [ExecLine("ExecStart", "/usr/bin/python3",
                                                     ("/usr/bin/python3", "-c", "TOKEN=s3cr3t"))])
        self.assertNotIn("s3cr3t", findings[0].message)
        _, findings = exec_targets(folder, [ExecLine("ExecStart", "/bin/sh",
                                                     ("/bin/sh", "-e", "hunter2"))])
        self.assertNotIn("hunter2", findings[0].message)
        _, findings = exec_targets(folder, [ExecLine("ExecStart", "/bin/bash", ("/bin/bash", "-s", run))])
        self.assertIn("standard input (-s)", findings[0].message)
        _, findings = exec_targets(folder, [ExecLine("ExecStart", "/usr/bin/env",
                                                     ("/usr/bin/env", "-S", "TOKEN=s3cr3t sh"))])
        self.assertIn("splits a string into a command", findings[0].message)
        self.assertNotIn("s3cr3t", findings[0].message)
        _, findings = exec_targets(folder, [ExecLine("ExecStart", "/usr/bin/flock",
                                                     ("/usr/bin/flock", "/run/x.lock", run))])
        self.assertIn("flock runs another command; clixz cannot vouch for it", findings[0].message)
        self.assertIn("ignore.yaml", findings[0].message)

    def test_env_bare_name_with_overridable_path(self) -> None:
        folder = self._unit()
        self._show()["ExecStart"] = _exec("/usr/bin/env", "sh", str(folder / "run.sh"))
        self.assertEqual(self._report().findings, [])  # control: PATH cannot be overridden
        for key, value in (("Environment", "LANG=C PATH=/srv/x"),                       # (b)
                           ("EnvironmentFiles", "/etc/default/x-secret-path (ignore_errors=no)")):  # (c)
            with self.subTest(key=key):
                self._show()[key] = value
                report = self._report()
                found = [f for f in report.findings if f.rule == "unit-exec-outside"]
                self.assertEqual(len(found), 1)
                self.assertIn("overridable PATH", found[0].message)
                self.assertNotIn("/srv/x", repr(report))
                self.assertNotIn("x-secret-path", repr(report))
                del self._show()[key]
        self._show()["Environment"] = "LANG=C"
        self._show()["ExecStart"] = _exec("/usr/bin/env", "PATH=/srv/x", "sh", str(folder / "run.sh"))
        self.assertIn("unit-exec-outside", self._rules(self._report()))  # (a)
        _, findings = exec_targets(folder, [ExecLine("ExecStart", "/usr/bin/env",
                                                     ("/usr/bin/env", "-a", "x", "sh"))])
        self.assertIn("not understood", findings[0].message)

    def test_unreadable_unit_folder_is_reported(self) -> None:
        self._unit()
        config = self._config()
        ghost = dataclasses.replace(resolve_unit(config, "x"), path=self.units / "vanished")
        found = audit_files(config, ghost, set())
        self.assertEqual([(f.rule, f.path, f.fix, f.cannot_audit) for f in found],
                         [("unit-mode", str(self.units / "vanished"), None, True)])
        self.assertIn("unreadable", found[0].message)

    def test_exec_writable(self) -> None:
        folder = self._unit()
        bad = self.root / "bad"
        bad.mkdir()
        (bad / "tool").write_text("x")
        os.chmod(bad, 0o777)
        self._show()["ExecStartPre"] = _exec(str(bad / "tool"))
        found = [f for f in self._report().findings if f.rule == "unit-exec-writable"]
        self.assertEqual(len(found), 1)
        self.assertIn(os.path.realpath(bad), found[0].message)
        self.assertIsNone(found[0].fix)

        # Inside the folder: named in the folder's terms; owner/mode findings carry the fix.
        del self._show()["ExecStartPre"]
        sub = folder / "lib"
        sub.mkdir()
        (sub / "tool.sh").write_text("x")
        os.chmod(sub / "tool.sh", 0o755)
        os.chmod(sub, 0o777)
        self._show()["ExecStart"] = _exec(str(sub / "tool.sh"))
        report = self._report()
        found = [f for f in report.findings if f.rule == "unit-exec-writable"]
        self.assertEqual([f.path for f in found], [str(sub)])
        self.assertIsNone(found[0].fix)
        self.assertIn(("chmod", "0755", str(sub)), [f.fix for f in report.findings])

    def test_writable_by_non_root(self) -> None:
        self._unit()
        ids = {"root_uid": self.root_ids[0], "root_gid": self.root_ids[1]}
        d = self.root / "d"
        d.mkdir()
        (d / "f").write_text("x")
        os.chmod(d / "f", 0o644)  # explicit: the umask (007 on Boxyz) would make it group-writable
        os.chmod(d, 0o755)
        self.assertIsNone(writable_by_non_root(d / "f", **ids))
        os.chmod(d, 0o757)
        self.assertEqual(writable_by_non_root(d / "f", **ids), os.path.realpath(d))
        os.chmod(d, 0o1777)  # sticky: others cannot replace an entry they do not own
        self.assertIsNone(writable_by_non_root(d / "f", **ids))
        # ...but anybody can create a missing one: the sticky folder itself is then offending.
        self.assertEqual(writable_by_non_root(d / "missing", **ids), os.path.realpath(d))
        self.assertEqual(writable_by_non_root(d / "gone" / "deeper", **ids), os.path.realpath(d))
        # ...and an entry that is not root's may be replaced by its owner.
        self.assertEqual(writable_by_non_root(d / "f", root_uid=self.root_ids[0] + 12345,
                                              root_gid=self.root_ids[1]) is not None, True)
        os.chmod(d, 0o1775)  # same rule for a group-writable sticky folder of a non-root group
        self.assertEqual(writable_by_non_root(d / "missing", root_uid=self.root_ids[0], root_gid=0),
                         os.path.realpath(d))
        self.assertIsNone(writable_by_non_root(d / "f", root_uid=self.root_ids[0], root_gid=0))
        os.chmod(d, 0o775)
        self.assertIsNone(writable_by_non_root(d / "f", **ids))  # group is the trusted gid
        self.assertEqual(writable_by_non_root(d / "f", root_uid=self.root_ids[0], root_gid=0),
                         os.path.realpath(d))
        os.chmod(d, 0o755)
        os.chmod(d / "f", 0o646)
        self.assertEqual(writable_by_non_root(d / "f", **ids), os.path.realpath(d / "f"))
        os.chmod(d / "f", 0o644)
        # Not the trusted uid: real root is always trusted, nobody else.
        if self.root_ids[0] != 0:
            self.assertIsNotNone(writable_by_non_root(d / "f"))
        self.acl.return_value = True
        self.assertIsNotNone(writable_by_non_root(d / "f", **ids))

    def test_missing_target_in_root_folder_is_not_writable_but_reported(self) -> None:
        self._unit()
        ids = {"root_uid": self.root_ids[0], "root_gid": self.root_ids[1]}
        d = self.root / "d"
        d.mkdir()
        os.chmod(d, 0o755)
        self.assertIsNone(writable_by_non_root(d / "missing", **ids))
        self._show()["ExecStartPost"] = _exec(str(self.folder / "gone.sh"))
        found = [f for f in self._report().findings if f.rule == "unit-exec-writable"]
        self.assertEqual([f.path for f in found], [str(self.folder / "gone.sh")])
        self.assertIn("missing", found[0].message)
        self.assertNotIn("create it", found[0].message)

    def test_missing_target_under_sticky_folder_is_flagged(self) -> None:
        self._unit()
        sticky = self.root / "sticky"
        sticky.mkdir()
        os.chmod(sticky, 0o1777)
        self._show()["ExecStartPost"] = _exec(str(sticky / "tool"))
        found = [f for f in self._report().findings if f.rule == "unit-exec-writable"]
        self.assertEqual(len(found), 1)
        self.assertIn(f"{os.path.realpath(sticky)} lets a non-root account create it", found[0].message)
        # Once it exists and belongs to the trusted account, the sticky folder is fine.
        (sticky / "tool").write_text("x")
        self.assertNotIn("unit-exec-writable", self._rules(self._report()))

    def test_writable_resolves_system_links_but_not_folder_links(self) -> None:
        folder = self._unit()
        ids = {"root_uid": self.root_ids[0], "root_gid": self.root_ids[1]}
        real = self.root / "real"
        real.mkdir()
        (real / "tool").write_text("x")
        os.symlink(real, self.root / "bin")
        # Outside a unit folder the link is resolved, as /bin -> /usr/bin is.
        self.assertIsNone(writable_by_non_root(self.root / "bin" / "tool", **ids))
        # Inside it, a link is never followed: the link itself is the offending path.
        os.symlink(real, folder / "lib")
        self.assertEqual(writable_by_non_root(folder / "lib" / "tool", inside=folder, **ids),
                         str(folder / "lib"))

    def test_dropin_listed(self) -> None:
        self._unit()
        drop = "/etc/systemd/system/x.service.d/override.conf"
        self._show()["DropInPaths"] = f"{drop} /run/systemd/system/x.service.d/50-y.conf"
        found = [f for f in self._report().findings if f.rule == "unit-dropin"]
        self.assertEqual([f.path for f in found], [drop, "/run/systemd/system/x.service.d/50-y.conf"])
        self.assertEqual(found[0].level, "warn")

    def test_secret_env_names_only(self) -> None:
        self._unit()
        self._show()["Environment"] = 'API_TOKEN=s3cr3t LANG=C "DB_PASSWORD=pa ss" MyKey=s3cr3t'
        report = self._report()
        found = [f for f in report.findings if f.rule == "unit-secret"]
        self.assertEqual(sorted(f.message.split()[2] for f in found), ["API_TOKEN", "DB_PASSWORD", "MyKey"])
        for f in found:
            self.assertEqual(f.level, "warn")
        blob = repr(report) + json.dumps(dataclasses.asdict(report), default=str)
        self.assertNotIn("s3cr3t", blob)
        self.assertNotIn("pa ss", blob)

    def test_failed(self) -> None:
        self._unit()
        self._show()["ActiveState"] = "failed"
        self.assertIn("unit-failed", self._rules(self._report()))
        self._show()["ActiveState"] = "inactive"
        self._show()["Result"] = "exit-code"
        found = [f for f in self._report().findings if f.rule == "unit-failed"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].level, "error")

    def test_timer_late(self) -> None:
        self._unit("timer")
        timer = self._show("x.timer")
        timer["LastTriggerUSec"] = _stamp(self.now - 120)
        self.assertIn("unit-timer-late", self._rules(self._report()))
        timer["LastTriggerUSec"] = _stamp(self.now - 60)
        self.assertNotIn("unit-timer-late", self._rules(self._report()))
        timer["TimersMonotonic"] = "{ OnUnitInactiveUSec=1min 30s ; next_elapse=0 ; }"
        timer["LastTriggerUSec"] = _stamp(self.now - 200)
        self.assertNotIn("unit-timer-late", self._rules(self._report()))
        timer["LastTriggerUSec"] = _stamp(self.now - 300)
        self.assertIn("unit-timer-late", self._rules(self._report()))
        # Calendar only: late when the next elapse is over an hour in the past.
        timer["TimersMonotonic"] = ""
        timer["TimersCalendar"] = "{ OnCalendar=*-*-* 03:00:00 ; next_elapse=… }"
        timer["NextElapseUSecRealtime"] = _stamp(self.now - 7200)
        self.assertIn("unit-timer-late", self._rules(self._report()))
        timer["NextElapseUSecRealtime"] = _stamp(self.now - 600)
        self.assertNotIn("unit-timer-late", self._rules(self._report()))
        # An inactive timer is not late, it is stopped.
        timer["NextElapseUSecRealtime"] = _stamp(self.now - 7200)
        timer["ActiveState"] = "inactive"
        self.assertNotIn("unit-timer-late", self._rules(self._report()))

    def test_active_timer_without_next_run_is_late(self) -> None:
        # Seen on Boxyz: a timer active with no next elapse anywhere never fires again.
        self._unit("timer")
        timer = self._show("x.timer")
        timer.update(NextElapseUSecRealtime="", NextElapseUSecMonotonic="",
                     TimersMonotonic="", TimersCalendar="")
        found = [f for f in self._report().findings if f.rule == "unit-timer-late"]
        self.assertEqual(len(found), 1, found)
        self.assertEqual(found[0].level, "warn")
        self.assertIn("active but has no next run", found[0].message)
        # Every spelling of "nothing" counts as nothing.
        for realtime, monotonic in (("n/a", "infinity"), ("0", "0"), ("", "n/a")):
            timer.update(NextElapseUSecRealtime=realtime, NextElapseUSecMonotonic=monotonic,
                         TimersMonotonic="{ OnBootSec=5min ; next_elapse=0 ; }",
                         TimersCalendar="{ OnCalendar=*-*-* 03:00:00 ; next_elapse=n/a ; }")
            self.assertIn("unit-timer-late", self._rules(self._report()), (realtime, monotonic))
        # Inactive: stopped, not late.
        timer["ActiveState"] = "inactive"
        self.assertNotIn("unit-timer-late", self._rules(self._report()))

    def test_timer_with_a_next_run_somewhere_is_not_late(self) -> None:
        self._unit("timer")
        timer = self._show("x.timer")
        # A monotonic timer: empty realtime, but a next monotonic elapse.
        timer.update(NextElapseUSecRealtime="", NextElapseUSecMonotonic="2min",
                     TimersMonotonic="", TimersCalendar="")
        self.assertNotIn("unit-timer-late", self._rules(self._report()))
        # Only a next_elapse= in the timer lists.
        timer.update(NextElapseUSecMonotonic="", TimersCalendar=(
            "{ OnCalendar=*-*-* 03:00:00 ; next_elapse=Thu 2026-12-03 03:00:00 CET ; }"))
        self.assertNotIn("unit-timer-late", self._rules(self._report()))
        timer.update(TimersCalendar="", TimersMonotonic="{ OnBootSec=5min ; next_elapse=4min ; }")
        self.assertNotIn("unit-timer-late", self._rules(self._report()))
        # Only a future realtime elapse.
        timer.update(TimersMonotonic="", NextElapseUSecRealtime=_stamp(self.now + 600))
        self.assertNotIn("unit-timer-late", self._rules(self._report()))
        # Unparseable is not "nothing": no guessing, no finding.
        timer.update(NextElapseUSecRealtime="soon-ish")
        self.assertNotIn("unit-timer-late", self._rules(self._report()))

    def test_timer_unparseable_never_crashes(self) -> None:
        self._unit("timer")
        timer = self._show("x.timer")
        for last, mono in (("n/a", "{ OnUnitActiveUSec=30s ; }"), ("garbage", "{ OnUnitActiveUSec=30s ; }"),
                           ("", ""), (_stamp(self.now - 999), "{ OnUnitActiveUSec=zz ; }"),
                           (_stamp(self.now - 999), "{ OnUnitActiveUSec=0 ; }")):
            timer["LastTriggerUSec"], timer["TimersMonotonic"] = last, mono
            timer["NextElapseUSecRealtime"] = "n/a"
            with self.subTest(last=last, mono=mono):
                self.assertNotIn("unit-timer-late", self._rules(self._report()))

    def test_elapsed_one_shot_timer_is_not_late(self) -> None:
        # A one-shot timer (OnBootSec= alone, OnActiveSec=…) stays active/elapsed with nothing
        # scheduled, by design: "no next run" is not lateness there.
        self._unit("timer")
        timer = self._show("x.timer")
        timer.update(NextElapseUSecRealtime="", NextElapseUSecMonotonic="",
                     TimersMonotonic="{ OnBootUSec=30s ; next_elapse=0 ; }", TimersCalendar="",
                     SubState="elapsed")
        self.assertNotIn("unit-timer-late", self._rules(self._report()))
        timer["SubState"] = "waiting"
        self.assertIn("unit-timer-late", self._rules(self._report()))

    def test_boxyz_timer_output_is_not_late(self) -> None:
        # Verbatim `systemctl show` of a Boxyz timer (systemd 252): a monotonic next elapse only,
        # NextElapseUSecRealtime empty, two TimersMonotonic lines.
        self._unit("timer")
        verbatim = parse_show(
            "TimersMonotonic={ OnUnitActiveUSec=30s ; next_elapse=2h 1.638699s }\n"
            "TimersMonotonic={ OnBootUSec=30s ; next_elapse=30s }\n"
            "NextElapseUSecRealtime=\n"
            "NextElapseUSecMonotonic=2h 1.638699s\n"
            "ActiveState=active\n"
            "SubState=waiting\n"
            f"LastTriggerUSec={_stamp(self.now - 5)}\n")
        self._show("x.timer").update(verbatim, TimersCalendar="")
        self.assertNotIn("unit-timer-late", self._rules(self._report()))

    def test_parse_duration_and_timestamp(self) -> None:
        for text, seconds in (("30s", 30), ("1min 30s", 90), ("1h", 3600), ("2d", 172800),
                              ("500ms", 0.5), ("1w 1d", 691200), ("1h 2min 3.5s", 3723.5)):
            with self.subTest(text=text):
                self.assertAlmostEqual(parse_duration(text), seconds)
        for bad in ("", "0", "abc", "5 parsecs", "infinity"):
            with self.subTest(bad=bad):
                self.assertIsNone(parse_duration(bad))
        t = int(self.now)
        self.assertEqual(parse_timestamp(_stamp(t)), t)
        self.assertEqual(parse_timestamp("Wed 2026-12-02 10:00:00 UTC"),
                         calendar.timegm((2026, 12, 2, 10, 0, 0)))
        for bad in ("", "n/a", "Wed", "Wed 2026-13-45 99:00:00 CET"):
            with self.subTest(bad=bad):
                self.assertIsNone(parse_timestamp(bad))

    def test_not_loaded_no_chmod(self) -> None:
        folder = self._unit()
        os.chmod(folder / "x.service", 0o664)
        # Not running: an orphan (still active) is unit-orphan instead, see test_orphan_active_unit.
        self._show().update(LoadState="not-found", ActiveState="inactive")
        report = self._report()
        found = [f for f in report.findings if f.rule == "unit-not-loaded"]
        self.assertEqual(len(found), 1)
        self.assertIn("not-found", found[0].message)
        self.assertFalse([fix for fix in report.fixes if fix[0] == "chmod"])
        self.assertIn("unit-mode", self._rules(report))

    def test_orphan_active_unit(self) -> None:
        # `systemctl disable` of a linked unit removes its link: systemd still runs it, not-found.
        folder = self._unit()
        os.chmod(folder / "x.service", 0o664)
        for active in ("active", "activating", "reloading"):
            self._show().update(LoadState="not-found", ActiveState=active)
            report = self._report()
            found = [f for f in report.findings if f.rule == "unit-orphan"]
            self.assertEqual(len(found), 1, (active, report.findings))
            self.assertEqual(found[0].level, "error")
            self.assertIn("x.service", found[0].message)
            self.assertIn("systemctl disable", found[0].message)
            self.assertIn("systemctl link", found[0].message)
            self.assertNotIn("unit-not-loaded", self._rules(report))  # one finding per cause
            self.assertFalse([fix for fix in report.fixes if fix[0] == "chmod"])
            self.assertFalse(found[0].fix)

    def test_orphan_needs_not_found_and_running(self) -> None:
        self._unit()
        # Not found and not running: an ordinary not-loaded unit.
        self._show().update(LoadState="not-found", ActiveState="inactive")
        rules = self._rules(self._report())
        self.assertIn("unit-not-loaded", rules)
        self.assertNotIn("unit-orphan", rules)
        self._show().update(LoadState="not-found", ActiveState="failed")
        self.assertNotIn("unit-orphan", self._rules(self._report()))
        # Running but loaded with another error (bad-setting…): not-loaded, not orphan.
        self._show().update(LoadState="bad-setting", ActiveState="active")
        rules = self._rules(self._report())
        self.assertIn("unit-not-loaded", rules)
        self.assertNotIn("unit-orphan", rules)

    def test_orphan_level_off_silences(self) -> None:
        self._unit()
        self._show().update(LoadState="not-found", ActiveState="active")
        config = self._config({"unit-orphan": "off"})
        report = audit_unit(config, resolve_unit(config, "x"), self.fake, now=self.now, etc_dir=self.etc,
                            root_ids=self.root_ids)
        self.assertNotIn("unit-orphan", self._rules(report))
        self.assertNotIn("unit-not-loaded", self._rules(report))

    def test_systemd_unavailable(self) -> None:
        folder = self._unit("timer")
        os.chmod(folder / "x.service", 0o664)
        self.fake.error = SystemdUnavailable("systemctl unavailable (FileNotFoundError)")
        report = self._report()
        found = [f for f in report.findings if f.rule == "unit-not-loaded"]
        self.assertEqual(len(found), 2)  # one per unit file
        self.assertIn("systemctl unavailable", found[0].message)
        self.assertFalse([fix for fix in report.fixes if fix[0] == "chmod"])

    def test_off_level_silences_systemd_rules(self) -> None:
        self._unit()
        self._show()["ActiveState"] = "failed"
        config = self._config(levels={"unit-failed": "off"})
        report = audit_unit(config, resolve_unit(config, "x"), self.fake, now=self.now,
                            etc_dir=self.etc, root_ids=self.root_ids)
        self.assertNotIn("unit-failed", self._rules(report))

    def test_ignore_unit_entry(self) -> None:
        self._unit()
        self._show()["DropInPaths"] = "/etc/systemd/system/x.service.d/override.conf"
        self.ignores = (Ignore(service=None, unit="x", rules=("unit-dropin",), reason="known override"),)
        report = self._report()
        self.assertNotIn("unit-dropin", self._rules(report))
        self.assertEqual([(f.rule, why) for f, why in report.ignored], [("unit-dropin", "known override")])
        self.assertEqual(report.worst, "ok")

    def test_ignored_fix_is_not_applied(self) -> None:
        folder = self._unit()
        os.chmod(folder / "run.sh", 0o775)
        self.ignores = (Ignore(service=None, unit="x*", rules=("unit-mode",), reason="accepted"),)
        report = self._report()
        self.assertEqual(report.fixes, [])
        self.assertEqual([f.rule for f, _ in report.ignored], ["unit-mode"])

    def test_unreadable_subfolder_is_reported(self) -> None:
        folder = self._unit()
        if os.geteuid() == 0:
            self.skipTest("root reads anything")
        locked = folder / "locked"
        locked.mkdir()
        os.chmod(locked, 0o000)
        self.addCleanup(os.chmod, locked, 0o755)
        found = [f for f in self._report().findings if "unreadable" in f.message]
        self.assertEqual([(f.rule, f.path, f.fix) for f in found], [("unit-mode", str(locked), None)])
        self.assertTrue(found[0].cannot_audit)
        # A gap in the audit survives both a level `off` and an ignore.yaml entry.
        self.ignores = (Ignore(service=None, unit="x", rules=("unit-mode",), reason="accepted"),)
        config = self._config(levels={"unit-mode": "off"})
        report = audit_unit(config, resolve_unit(config, "x"), self.fake, now=self.now,
                            etc_dir=self.etc, root_ids=self.root_ids)
        found = [f for f in report.findings if "unreadable" in f.message]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].level, "error")
        self.assertEqual(report.ignored, [])

    def test_stray(self) -> None:
        self._unit()
        config = self._config()
        for name in ("foo.service", "pkg.timer", "clixz-mcpd.service", "notes.txt"):
            (self.etc / name).write_text("[Unit]\n")
        os.symlink("/dev/null", self.etc / "masked.service")
        os.symlink("/lib/systemd/system/ssh.service", self.etc / "sshd.service")
        (self.etc / "multi-user.target.wants").mkdir()
        local_bin, local_lib = self.root / "bin", self.root / "lib"
        local_bin.mkdir()
        local_lib.mkdir()
        (local_lib / "sub").mkdir()
        (local_bin / "mytool").write_text("x")
        (local_lib / "sub" / "helper").write_text("x")
        (local_lib / "sub" / "deep").mkdir()
        (local_lib / "sub" / "deep" / "too-deep").write_text("x")
        os.symlink("/opt/pipx/venvs/tool/bin/tool", local_bin / "tool")
        os.symlink("../pipx/venvs/rel/bin/rel", local_bin / "rel")  # relative: not under /opt/pipx
        dpkg = mock.Mock(return_value={str(self.etc / "pkg.timer")})
        found = stray(config, dpkg=dpkg, etc_dir=self.etc, local_dirs=(local_bin, local_lib))
        self.assertEqual(dpkg.call_count, 1)
        self.assertEqual(sorted(f.path for f in found), sorted([
            str(self.etc / "foo.service"), str(local_bin / "mytool"), str(local_bin / "rel"),
            str(local_lib / "sub" / "helper")]))
        for f in found:
            self.assertEqual((f.rule, f.level, f.unit, f.fix), ("unit-stray", "info", None, None))

    def test_stray_dpkg_unavailable(self) -> None:
        self._unit()
        (self.etc / "foo.service").write_text("[Unit]\n")
        dpkg = mock.Mock(side_effect=DpkgUnavailable("dpkg -S failed (exit 2)"))
        found = stray(self._config(), dpkg=dpkg, etc_dir=self.etc, local_dirs=())
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].rule, "unit-stray")
        self.assertIn("dpkg", found[0].message)
        self.assertIn("incomplete", found[0].message)
        self.assertTrue(found[0].cannot_audit)
        # Neither `off` nor an ignore entry hides it.
        self.ignores = (Ignore(service=None, unit="*", rules=("unit-stray",), reason="accepted"),)
        reports = audit_units(self._config(levels={"unit-stray": "off"}), self.fake, etc_dir=self.etc,
                              dpkg=dpkg, local_dirs=(), now=self.now, root_ids=self.root_ids)
        host = reports[-1]
        self.assertEqual([(f.rule, f.level) for f in host.findings], [("unit-stray", "info")])

    def test_a_unit_ignore_entry_never_hides_a_host_wide_finding(self) -> None:
        # `unit: backup` speaks of the unit folder backup, not of /usr/local/bin/backup: a stray is
        # silenced by units.stray_ignore only, and the units dir itself by nothing of ignore.yaml.
        self._unit()
        local_bin = self.root / "bin"
        local_bin.mkdir()
        (local_bin / "backup").write_text("x")
        os.chmod(self.units, 0o775)
        self.ignores = (Ignore(service=None, unit="backup", rules=("unit-stray",), reason="r"),
                        Ignore(service=None, unit="units", rules=("unit-mode",), reason="r"))
        reports = audit_units(self._config(), self.fake, etc_dir=self.etc, dpkg=mock.Mock(return_value=set()),
                              local_dirs=(local_bin,), now=self.now, root_ids=self.root_ids)
        host = reports[-1]
        self.assertIn(("unit-stray", str(local_bin / "backup")), [(f.rule, f.path) for f in host.findings])
        self.assertIn(("unit-mode", str(self.units)), [(f.rule, f.path) for f in host.findings])
        self.assertEqual([], host.ignored)
        self.assertNotIn("ignore.yaml", " ".join(f.message for f in host.findings if f.rule == "unit-stray"))
        self.assertEqual(host.ignored, [])

    def test_descriptor_and_no_descriptor_findings(self) -> None:
        self._unit()
        bad = self.units / "bad"
        bad.mkdir()
        (bad / "unit.yaml").write_text("name: bad\nkind: cron\nunits: []\nextra: 1\n")
        (self.units / "empty").mkdir()
        reports = audit_units(self._config(), self.fake, etc_dir=self.etc, dpkg=lambda paths: set(),
                              local_dirs=(), now=self.now, root_ids=self.root_ids)
        self.assertEqual([r.name for r in reports], ["bad", "x", None])
        descriptor = [f for f in reports[0].findings if f.rule == "unit-descriptor"]
        self.assertEqual(len(descriptor), 3, descriptor)
        self.assertEqual(reports[1].findings, [])
        host = reports[2]
        self.assertEqual([(f.rule, f.path) for f in host.findings],
                         [("unit-no-descriptor", str(self.units / "empty"))])

    def test_audit_units_by_name(self) -> None:
        self._unit()
        reports = audit_units(self._config(), self.fake, "x", etc_dir=self.etc, now=self.now,
                              root_ids=self.root_ids)
        self.assertEqual([r.name for r in reports], ["x"])
        with self.assertRaises(KeyError):
            audit_units(self._config(), self.fake, "ghost", etc_dir=self.etc)
        with self.assertRaises(ValueError):
            audit_units(self._config(), self.fake, "../x", etc_dir=self.etc)

    def test_unit_status_has_no_environment(self) -> None:
        self._unit("timer")
        self._show()["Environment"] = "API_TOKEN=s3cr3t"
        config = self._config()
        status = unit_status(resolve_unit(config, "x"), self.fake)
        self.assertEqual([s["unit"] for s in status], ["x.service", "x.timer"])
        for _unit, props in self.fake.calls:
            self.assertNotIn("Environment", props)
        blob = json.dumps(status)
        self.assertNotIn("s3cr3t", blob)
        self.assertNotIn("Environment", blob)
        self.fake.error = SystemdUnavailable("systemctl unavailable (TimeoutExpired)")
        status = unit_status(resolve_unit(config, "x"), self.fake)
        self.assertEqual(status[0]["error"], "systemctl unavailable (TimeoutExpired)")

    def _link_row(self) -> dict:
        status = unit_status(resolve_unit(self._config(), "x"), self.fake, etc_dir=self.etc)
        return next(row for row in status if row["unit"] == "x.service")

    def test_unit_status_link_to_the_folder(self) -> None:
        self._unit()
        row = self._link_row()
        self.assertEqual(row["link"], os.path.realpath(self.folder / "x.service"))
        self.assertIs(row["linked"], True)
        self.assertIn("NextElapseUSecMonotonic", row)
        # A relative link into the folder is the same link.
        (self.etc / "x.service").unlink()
        os.symlink(os.path.relpath(self.folder / "x.service", self.etc), self.etc / "x.service")
        self.assertIs(self._link_row()["linked"], True)

    def test_unit_status_copy_absent_or_link_elsewhere(self) -> None:
        self._unit()
        (self.etc / "x.service").unlink()
        row = self._link_row()  # absent
        self.assertIsNone(row["link"])
        self.assertIs(row["linked"], False)
        (self.etc / "x.service").write_text("[Unit]\n")  # a copy
        row = self._link_row()
        self.assertIsNone(row["link"])
        self.assertIs(row["linked"], False)
        (self.etc / "x.service").unlink()
        elsewhere = self.root / "elsewhere.service"
        elsewhere.write_text("[Unit]\n")
        os.symlink(elsewhere, self.etc / "x.service")  # a link elsewhere
        row = self._link_row()
        self.assertEqual(row["link"], os.path.realpath(elsewhere))
        self.assertIs(row["linked"], False)
        # A link to a link in the folder that leads out of it is not linked either.
        (self.etc / "x.service").unlink()
        (self.folder / "x.service").unlink()
        os.symlink(elsewhere, self.folder / "x.service")
        os.symlink(self.folder / "x.service", self.etc / "x.service")
        row = self._link_row()
        self.assertEqual(row["link"], os.path.realpath(elsewhere))
        self.assertIs(row["linked"], False)

    def test_unit_status_link_is_cleaned_and_bounded(self) -> None:
        self._unit()
        (self.etc / "x.service").unlink()
        odd = self.root / ("e\x1b[31m" + "a" * 200)
        odd.mkdir()
        os.symlink(odd / "x.service", self.etc / "x.service")
        row = self._link_row()
        self.assertNotIn("\x1b", row["link"])
        self.assertLessEqual(len(row["link"]), 4096)
        self.assertIs(row["linked"], False)
        payload = status_payload("x", [row])
        self.assertIs(payload["units"][0]["linked"], False)
        self.assertNotIn("\x1b", payload["units"][0]["link"])
        none_row = dict(row, link=None)
        self.assertIsNone(status_payload("x", [none_row])["units"][0]["link"])

    def test_unit_status_error_is_cleaned_and_bounded(self) -> None:
        self._unit()
        self.fake.error = SystemdUnavailable("systemctl \x1b[31mfailed\x07" + "x" * 10000)
        status = unit_status(resolve_unit(self._config(), "x"), self.fake)
        self.assertNotIn("\x1b", status[0]["error"])
        self.assertNotIn("\x07", status[0]["error"])
        self.assertLessEqual(len(status[0]["error"]), 4096)

    def test_only_the_main_unit_must_be_enabled(self) -> None:
        self._unit()
        for kind, name, flagged in (("daemon", "x.service", True), ("oneshot", "x.service", True),
                                    ("timer", "x.timer", True), ("daemon", "x.socket", False),
                                    ("daemon", "x.path", False), ("timer", "x.socket", False),
                                    ("daemon", "x.timer", False)):
            auditor = _Auditor(self._config(), "x", None)
            _check_enabled(auditor, kind, name, "disabled", self.etc / name)
            with self.subTest(kind=kind, name=name):
                self.assertEqual(bool(auditor.findings), flagged)

    def test_unit_summary(self) -> None:
        self._unit("timer")
        self._show()["Result"] = "exit-code"
        config = self._config()
        unit = resolve_unit(config, "x")
        report = audit_unit(config, unit, self.fake, now=self.now, etc_dir=self.etc, root_ids=self.root_ids)
        row = unit_summary(report, unit_status(unit, self.fake))
        self.assertEqual(row["name"], "x")
        self.assertEqual(row["kind"], "timer")
        self.assertEqual(row["state"], "active/waiting")  # the .timer is the main unit of a timer
        self.assertEqual(row["last_trigger"], self._show("x.timer")["LastTriggerUSec"])
        self.assertEqual(row["restarts"], "2")
        self.assertEqual(row["findings"], {"error": 1, "warn": 0, "info": 0})
        self.assertEqual(row["worst"], "error")

    def test_next_trigger_from_a_monotonic_elapse(self) -> None:
        # Realtime empty, monotonic set (a timer of OnUnitActiveSec=): the wall-clock time is
        # boot time (now - uptime) plus the monotonic value, formatted like systemd's realtime.
        self._unit("timer")
        self._show("x.timer").update(NextElapseUSecRealtime="", NextElapseUSecMonotonic="2h 1.638699s")
        config = self._config()
        unit = resolve_unit(config, "x")
        report = audit_unit(config, unit, self.fake, now=self.now, etc_dir=self.etc, root_ids=self.root_ids)
        status = unit_status(unit, self.fake)
        now, uptime = 1_800_000_000.0, 7000.0
        row = unit_summary(report, status, now=now, uptime=lambda: uptime)
        expected = time.strftime("%a %Y-%m-%d %H:%M:%S %Z", time.localtime(now - uptime + 7201.638699))
        self.assertEqual(expected, row["next_trigger"])
        # No uptime (not Linux, /proc unreadable): left empty, never guessed.
        self.assertEqual("", unit_summary(report, status, now=now, uptime=lambda: None)["next_trigger"])
        # A realtime value wins, as it is.
        self._show("x.timer")["NextElapseUSecRealtime"] = "Wed 2026-12-02 11:45:00 CET"
        row = unit_summary(report, unit_status(unit, self.fake), now=now, uptime=lambda: uptime)
        self.assertEqual("Wed 2026-12-02 11:45:00 CET", row["next_trigger"])

    def test_next_trigger_out_of_range_is_empty(self) -> None:
        # A monotonic value too large for the platform's time conversion: empty, never a crash.
        self._unit("timer")
        self._show("x.timer").update(NextElapseUSecRealtime="", NextElapseUSecMonotonic="99999999999999y")
        config = self._config()
        unit = resolve_unit(config, "x")
        report = audit_unit(config, unit, self.fake, now=self.now, etc_dir=self.etc, root_ids=self.root_ids)
        row = unit_summary(report, unit_status(unit, self.fake), now=1_800_000_000.0, uptime=lambda: 7000.0)
        self.assertEqual("", row["next_trigger"])

    def test_an_uncheckable_acl_above_an_exec_target_is_never_clean(self) -> None:
        # acl_state None (EACCES…) on a parent of an Exec target: unknown, not "no ACL". It is said
        # through the one "ACLs could not be checked" gap of the audit.
        self._unit()
        units = str(self.units)
        self.acl.side_effect = lambda p: False if str(p) == units or str(p).startswith(units + "/") else None
        found = [f for f in self._report().findings if f.rule == "unit-acl"]
        self.assertEqual(1, len(found), found)
        self.assertTrue(found[0].cannot_audit)
        self.assertIn("ACLs could not be checked", found[0].message)
        # And the primitive itself reports it to its caller.
        unknown = mock.Mock()
        writable_by_non_root(self.folder / "run.sh", inside=self.folder, root_uid=self.root_ids[0],
                             root_gid=self.root_ids[1], on_acl_unknown=unknown)
        unknown.assert_called()
        self.acl.side_effect = None
        self.acl.return_value = False
        self.assertEqual([], [f for f in self._report().findings if f.rule == "unit-acl"])

    def test_acls_that_cannot_be_checked_give_one_finding_per_audit(self) -> None:
        self._unit()
        self._unit(name="y")
        self.acl.return_value = None
        reports = audit_units(self._config(), self.fake, etc_dir=self.etc, dpkg=mock.Mock(return_value=set()),
                              local_dirs=(), now=self.now, root_ids=self.root_ids)
        found = [f for r in reports for f in r.findings if f.rule == "unit-acl"]
        self.assertEqual(1, len(found), found)
        self.assertTrue(found[0].cannot_audit)
        self.assertIsNone(found[0].fix)
        self.assertIn("ACLs could not be checked", found[0].message)
        # One unit on its own: still one, in its report.
        found = [f for f in self._report().findings if f.rule == "unit-acl"]
        self.assertEqual(1, len(found), found)


class ViewTextTests(unittest.TestCase):
    def test_invisible_marks_are_removed(self) -> None:
        # Soft hyphen, word joiner and invisible operators, Unicode tags (which can spell hidden
        # ASCII text): none reaches the model.
        for mark in ("­", "⁠", "⁢", "⁤", "\U000e0000", "\U000e0041", "\U000e007f"):
            with self.subTest(mark=hex(ord(mark))):
                self.assertEqual("ab", view_text(f"a{mark}b"))
                self.assertEqual("a\nb", block(f"a{mark}\nb"))


class AclStateTests(unittest.TestCase):
    """ACL detection: xattrs on Linux (no process per file), getfacl elsewhere, None if neither."""

    def test_linux_reads_the_acl_xattrs_without_a_process(self) -> None:
        from clixz import system
        for names, expected in ((["user.x", "system.posix_acl_access"], True),
                                (["system.posix_acl_default"], True),
                                (["user.x", "security.selinux"], False), ([], False)):
            listxattr = mock.Mock(return_value=names)
            with mock.patch.object(system.sys, "platform", "linux"), \
                    mock.patch.object(system.os, "listxattr", listxattr, create=True), \
                    mock.patch.object(system.subprocess, "run") as run:
                self.assertEqual(expected, system.acl_state(Path("/x")), names)
            listxattr.assert_called_once_with(Path("/x"), follow_symlinks=False)
            run.assert_not_called()

    def test_linux_filesystem_without_xattrs_has_no_acl(self) -> None:
        import errno

        from clixz import system
        for code, expected in ((errno.ENOTSUP, False), (errno.ENOENT, False), (errno.EACCES, None)):
            listxattr = mock.Mock(side_effect=OSError(code, "x"))
            with mock.patch.object(system.sys, "platform", "linux"), \
                    mock.patch.object(system.os, "listxattr", listxattr, create=True):
                self.assertIs(expected, system.acl_state(Path("/x")), code)

    def test_elsewhere_getfacl_or_nothing(self) -> None:
        from clixz import system
        with mock.patch.object(system.sys, "platform", "darwin"), \
                mock.patch.object(system.shutil, "which", return_value=None):
            self.assertIsNone(system.acl_state(Path("/x")))
        with mock.patch.object(system.sys, "platform", "darwin"), \
                mock.patch.object(system.shutil, "which", return_value="/usr/bin/getfacl"), \
                mock.patch.object(system, "has_extended_acl", return_value=True) as getfacl:
            self.assertTrue(system.acl_state(Path("/x")))
        getfacl.assert_called_once_with(Path("/x"))


if __name__ == "__main__":
    unittest.main()
