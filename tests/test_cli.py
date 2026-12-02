"""The command line end to end, on a temporary tree."""

from __future__ import annotations

import grp
import json
import os
import pwd
import tempfile
import unittest
from pathlib import Path

import yaml

try:
    from typer.testing import CliRunner

    from clixz.cli import app
except ModuleNotFoundError as exc:  # `make test` on a machine without the CLI's dependencies
    raise unittest.SkipTest(f"the command line needs its dependencies: {exc}") from exc

_COMPOSE = """\
services:
  demo:
    image: demo:latest
    privileged: true
    restart: unless-stopped
"""


class CheckSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        me = pwd.getpwuid(os.getuid()).pw_name
        group = grp.getgrgid(os.getgid()).gr_name
        self.config = root / "etc" / "config.yaml"
        self.config.parent.mkdir()
        self.config.write_text(yaml.safe_dump({
            "root_dir": str(root / "tree"),
            "categories": {"apps": {"user": me, "group": group}},
            "rules": {"env": {"mode": "600", "owner": f"{me}:{group}"}},
            "npm": {"database": None},
        }), encoding="utf-8")
        svc = root / "tree" / "apps" / "demo"
        (svc / "config").mkdir(parents=True)
        (svc / "data").mkdir()
        for path, mode in ((svc / "compose.yaml", 0o640), (svc / ".env", 0o600)):
            path.write_text(_COMPOSE if path.suffix == ".yaml" else "", encoding="utf-8")
            path.chmod(mode)
        for path in (root / "tree" / "apps", svc, svc / "config", svc / "data"):
            path.chmod(0o750)
        self.runner = CliRunner()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _check(self, *args: str):
        return self.runner.invoke(app, ["-c", str(self.config), "check", *args],
                                  env={"NO_COLOR": "1", "COLUMNS": "200"})

    def test_the_summary_counts_compose_findings_at_every_level(self) -> None:
        summary = json.loads(self._check("--json").stdout)["summary"]
        # service.yaml is missing: the one permission warning.
        self.assertEqual((0, 1), (summary["errors"], summary["warnings"]))
        self.assertEqual(1, summary["lint_errors"])         # privileged
        self.assertEqual(4, summary["lint_warnings"])       # latest, cap_drop, nnp, logging
        self.assertEqual(1, summary["lint_infos"])          # no healthcheck

    def test_the_closing_lines_say_the_same_thing_as_the_list(self) -> None:
        out = self._check().stdout
        self.assertIn("permissions  0 error(s), 1 warning(s)", out)
        self.assertIn("compose      1 error(s), 4 warning(s), 1 info", out)
        self.assertEqual(4, out.count("  warn "))

    @unittest.skipIf(os.geteuid() == 0, "root reads every directory")
    def test_an_unreadable_category_points_to_sudo_not_to_fix(self) -> None:
        # The operator is in no svc_* group: `clixz fix` cannot help, `sudo clixz check` does.
        category = Path(self._tmp.name) / "tree" / "apps"
        category.chmod(0o000)
        try:
            out = self._check().stdout
        finally:
            category.chmod(0o750)
        self.assertIn("Run `sudo clixz check`", out)
        # mode 000 is also a real permission finding, which `fix` does repair.
        self.assertIn("Run `sudo clixz fix`", out)

    def test_the_fix_hint_is_absent_when_the_only_error_is_unreadable(self) -> None:
        from clixz.cli import check_hints
        hints = check_hints(unreadable=2, others=0)
        self.assertEqual(1, len(hints))
        self.assertIn("sudo clixz check", hints[0])
        self.assertNotIn("fix", hints[0])
        self.assertEqual([], check_hints(unreadable=0, others=0))

    def test_an_ignored_finding_leaves_every_count(self) -> None:
        (self.config.parent / "ignore.yaml").write_text(yaml.safe_dump({"ignore": [
            {"service": "apps/demo", "rules": ["privileged", "no-cap-drop", "missing-file"],
             "reason": "test"},
        ]}), encoding="utf-8")
        summary = json.loads(self._check("--json").stdout)["summary"]
        self.assertEqual((0, 0, 3, 3), (summary["warnings"], summary["lint_errors"],
                                        summary["lint_warnings"], summary["ignored"]))

    def test_rules_json_carries_ignore_yaml_as_written(self) -> None:
        rules = lambda: json.loads(self.runner.invoke(  # noqa: E731
            app, ["-c", str(self.config), "rules", "--json"], env={"NO_COLOR": "1"}).stdout)
        self.assertIsNone(rules()["ignore_text"])
        text = "# a comment an ignore plan must keep\nignore: []\n"
        (self.config.parent / "ignore.yaml").write_text(text, encoding="utf-8")
        self.assertEqual(text, rules()["ignore_text"])


_GOOD = "services:\n  demo:\n    image: nginx:1.27\n    restart: unless-stopped\n"


class ChangeCliTests(unittest.TestCase):
    """new / edit / plan / todo, on a temporary tree and state directory."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        me = pwd.getpwuid(os.getuid()).pw_name
        group = grp.getgrgid(os.getgid()).gr_name
        self.tree = self.base / "tree"
        self.tree.mkdir()
        self.config = self.base / "etc" / "config.yaml"
        self.config.parent.mkdir()
        self.config.write_text(yaml.safe_dump({
            "root_dir": str(self.tree),
            "categories": {"apps": {"user": me, "group": group}},
            "rules": {"env": {"mode": "600", "owner": f"{me}:{group}"}},
            "npm": {"database": None},
            "state": {"dir": str(self.base / "state"), "group": group},
        }), encoding="utf-8")
        self.runner = CliRunner()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def clixz(self, *args: str, stdin: str | None = None):
        env = {"NO_COLOR": "1", "COLUMNS": "200", "CLIXZ_NO_SUDO": "1"}
        return self.runner.invoke(app, ["-c", str(self.config), *args], input=stdin, env=env)

    def write(self, name: str, text: str) -> str:
        path = self.base / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_todo_add_list_and_done(self) -> None:
        added = json.loads(self.clixz("todo", "add", "Backups", "-d", "restic", "--json").stdout)
        self.assertEqual(1, added["id"])
        self.clixz("todo", "add", "Memory limits")
        self.assertEqual(0, self.clixz("todo", "done", "1").exit_code)
        listed = json.loads(self.clixz("todo", "ls", "--json").stdout)
        self.assertEqual(["Memory limits"], [i["title"] for i in listed["items"]])
        everything = json.loads(self.clixz("todo", "ls", "--all", "--json").stdout)
        self.assertEqual(["done", "todo"], [i["state"] for i in everything["items"]])
        shown = json.loads(self.clixz("todo", "show", "1", "--json").stdout)
        self.assertEqual("restic", shown["description"])

    def test_todo_errors_are_messages_not_tracebacks(self) -> None:
        result = self.clixz("todo", "done", "42")
        self.assertEqual(2, result.exit_code)
        self.assertIn("no item #42", result.output)

    def test_new_plan_with_a_privileged_compose_is_blocked(self) -> None:
        compose = self.write("c.yaml", "services:\n  demo:\n    image: x:1\n    privileged: true\n")
        result = self.clixz("new", "apps/demo", "--compose", compose, "--plan", "--json")
        self.assertEqual(1, result.exit_code)
        self.assertTrue(json.loads(result.stdout)["blocked"])
        self.assertFalse((self.tree / "apps").exists())

    def test_new_reads_the_compose_from_stdin(self) -> None:
        result = self.clixz("new", "apps/demo", "--compose", "-", "--yes", stdin=_GOOD)
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(_GOOD, (self.tree / "apps" / "demo" / "compose.yaml").read_text())

    def test_edit_plan_shows_a_diff_and_edit_applies_it(self) -> None:
        self.clixz("new", "apps/demo", "--compose", self.write("c.yaml", _GOOD), "--yes")
        changed = self.write("c2.yaml", _GOOD.replace("1.27", "1.28"))
        planned = json.loads(self.clixz("edit", "apps/demo", "--compose", changed,
                                        "--plan", "--json").stdout)
        self.assertIn("+    image: nginx:1.28", planned["diff"])
        self.assertEqual(0, self.clixz("edit", "demo", "--compose", changed, "--yes").exit_code)
        self.assertIn("1.28", (self.tree / "apps" / "demo" / "compose.yaml").read_text())

    def test_plans_prepared_elsewhere_are_listed_shown_applied_and_dropped(self) -> None:
        from clixz import plans
        from clixz.config import load_config

        config, _ = load_config(self.config)
        first = plans.save(config, plans.compute(config, plans.Request(
            action="new", service="apps/demo", compose=_GOOD)), origin="mcp")
        second = plans.save(config, plans.compute(config, plans.Request(
            action="new", service="apps/other", compose=_GOOD)), origin="mcp")
        listed = json.loads(self.clixz("plan", "ls", "--json").stdout)
        self.assertEqual({first.id, second.id}, {p["id"] for p in listed["plans"]})
        shown = json.loads(self.clixz("plan", "show", first.id, "--json").stdout)
        self.assertEqual("apps/demo", shown["target"])
        applied = self.clixz("plan", "apply", first.id, "--yes", "--json")
        self.assertEqual(0, applied.exit_code, applied.output)
        self.assertTrue((self.tree / "apps" / "demo").is_dir())
        self.assertEqual(0, self.clixz("plan", "drop", second.id).exit_code)
        self.assertEqual([], json.loads(self.clixz("plan", "ls", "--json").stdout)["plans"])

    def test_mcp_lists_what_goes_to_clixz_apply(self) -> None:
        payload = json.loads(self.clixz("mcp", "--json").stdout)
        self.assertIn("apply", [r["request"] for r in payload["relay"]])
        self.assertTrue(any("Komodo" in line for line in payload["never"]))


class RepoOwnerCliTests(unittest.TestCase):
    """repos.owner: drift in `repo ls`, a plan from `repo fix`, the Komodo hook."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        me = pwd.getpwuid(os.getuid()).pw_name
        group = grp.getgrgid(os.getgid()).gr_name
        self.base = root / "repos"
        (self.base / "demo" / ".git").mkdir(parents=True)
        (self.base / "demo" / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        self.config = root / "config.yaml"
        self.config.write_text(yaml.safe_dump({
            "root_dir": str(root / "tree"),
            "categories": {"apps": {"user": me, "group": group}},
            "npm": {"database": None},
            "repos": {"dir": str(self.base), "owner": f"{me}:{group}", "mode": "g+rwX"},
        }), encoding="utf-8")
        self.owner = f"{me}:{group}"
        self.runner = CliRunner()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def clixz(self, *args: str):
        return self.runner.invoke(app, ["-c", str(self.config), *args],
                                  env={"NO_COLOR": "1", "COLUMNS": "200"})

    def test_a_checkout_we_own_is_not_drifted_and_fix_has_nothing_to_do(self) -> None:
        [row] = json.loads(self.clixz("repo", "ls", "--json").stdout)["repos"]
        self.assertTrue(row["owner_ok"])
        self.assertIn("Nothing to fix", self.clixz("repo", "fix").output)

    def test_fix_of_a_named_checkout_plans_chown_then_chmod(self) -> None:
        plan = json.loads(self.clixz("repo", "fix", "demo", "--plan", "--json").stdout)
        self.assertEqual([["chown", "-R", "-h", self.owner, str(self.base / "demo")],
                          ["chmod", "-R", "g+rwX", str(self.base / "demo")]], plan["commands"])

    def test_the_hook_uses_numeric_ids(self) -> None:
        hook = json.loads(self.clixz("repo", "hook", "--json").stdout)
        self.assertEqual(f"chmod -R g+rwX . && chown -R -h {os.getuid()}:{os.getgid()} .",
                         hook["command"])
        self.assertEqual(["CHOWN", "FOWNER"], hook["cap_add"])


class UpgradeUpToDateTests(unittest.TestCase):
    """`clixz upgrade` with nothing newer on PyPI still looks at the units."""

    def setUp(self) -> None:
        from unittest import mock

        from clixz import __version__
        from clixz import daemon as daemon_mod
        from clixz.upgrade import UpgradePlan

        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        me = pwd.getpwuid(os.getuid()).pw_name
        group = grp.getgrgid(os.getgid()).gr_name
        self.config = root / "config.yaml"
        self.config.write_text(yaml.safe_dump({
            "root_dir": str(root / "tree"),
            "categories": {"apps": {"user": me, "group": group}},
            "npm": {"database": None},
            "state": {"dir": str(root / "state")},
        }), encoding="utf-8")
        self.units = root / "units"
        self.units.mkdir()
        (self.units / daemon_mod.MCPD_UNIT).write_text("installed", encoding="utf-8")
        self.stale: list[str] = []
        for target, value in (
            ("clixz.cli.plan_upgrade", mock.Mock(return_value=UpgradePlan("uv", ["uv"]))),
            ("clixz.cli.latest_version", mock.Mock(return_value=__version__)),
            ("clixz.daemon.UNIT_DIR", self.units),
            ("clixz.daemon.out_of_date", lambda config, unit_dir: self.stale),
        ):
            patcher = mock.patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.runner = CliRunner()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _upgrade(self):
        return self.runner.invoke(app, ["-c", str(self.config), "upgrade"],
                                  env={"NO_COLOR": "1", "COLUMNS": "200"})

    def test_units_in_step_say_nothing_more(self) -> None:
        result = self._upgrade()
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn("is the latest release", result.output)
        self.assertNotIn("daemon install", result.output)

    def test_drifted_units_are_named_with_the_command_that_fixes_them(self) -> None:
        self.stale = ["clixz-mcpd.service", "clixz-apply.socket"]
        result = self._upgrade()
        self.assertEqual(0, result.exit_code, result.output)
        self.assertIn("is the latest release", result.output)
        self.assertIn("clixz-mcpd.service, clixz-apply.socket", result.output)
        self.assertIn("sudo clixz daemon install", result.output)


def _exec_block(path: str) -> str:
    """One Exec block in the `systemctl show` format (see tests/test_unitsys.py)."""
    return (f"{{ path={path} ; argv[]={path} ; ignore_errors=no ; start_time=[n/a] ; "
            "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }")


class FakeSystemd:
    """`systemctl show` from per-unit dicts; only the requested properties come back, like the real one."""

    def __init__(self, props: dict[str, dict[str, str]]) -> None:
        self.props = props

    def show(self, unit: str, props) -> dict[str, str]:
        known = self.props.get(unit, {"Id": unit, "LoadState": "not-found", "ActiveState": "inactive"})
        return {k: v for k, v in known.items() if k in props}


class UnitCliTests(unittest.TestCase):
    """`clixz unit …` and the units section of `clixz check`, on a temporary units dir.

    systemd is a fake, and the audit's host paths (/etc/systemd/system, dpkg, /usr/local) are
    pointed at the temporary tree: the CLI itself passes none of them.
    """

    def setUp(self) -> None:
        import functools
        from unittest import mock

        from _tempunits import allow_temp_units_dir
        from clixz import unitaudit

        allow_temp_units_dir(self)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.units = self.base / "units"
        self.units.mkdir()
        self.etc = self.base / "systemd"
        self.etc.mkdir()
        tree = self.base / "tree"
        (tree / "apps").mkdir(parents=True)
        os.chmod(tree / "apps", 0o750)

        folder = self.units / "x"
        folder.mkdir()
        (folder / "x.service").write_text("[Unit]\n")
        os.symlink(folder / "x.service", self.etc / "x.service")
        (folder / "run.sh").write_text("#!/bin/sh\n")
        (folder / "unit.yaml").write_text(
            'name: x\nkind: daemon\nunits:\n  - x.service\n'
            'description: "keeps \\e[31mthings\\e[0m in line"\nschedule: always\n')
        for path, mode in ((folder / "x.service", 0o644), (folder / "unit.yaml", 0o644),
                           (folder / "run.sh", 0o755), (folder, 0o755), (self.units, 0o755)):
            os.chmod(path, mode)
        self.folder = folder
        st = os.stat(folder)
        owner = f"{pwd.getpwuid(st.st_uid).pw_name}:{grp.getgrgid(st.st_gid).gr_name}"

        self.config = self.base / "etc" / "config.yaml"
        self.config.parent.mkdir()
        self.config.write_text(yaml.safe_dump({
            "root_dir": str(tree),
            "categories": {"apps": {"user": pwd.getpwuid(os.getuid()).pw_name,
                                    "group": grp.getgrgid(os.getgid()).gr_name}},
            "npm": {"database": None},
            "state": {"dir": str(self.base / "state")},
            "units": {"dir": str(self.units), "owner": owner},
        }), encoding="utf-8")

        self.fake = FakeSystemd({"x.service": {
            "Id": "x.service", "LoadState": "loaded", "ActiveState": "active", "SubState": "running",
            "Result": "success", "UnitFileState": "enabled", "DropInPaths": "", "NRestarts": "2",
            "ExecStart": _exec_block(str(folder / "run.sh")), "Environment": "LANG=C",
            "TimersMonotonic": "", "TimersCalendar": "",
        }})
        self.audit = mock.Mock(wraps=functools.partial(
            unitaudit.audit_units, etc_dir=self.etc, root_ids=(st.st_uid, st.st_gid),
            dpkg=lambda paths: set(paths), local_dirs=()))
        acl = mock.Mock(return_value=False)
        for target, value in (
            ("clixz.units.has_extended_acl", acl),
            ("clixz.unitaudit.has_extended_acl", acl),
            ("clixz.cli.Systemctl", lambda: self.fake),
            ("clixz.cli.audit_units", self.audit),
        ):
            patcher = mock.patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.runner = CliRunner()

    def clixz(self, *args: str):
        env = {"NO_COLOR": "1", "COLUMNS": "200", "CLIXZ_NO_SUDO": "1"}
        return self.runner.invoke(app, ["-c", str(self.config), *args], env=env)

    def json(self, *args: str) -> tuple[int, dict]:
        result = self.clixz(*args, "--json")
        try:
            return result.exit_code, json.loads(result.stdout)
        except json.JSONDecodeError:
            self.fail(result.output)

    def test_unit_ls_json(self) -> None:
        (self.units / "junk").mkdir()
        (self.units / "bad\x1b[31mname").mkdir()
        code, payload = self.json("unit", "ls")
        self.assertEqual(0, code)
        self.assertEqual(str(self.units), payload["dir"])
        [row] = payload["units"]
        self.assertEqual(("x", "daemon", "active/running", "2"),
                         (row["name"], row["kind"], row["state"], row["restarts"]))
        self.assertEqual("keeps things in line", row["description"])
        self.assertEqual({"error": 0, "warn": 0, "info": 0}, row["findings"])
        self.assertIn(str(self.units / "junk"), payload["without_descriptor"])
        self.assertIn(str(self.units / "badname"), payload["without_descriptor"])
        self.assertNotIn("note", payload)
        self.assertNotIn("\x1b", json.dumps(payload, ensure_ascii=False))

    def test_unit_ls_missing_dir_note(self) -> None:
        text = self.config.read_text().replace(str(self.units), str(self.base / "nowhere"))
        self.config.write_text(text)
        code, payload = self.json("unit", "ls")
        self.assertEqual(0, code)
        self.assertEqual([], payload["units"])
        self.assertIn("does not exist", payload["note"])
        self.assertEqual(0, self.clixz("unit", "ls").exit_code)

    def test_unit_show_readme_bounded_and_cleaned(self) -> None:
        (self.folder / "README.md").write_text("\x1b[31m" + "a" * (100 * 1024), encoding="utf-8")
        code, payload = self.json("unit", "show", "x")
        self.assertEqual(0, code)
        self.assertLessEqual(len(payload["readme"].encode("utf-8")), 64 * 1024)
        self.assertNotIn("\x1b", payload["readme"])
        self.assertTrue(payload["readme_truncated"])
        self.assertEqual("keeps things in line", payload["descriptor"]["description"])
        roles = {Path(f["path"]).name: f["role"] for f in payload["files"]}
        self.assertEqual("script", roles["run.sh"])
        self.assertEqual("file", roles["unit.yaml"])
        self.assertEqual("dir", roles["x"])
        self.assertTrue(all(set(f) == {"path", "owner", "mode", "role"} for f in payload["files"]))
        self.assertEqual("0755", next(f["mode"] for f in payload["files"] if f["role"] == "script"))

    def test_unit_show_readme_symlink_is_not_followed(self) -> None:
        secret = self.base / "secret.txt"
        secret.write_text("TOP SECRET")
        os.symlink(secret, self.folder / "README.md")
        code, payload = self.json("unit", "show", "x")
        self.assertEqual(0, code)
        self.assertIsNone(payload["readme"])
        self.assertNotIn("TOP SECRET", json.dumps(payload))
        self.assertEqual("symlink", next(f["role"] for f in payload["files"]
                                         if f["path"].endswith("README.md")))

    def test_unit_show_and_status_refuse_bad_names(self) -> None:
        for verb in ("show", "status", "check", "fix", "logs"):
            result = self.clixz("unit", verb, "../etc")
            self.assertEqual(2, result.exit_code, (verb, result.output))
            self.assertIn("invalid unit name", result.output)
        result = self.clixz("unit", "show", "nope")
        self.assertEqual(2, result.exit_code)
        self.assertIn("Unknown unit", result.output)

    def test_unit_status_has_no_environment(self) -> None:
        self.fake.props["x.service"]["Environment"] = "API_TOKEN=s3cr3t"
        self.fake.props["x.service"]["FragmentPath"] = "/etc/x\x1b[2J.service"
        code, payload = self.json("unit", "status", "x")
        self.assertEqual(0, code)
        self.assertEqual("x", payload["name"])
        [row] = payload["units"]
        self.assertEqual("active", row["ActiveState"])
        self.assertEqual("/etc/x.service", row["FragmentPath"])
        for result in (self.clixz("unit", "status", "x", "--json"), self.clixz("unit", "status", "x")):
            self.assertNotIn("s3cr3t", result.output)
            self.assertNotIn("Environment", result.output)

    def test_unit_status_link(self) -> None:
        from functools import partial
        from unittest import mock

        from clixz import unitaudit

        status = partial(unitaudit.unit_status, etc_dir=self.etc)
        with mock.patch("clixz.cli.unit_status", status):
            link = self.etc / "x.service"
            if link.is_symlink() or link.exists():
                link.unlink()
            os.symlink(self.folder / "x.service", link)
            code, payload = self.json("unit", "status", "x")
            self.assertEqual(0, code)
            [row] = payload["units"]
            self.assertEqual(os.path.realpath(self.folder / "x.service"), row["link"])
            self.assertIs(True, row["linked"])
            self.assertIn("NextElapseUSecMonotonic", row)
            text = self.clixz("unit", "status", "x")
            self.assertEqual(0, text.exit_code, text.output)
            self.assertIn("linked", text.output)
            link.unlink()
            link.write_text("[Unit]\n")  # a copy
            code, payload = self.json("unit", "status", "x")
            [row] = payload["units"]
            self.assertIsNone(row["link"])
            self.assertIs(False, row["linked"])
            text = self.clixz("unit", "status", "x")
            self.assertEqual(0, text.exit_code, text.output)

    def test_unit_check_exit_codes(self) -> None:
        clean = self.clixz("unit", "check")
        self.assertEqual(0, clean.exit_code, clean.output)
        os.chmod(self.folder / "run.sh", 0o775)
        code, payload = self.json("unit", "check", "x")
        self.assertEqual(1, code)
        self.assertEqual(1, payload["summary"]["errors"])
        [report] = payload["units"]
        self.assertEqual(("x", "error"), (report["name"], report["worst"]))
        self.assertEqual("unit-mode", report["findings"][0]["rule"])
        os.chmod(self.folder / "run.sh", 0o755)
        self.fake.props["x.service"]["UnitFileState"] = "disabled"
        code, payload = self.json("unit", "check", "x")
        self.assertEqual(0, code)
        self.assertEqual(1, payload["summary"]["warnings"])

    def test_unit_check_json_never_leaks_env(self) -> None:
        self.fake.props["x.service"]["Environment"] = "API_TOKEN=s3cr3t"
        result = self.clixz("unit", "check", "--json")
        payload = json.loads(result.stdout)
        rules = [f["rule"] for r in payload["units"] for f in r["findings"]]
        self.assertIn("unit-secret", rules)
        self.assertNotIn("s3cr3t", result.output)
        self.assertNotIn("s3cr3t", self.clixz("unit", "check", "-v").output)

    def test_unit_check_rich_output_escapes_markup(self) -> None:
        (self.units / "[red]oops").mkdir()
        result = self.clixz("unit", "check")
        self.assertIn("[red]oops", result.output)

    def test_unit_check_shows_cannot_audit_findings(self) -> None:
        from functools import partial
        from unittest import mock

        from clixz import unitaudit
        from clixz.unitsys import DpkgUnavailable

        def down(paths):
            raise DpkgUnavailable("dpkg unavailable (TimeoutExpired)")

        (self.etc / "home.service").write_text("[Unit]\n")
        st = os.stat(self.folder)
        audit = partial(unitaudit.audit_units, etc_dir=self.etc, root_ids=(st.st_uid, st.st_gid),
                        dpkg=down, local_dirs=())
        with mock.patch("clixz.cli.audit_units", audit):
            _, payload = self.json("unit", "check")
            rich = self.clixz("unit", "check").output
        host = next(r for r in payload["units"] if r["name"] is None)
        self.assertTrue(any(f["cannot_audit"] for f in host["findings"]))
        self.assertIn("not audited", rich)

    def test_unit_fix_plan_writes_nothing(self) -> None:
        os.chmod(self.folder / "run.sh", 0o775)
        code, payload = self.json("unit", "fix", "x", "--plan")
        self.assertEqual(0, code)
        self.assertEqual("unit-fix", payload["action"])
        self.assertEqual([["chmod", "0755", str(self.folder / "run.sh")]], payload["commands"])
        self.assertEqual(0o775, os.stat(self.folder / "run.sh").st_mode & 0o777)

    @unittest.skipIf(os.geteuid() == 0, "root needs no elevation")
    def test_unit_fix_needs_root(self) -> None:
        os.chmod(self.folder / "run.sh", 0o775)
        result = self.clixz("unit", "fix", "x", "--yes")
        self.assertEqual(2, result.exit_code)
        self.assertIn("needs root", result.output)
        self.assertEqual(0o775, os.stat(self.folder / "run.sh").st_mode & 0o777)

    def test_unit_fix_applies_through_the_closed_list(self) -> None:
        from unittest import mock

        os.chmod(self.folder / "run.sh", 0o775)
        with mock.patch("clixz.cli.ensure_root"):
            code, payload = self.json("unit", "fix", "x", "--yes")
        self.assertEqual(0, code, payload)
        self.assertEqual([["chmod", "0755", str(self.folder / "run.sh")]], payload["executed"])
        self.assertEqual(0o755, os.stat(self.folder / "run.sh").st_mode & 0o777)

    def test_unit_fix_declined_applies_nothing(self) -> None:
        from unittest import mock

        os.chmod(self.folder / "run.sh", 0o775)
        with mock.patch("clixz.cli.ensure_root"), mock.patch("clixz.cli.apply_unit_fixes") as apply:
            result = self.runner.invoke(app, ["-c", str(self.config), "unit", "fix", "x"], input="n\n",
                                        env={"NO_COLOR": "1", "COLUMNS": "200"})
        self.assertEqual(1, result.exit_code, result.output)
        self.assertIn("chmod 0755", result.output)   # the plan was shown before the question
        apply.assert_not_called()
        self.assertEqual(0o775, os.stat(self.folder / "run.sh").st_mode & 0o777)

    @unittest.skipIf(os.geteuid() == 0, "root needs no elevation")
    def test_unit_logs_needs_root(self) -> None:
        from unittest import mock

        with mock.patch("clixz.cli.unit_logs") as logs:
            result = self.clixz("unit", "logs", "x")
        self.assertEqual(2, result.exit_code)
        self.assertIn("needs root", result.output)
        logs.assert_not_called()

    def test_unit_logs_converts_minutes_and_reports_a_refusal(self) -> None:
        from unittest import mock

        from clixz.unitlogs import LogsRefused

        view = {"ok": True, "name": "x", "units": ["x.service"], "tail": 5, "since": 600,
                "lines": ["2026-12-02 \x1b[31mhello[/red]"], "count": 1, "truncated": False}
        with mock.patch("clixz.cli.ensure_root"), \
                mock.patch("clixz.cli.unit_logs", return_value=view) as logs:
            result = self.clixz("unit", "logs", "x", "--tail", "5", "--since", "10")
        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual({"tail": 5, "since": 600}, logs.call_args.kwargs)
        self.assertIn("hello[/red]", result.output)
        self.assertNotIn("\x1b", result.output)
        with mock.patch("clixz.cli.ensure_root"), \
                mock.patch("clixz.cli.unit_logs", side_effect=LogsRefused("logs not allowed for x")):
            result = self.clixz("unit", "logs", "x")
        self.assertEqual(1, result.exit_code)
        self.assertIn("logs not allowed for x", result.output)

    def test_unit_logs_since_refusal_speaks_in_minutes(self) -> None:
        from unittest import mock

        for since in ("0", "-5", "10081"):
            with self.subTest(since=since), mock.patch("clixz.cli.ensure_root"), \
                    mock.patch("clixz.cli.unit_logs") as logs:
                result = self.clixz("unit", "logs", "x", "--since", since)
            self.assertEqual(1, result.exit_code, result.output)
            self.assertIn("--since must be a whole number of minutes from 1 to 10080", result.output)
            self.assertNotIn("604800", result.output)
            logs.assert_not_called()

    def test_check_includes_units(self) -> None:
        code, payload = self.json("check")
        self.assertEqual(0, code, payload)
        self.assertEqual(["x", None], [r["name"] for r in payload["units"]["units"]])
        self.assertEqual(0, payload["units"]["summary"]["errors"])
        self.assertTrue(self.audit.call_args.kwargs.get("include_stray", True))
        os.chmod(self.folder / "run.sh", 0o775)
        code, payload = self.json("check")
        self.assertEqual(1, code)
        self.assertEqual(1, payload["units"]["summary"]["errors"])
        result = self.clixz("check")
        self.assertEqual(1, result.exit_code)
        self.assertIn("Units", result.output)
        self.assertIn("unit-mode", result.output)

    def test_check_service_argument_skips_units(self) -> None:
        demo = self.base / "tree" / "apps" / "demo"
        (demo / "config").mkdir(parents=True)
        (demo / "data").mkdir()
        (demo / "compose.yaml").write_text(_GOOD)
        os.chmod(self.folder / "run.sh", 0o775)
        for args in (("apps/demo",), ("--category", "apps")):
            code, payload = self.json("check", *args)
            self.assertNotIn("units", payload, args)
        self.audit.assert_not_called()

    def test_check_without_units_dir_still_looks_for_stray_units(self) -> None:
        # Before the migration (#62), the home-made units are all outside /opt/units: the
        # host-wide stray search matters most exactly when the units dir is missing.
        from functools import partial
        from unittest import mock

        from clixz import unitaudit

        text = self.config.read_text().replace(str(self.units), str(self.base / "nowhere"))
        self.config.write_text(text)
        (self.etc / "home-made.service").write_text("[Unit]\n")
        audit = partial(unitaudit.audit_units, etc_dir=self.etc, dpkg=lambda paths: set(), local_dirs=())
        with mock.patch("clixz.cli.audit_units", audit):
            code, payload = self.json("check")
            _, checked = self.json("unit", "check")
        self.assertEqual(0, code, payload)   # unit-stray is info
        for units in (payload["units"], checked):
            self.assertIn("does not exist", units["note"])
            [host] = units["units"]
            self.assertIsNone(host["name"])
            self.assertEqual([("unit-stray", str(self.etc / "home-made.service"))],
                             [(f["rule"], f["path"]) for f in host["findings"]])


if __name__ == "__main__":
    unittest.main()
