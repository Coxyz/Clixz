import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock

from clixz import unitsys
from clixz.unitsys import ExecLine, SystemdUnavailable

# Synthetic fixtures in the real `systemctl show` format (checked against other units on Boxyz,
# systemd 252). The Boxyz units were being renamed (#62) so they could not be recorded as they are;
# the Environment value is fake.
POWER = (
    "Id=boxyz-power-state.service\n"
    "LoadState=loaded\n"
    "ActiveState=inactive\n"
    "SubState=dead\n"
    "Result=success\n"
    "ExecMainStatus=0\n"
    "ExecMainStartTimestamp=\n"
    "NRestarts=0\n"
    "MemoryCurrent=[not set]\n"
    "CPUUsageNSec=[not set]\n"
    "FragmentPath=/etc/systemd/system/boxyz-power-state.service\n"
    "UnitFileState=enabled\n"
    "DropInPaths=\n"
    "ExecStart={ path=/opt/units/boxyz-power-state/boxyz-power-state ; "
    "argv[]=/opt/units/boxyz-power-state/boxyz-power-state start ; ignore_errors=no ; "
    "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
    "ExecStop={ path=/opt/units/boxyz-power-state/boxyz-power-state ; "
    "argv[]=/opt/units/boxyz-power-state/boxyz-power-state stop ; ignore_errors=no ; "
    "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
    "Environment=API_TOKEN=xxx LANG=C\n"
    "TimersMonotonic=\n"
    "TimersCalendar=\n"
)

START = (
    "{ path=/opt/units/boxyz-power-state/boxyz-power-state ; "
    "argv[]=/opt/units/boxyz-power-state/boxyz-power-state start ; ignore_errors=no ; "
    "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
)
PRE = (
    "{ path=/usr/bin/true ; argv[]=/usr/bin/true ; ignore_errors=no ; start_time=[n/a] ; "
    "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
)


class UnitSysTests(unittest.TestCase):
    def test_parse_show(self):
        got = unitsys.parse_show(POWER + "Description=a=b=c\n\n")
        self.assertEqual(got["Id"], "boxyz-power-state.service")
        self.assertEqual(got["MemoryCurrent"], "[not set]")
        self.assertEqual(got["DropInPaths"], "")
        self.assertEqual(got["Environment"], "API_TOKEN=xxx LANG=C")
        self.assertEqual(got["Description"], "a=b=c")

    def test_parse_show_repeated_key_is_kept(self):
        # systemd prints one line per command: a second ExecStartPre must not erase the first.
        got = unitsys.parse_show(f"ExecStartPre={PRE}\nExecStartPre={START}\n")
        self.assertEqual(len(unitsys.parse_exec("ExecStartPre", got["ExecStartPre"])), 2)

    def test_parse_exec_single_and_multiple(self):
        exe = "/opt/units/boxyz-power-state/boxyz-power-state"
        self.assertEqual(
            unitsys.parse_exec("ExecStart", START),
            [ExecLine("ExecStart", exe, (exe, "start"))],
        )
        two = unitsys.parse_exec("ExecStartPre", PRE + "\n" + START)
        self.assertEqual([e.path for e in two], ["/usr/bin/true", exe])
        self.assertEqual(unitsys.parse_exec("ExecStart", ""), [])
        self.assertEqual(unitsys.parse_exec("ExecStart", "garbage"), [])

    def test_env_names_never_values(self):
        got = unitsys.env_names("API_TOKEN=s3cr3t LANG=C")
        self.assertEqual(got, ["API_TOKEN", "LANG"])
        self.assertNotIn("s3cr3t", repr(got))
        self.assertEqual(unitsys.env_names(""), [])

    def test_env_names_quoted_value_with_spaces(self):
        got = unitsys.env_names('A="x y=z" B=2 C=')
        self.assertEqual(got, ["A", "B", "C"])

    def test_systemctl_argv(self):
        done = SimpleNamespace(returncode=0, stdout="Id=x.service\n", stderr="")
        with mock.patch("clixz.unitsys.subprocess.run", return_value=done) as run:
            got = unitsys.Systemctl().show("x.service", ("Id", "LoadState"))
        self.assertEqual(got, {"Id": "x.service"})
        args, kwargs = run.call_args
        self.assertEqual(
            args[0],
            ["/usr/bin/systemctl", "show", "--no-pager", "-p", "Id,LoadState", "--", "x.service"],
        )
        self.assertFalse(kwargs.get("shell", False))
        self.assertIsNotNone(kwargs["timeout"])
        self.assertEqual(kwargs["env"]["LC_ALL"], "C")

    def test_systemctl_unavailable(self):
        for exc in (FileNotFoundError("x"), subprocess.TimeoutExpired(["systemctl"], 10)):
            with mock.patch("clixz.unitsys.subprocess.run", side_effect=exc):
                with self.assertRaises(SystemdUnavailable) as cm:
                    unitsys.Systemctl().show("x.service", ("Id",))
            self.assertNotIn("API_TOKEN", str(cm.exception))
        bad = SimpleNamespace(returncode=1, stdout="Environment=API_TOKEN=s3cr3t\n", stderr="s3cr3t")
        with mock.patch("clixz.unitsys.subprocess.run", return_value=bad):
            with self.assertRaises(SystemdUnavailable) as cm:
                unitsys.Systemctl().show("x.service", ("Id",))
        self.assertNotIn("s3cr3t", str(cm.exception))

    def test_dpkg_owned(self):
        done = SimpleNamespace(
            returncode=1,
            stdout="systemd: /etc/systemd/system/foo.service\n",
            stderr="dpkg-query: no path found matching pattern /etc/systemd/system/bar.service\n",
        )
        run = mock.Mock(return_value=done)
        paths = ["/etc/systemd/system/foo.service", "/etc/systemd/system/bar.service"]
        self.assertEqual(unitsys.dpkg_owned(paths, run=run), {"/etc/systemd/system/foo.service"})
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args[0][0], ["/usr/bin/dpkg", "-S", "--", *paths])
        self.assertIsNotNone(run.call_args[1]["timeout"])
        self.assertFalse(run.call_args[1].get("shell", False))

        gone = mock.Mock(side_effect=FileNotFoundError("dpkg"))
        self.assertEqual(unitsys.dpkg_owned(paths, run=gone), set())
        self.assertEqual(unitsys.dpkg_owned([], run=run), set())
        self.assertEqual(run.call_count, 1)  # nothing to ask: no process

    def test_dpkg_owned_multiple_packages_and_noise(self):
        done = SimpleNamespace(
            returncode=0,
            stdout="a, b: /usr/lib/x.service\ndiversion by c from: /usr/lib/y.service\n",
            stderr="",
        )
        paths = ["/usr/lib/x.service", "/usr/lib/y.service"]
        got = unitsys.dpkg_owned(paths, run=mock.Mock(return_value=done))
        self.assertEqual(got, {"/usr/lib/x.service"})


class FixRoundTests(unittest.TestCase):
    def test_argv_with_semicolon_is_not_truncated(self):
        value = (
            "{ path=/bin/sh ; argv[]=/bin/sh -c ok ; curl evil ; ignore_errors=no ; start_time=[n/a] ; "
            "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
        )
        (line,) = unitsys.parse_exec("ExecStart", value)
        self.assertEqual(line.argv, ("/bin/sh", "-c", "ok", ";", "curl", "evil"))

    def test_argv_holding_the_terminator_text_is_kept_whole(self):
        # The argv itself spells " ; ignore_errors=no ; ": it ends at the LAST one, before start_time=.
        value = (
            "{ path=/bin/sh ; argv[]=/bin/sh -c ok ; ignore_errors=no ; curl evil ; ignore_errors=no ; "
            "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
        )
        (line,) = unitsys.parse_exec("ExecStart", value)
        self.assertEqual(line.argv, ("/bin/sh", "-c", "ok", ";", "ignore_errors=no", ";", "curl", "evil"))
        two = unitsys.parse_exec("ExecStart", value + "\n" + PRE)
        self.assertEqual(["/bin/sh", "/usr/bin/true"], [e.path for e in two])

    def test_invalid_utf8_is_replaced_not_raised(self):
        real = subprocess.run
        seen = {}

        def fake(argv, **kw):
            seen.update(kw)
            return real(["printf", "Id=\\377x\\n"], **kw)

        with mock.patch("clixz.unitsys.subprocess.run", side_effect=fake):
            got = unitsys.Systemctl(binary="/x").show("u.service", ("Id",))
        self.assertEqual(seen["errors"], "replace")
        self.assertIn("x", got["Id"])
        out = unitsys.dpkg_owned(["/a"], run=lambda argv, **kw: real(["printf", "p: \\377\\n"], **kw))
        self.assertEqual(out, set())

    def test_dpkg_exit_2_raises(self):
        done = SimpleNamespace(returncode=2, stdout="s3cr3t", stderr="s3cr3t")
        with self.assertRaises(unitsys.DpkgUnavailable) as cm:
            unitsys.dpkg_owned(["/a"], run=mock.Mock(return_value=done))
        self.assertNotIn("s3cr3t", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
