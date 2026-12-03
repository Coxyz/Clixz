"""The MCP gateway: what it will build an argv for, and what it refuses."""

from __future__ import annotations

import json
import os
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from clixz import mcpd
from clixz.mcpd import (
    APPLIED_ACTIONS,
    INSPECTED,
    NAMED_PLAN_ACTIONS,
    READ_COMMANDS,
    RELAYED,
    UNIT_READS,
    RequestError,
    access,
    build_argv,
    handle,
    route,
)


class ReadTests(unittest.TestCase):
    def test_every_read_command_builds(self) -> None:
        for cmd in READ_COMMANDS:
            request = {"cmd": cmd}
            if cmd == "show":
                request["service"] = "apps/atuin"
            if cmd == "todo-show":
                request["id"] = 1
            self.assertIn("--json", build_argv(request))

    def test_check_accepts_an_optional_service(self) -> None:
        self.assertIn("apps/atuin", build_argv({"cmd": "check", "service": "apps/atuin"}))
        self.assertNotIn("apps/atuin", build_argv({"cmd": "check"}))

    def test_check_verbose_is_a_flag_not_a_value(self) -> None:
        self.assertIn("--verbose", build_argv({"cmd": "check", "verbose": True}))
        self.assertNotIn("--verbose", build_argv({"cmd": "check", "verbose": "--config x"}))
        self.assertNotIn("--verbose", build_argv({"cmd": "show", "service": "apps/x",
                                                  "verbose": True}))

    def test_manifest_is_always_a_dry_run(self) -> None:
        self.assertIn("--dry-run", build_argv({"cmd": "manifest"}))


class RelayRoutingTests(unittest.TestCase):
    """Plans for services, applies and todo writes go to clixz-apply."""

    def test_every_applied_action_is_relayed_with_its_files(self) -> None:
        for action in APPLIED_ACTIONS:
            request = {"cmd": "plan", "action": action, "service": "apps/x"}
            if action in ("new", "edit"):
                request |= {"compose": "services: {}\n", "service_yaml": "name: x\n"}
            if action == "ignore":
                request = {"cmd": "plan", "action": "ignore", "ignore": "ignore: []\n"}
            if action == "unit-fix":
                request = {"cmd": "plan", "action": "unit-fix", "unit": "x"}
            kind, payload = route(request)
            self.assertEqual("relay", kind, action)
            self.assertEqual(request, payload)

    def test_an_ignore_plan_carries_the_file_and_nothing_else(self) -> None:
        _, payload = route({"cmd": "plan", "action": "ignore", "ignore": "ignore: []\n",
                            "compose": "services: {}\n", "lint": "rules: {}\n"})
        self.assertEqual({"cmd": "plan", "action": "ignore", "ignore": "ignore: []\n"}, payload)
        for bad in ({"cmd": "plan", "action": "ignore"},
                    {"cmd": "plan", "action": "ignore", "ignore": 3},
                    {"cmd": "plan", "action": "ignore", "ignore": "x" * (64 * 1024 + 1)},
                    {"cmd": "plan", "action": "ignore", "ignore": "ignore: []\n",
                     "service": "apps/x"}):
            with self.assertRaises(RequestError, msg=bad):
                route(bad)

    def test_a_mutating_verb_cannot_be_called_directly(self) -> None:
        for action in APPLIED_ACTIONS:
            with self.assertRaises(RequestError):
                route({"cmd": action, "service": "apps/x"})

    def test_only_known_fields_are_relayed(self) -> None:
        _, payload = route({"cmd": "plan", "action": "rm", "service": "apps/x", "force": True,
                            "argv": ["rm", "-rf", "/"]})
        self.assertEqual({"cmd": "plan", "action": "rm", "service": "apps/x"}, payload)

    def test_stack_only_with_new(self) -> None:
        self.assertEqual("demo", route({"cmd": "plan", "action": "new", "service": "apps/x",
                                        "stack": "demo"})[1]["stack"])
        with self.assertRaises(RequestError):
            route({"cmd": "plan", "action": "edit", "service": "apps/x", "stack": "demo"})

    def test_relayed_fields_are_checked_here_too(self) -> None:
        bad = (
            {"cmd": "plan", "action": "new", "service": "apps/x; id"},
            {"cmd": "plan", "action": "new", "service": "apps/x", "compose": 3},
            {"cmd": "plan", "action": "new", "service": "apps/x", "compose": "x" * (128 * 1024 + 1)},
            {"cmd": "plan", "action": "edit"},
            {"cmd": "apply"},
            {"cmd": "apply", "plan_id": "../../etc"},
            {"cmd": "plan-drop", "plan_id": 12345678},
            {"cmd": "todo-add"},
            {"cmd": "todo-add", "title": ["x"]},
            {"cmd": "todo-edit", "id": True, "state": "done"},
            {"cmd": "todo-rm", "id": "1"},
        )
        for request in bad:
            with self.assertRaises(RequestError, msg=request):
                route(request)

    def test_relayed_reads_and_writes(self) -> None:
        for request in ({"cmd": "plans"}, {"cmd": "exposed"},
                        {"cmd": "apply", "plan_id": "0a1b2c3d"},
                        {"cmd": "plan-show", "plan_id": "0a1b2c3d"},
                        {"cmd": "plan-drop", "plan_id": "0a1b2c3d"},
                        {"cmd": "todo-add", "title": "t", "description": "d"},
                        {"cmd": "todo-edit", "id": 3, "state": "done"},
                        {"cmd": "todo-rm", "id": 3}):
            self.assertEqual(("relay", request), route(request))
        self.assertEqual(set(RELAYED), {"plans", "exposed", "apply", "plan-show", "plan-drop",
                                        "todo-add", "todo-edit", "todo-rm"})

    def test_the_todo_is_read_through_the_cli(self) -> None:
        self.assertEqual(["todo", "ls", "--all", "--json"], build_argv({"cmd": "todo"})[1:])
        self.assertEqual(["todo", "ls", "--state", "doing", "--json"],
                         build_argv({"cmd": "todo", "state": "doing"})[1:])
        self.assertEqual(["todo", "show", "4", "--json"],
                         build_argv({"cmd": "todo-show", "id": 4})[1:])
        for bad in ({"cmd": "todo", "state": "--all; id"}, {"cmd": "todo-show", "id": "4"}):
            with self.assertRaises(RequestError, msg=bad):
                build_argv(bad)

    def test_the_gateway_reports_its_own_version(self) -> None:
        kind, answer = route({"cmd": "version"})
        self.assertEqual("local", kind)
        self.assertEqual(mcpd.__version__, answer["version"])


class RelaySocketTests(unittest.TestCase):
    def test_a_missing_applier_says_how_to_install_it(self) -> None:
        with mock.patch.object(mcpd, "APPLY_SOCKET", "/nonexistent/clixz-apply.sock"):
            answer = handle(b'{"cmd": "plans"}')
        self.assertFalse(answer["ok"])
        self.assertIn("clixz daemon install", answer["error"])

    def test_the_request_goes_out_and_the_answer_comes_back(self) -> None:
        received = []

        class Echo(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                request = json.loads(self.rfile.readline())
                received.append(request)
                self.wfile.write(json.dumps({"ok": True, "plans": []}).encode() + b"\n")

        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "apply.sock")
            server = socketserver.UnixStreamServer(path, Echo)
            thread = threading.Thread(target=server.handle_request, daemon=True)
            thread.start()
            with mock.patch.object(mcpd, "APPLY_SOCKET", path):
                answer = handle(b'{"cmd": "plans", "extra": "dropped"}')
            thread.join(5)
            server.server_close()
        self.assertEqual({"ok": True, "plans": []}, answer)
        self.assertEqual([{"cmd": "plans"}], received)


class VersionTests(unittest.TestCase):
    def test_a_changed_install_is_noticed(self) -> None:
        with mock.patch.object(mcpd, "installed_version", return_value="99.0.0"):
            self.assertTrue(mcpd.version_changed())
        with mock.patch.object(mcpd, "installed_version", return_value=mcpd.__version__):
            self.assertFalse(mcpd.version_changed())

    def test_an_unknown_install_is_not_a_reason_to_exit(self) -> None:
        with mock.patch.object(mcpd, "installed_version", return_value=None):
            self.assertFalse(mcpd.version_changed())

    def test_the_server_shuts_down_when_the_version_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = mcpd.Server(os.path.join(tmp, "s.sock"), mcpd.Handler)
            server.check_interval = 0
            with mock.patch.object(mcpd, "installed_version", return_value="99.0.0"):
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
                thread.start()
                thread.join(5)
            server.server_close()
        self.assertFalse(thread.is_alive())


class NamedPlanTests(unittest.TestCase):
    def test_a_category_is_only_ever_planned(self) -> None:
        argv = build_argv({"cmd": "plan", "action": "category-add", "name": "media"})
        self.assertEqual(["category", "add", "media", "--plan", "--json"], argv[1:])

    def test_a_repo_is_only_ever_planned(self) -> None:
        argv = build_argv({"cmd": "plan", "action": "repo-add", "name": "demo",
                           "url": "https://github.com/me/demo.git"})
        self.assertEqual(["repo", "add", "demo", "--url", "https://github.com/me/demo.git",
                          "--plan", "--json"], argv[1:])
        argv = build_argv({"cmd": "plan", "action": "repo-rm", "name": "demo"})
        self.assertEqual(["repo", "rm", "demo", "--plan", "--json"], argv[1:])

    def test_the_group_verbs_are_not_reachable_directly(self) -> None:
        for cmd in ("category", "repo", "category add", "repo-add", "category-add"):
            with self.assertRaises(RequestError, msg=cmd):
                build_argv({"cmd": cmd, "name": "media"})

    def test_listings_take_no_argument(self) -> None:
        self.assertEqual(["repo", "ls", "--json"],
                         build_argv({"cmd": "repos", "name": "--help"})[1:])
        self.assertEqual(["category", "ls", "--json"], build_argv({"cmd": "categories"})[1:])

    def test_names_urls_and_accounts_are_validated(self) -> None:
        bad = (
            {"action": "category-add", "name": "../etc"},
            {"action": "category-add", "name": "--yes"},
            {"action": "category-add", "name": "media", "account": "root; id"},
            {"action": "category-add"},
            {"action": "repo-add", "name": "a/b"},
            {"action": "repo-add", "name": "demo", "url": "--upload-pack=id"},
            {"action": "repo-add", "name": "demo", "url": "file:///etc/shadow"},
            {"action": "repo-add", "name": "demo", "url": 42},
            {"action": "repo-rm", "name": ".."},
        )
        for request in bad:
            with self.assertRaises(RequestError, msg=request):
                build_argv({"cmd": "plan", **request})


class AccessTests(unittest.TestCase):
    def test_every_verb_the_daemon_accepts_is_listed(self) -> None:
        listed = access()
        self.assertEqual([*READ_COMMANDS, *UNIT_READS], [r["request"] for r in listed["read"]])
        self.assertEqual(list(NAMED_PLAN_ACTIONS), [r["request"] for r in listed["plan"]])
        self.assertEqual([f"plan {a}" for a in APPLIED_ACTIONS] + list(RELAYED),
                         [r["request"] for r in listed["relay"]])

    def test_named_mutations_are_only_ever_planned(self) -> None:
        for row in access()["plan"]:
            self.assertIn("--plan", row["runs"], row)


class InspectRoutingTests(unittest.TestCase):
    """Reads of the running containers go to clixz-inspect, checked here too."""

    def test_each_read_is_routed_with_its_fields_only(self) -> None:
        self.assertEqual(("inspect", {"cmd": "containers"}), route({"cmd": "containers", "all": 0}))
        self.assertEqual(("inspect", {"cmd": "container", "name": "atuin"}),
                         route({"cmd": "container", "name": "atuin", "env": True}))
        self.assertEqual(("inspect", {"cmd": "container-stats"}), route({"cmd": "container-stats"}))
        self.assertEqual(("inspect", {"cmd": "container-logs", "name": "atuin", "tail": 50, "since": 60}),
                         route({"cmd": "container-logs", "name": "atuin", "tail": 50, "since": 60,
                                "follow": True}))

    def test_names_and_numbers_are_checked(self) -> None:
        for request in ({"cmd": "container"}, {"cmd": "container", "name": "../x"},
                        {"cmd": "container-logs", "name": "a;rm"},
                        {"cmd": "container-logs", "name": "atuin", "tail": True},
                        {"cmd": "container-logs", "name": "atuin", "since": -5},
                        {"cmd": "container-stats", "name": 3}):
            with self.assertRaises(RequestError, msg=request):
                route(request)

    def test_listed_for_the_operator(self) -> None:
        listed = [r["request"] for r in access()["inspect"]]
        self.assertEqual([*INSPECTED, "host"], listed)

    def test_a_missing_inspector_says_how_to_install_it(self) -> None:
        with mock.patch.object(mcpd, "INSPECT_SOCKET", "/nonexistent/clixz-inspect.sock"):
            answer = handle(b'{"cmd": "containers"}')
        self.assertFalse(answer["ok"])
        self.assertIn("clixz-inspect is not installed", answer["error"])

    def test_host_is_computed_here(self) -> None:
        kind, answer = route({"cmd": "host"})
        self.assertEqual("local", kind)
        self.assertIn("memory", answer["host"])


class UnitRoutingTests(unittest.TestCase):
    """Host units: reads through the CLI, unit-fix to clixz-apply, unit-logs to clixz-inspect."""

    BAD_NAMES = ("../x", True, 42, "A", "-x", "", "x\n", "a/b", ["x"], "x" * 65)

    def test_reads_argv(self) -> None:
        self.assertEqual(["unit", "ls", "--json"], build_argv({"cmd": "unit-ls"})[1:])
        self.assertEqual(["unit", "show", "--json", "x"], build_argv({"cmd": "unit-show", "name": "x"})[1:])
        self.assertEqual(["unit", "status", "--json", "x"],
                         build_argv({"cmd": "unit-status", "name": "x"})[1:])
        self.assertEqual(["unit", "check", "--json"], build_argv({"cmd": "unit-check"})[1:])
        self.assertEqual(["unit", "check", "--json", "x", "--verbose"],
                         build_argv({"cmd": "unit-check", "name": "x", "verbose": True})[1:])
        self.assertEqual(["unit", "check", "--json"],
                         build_argv({"cmd": "unit-check", "verbose": "--config x"})[1:])
        for cmd in ("unit-show", "unit-status"):
            with self.assertRaises(RequestError, msg=cmd):
                build_argv({"cmd": cmd})

    def test_name_must_be_str_and_match(self) -> None:
        for bad in self.BAD_NAMES:
            for cmd in ("unit-show", "unit-status", "unit-check", "unit-logs"):
                with self.assertRaises(RequestError, msg=(cmd, bad)):
                    route({"cmd": cmd, "name": bad})
            with self.assertRaises(RequestError, msg=bad):
                route({"cmd": "plan", "action": "unit-fix", "unit": bad})

    def test_a_huge_bad_name_is_not_echoed_whole(self) -> None:
        # The refusal goes back to the model: an echo of a megabyte name would flood it.
        for bad in ("x" * 100_000, ["y"] * 100_000):
            with self.assertRaises(RequestError) as ctx:
                route({"cmd": "unit-show", "name": bad})
            self.assertEqual(f"invalid unit name: {repr(bad)[:64]}", str(ctx.exception))

    def test_unit_fix_relayed(self) -> None:
        self.assertEqual(("relay", {"cmd": "plan", "action": "unit-fix", "unit": "x"}),
                         route({"cmd": "plan", "action": "unit-fix", "unit": "x", "compose": "y",
                                "argv": ["rm"]}))
        self.assertEqual(("relay", {"cmd": "plan", "action": "unit-fix"}),
                         route({"cmd": "plan", "action": "unit-fix"}))
        for service in ("apps/x", None, 3):
            with self.assertRaises(RequestError, msg=service):
                route({"cmd": "plan", "action": "unit-fix", "unit": "x", "service": service})

    def test_unit_logs_inspected(self) -> None:
        self.assertEqual(("inspect", {"cmd": "unit-logs", "name": "x", "tail": 50, "since": 60}),
                         route({"cmd": "unit-logs", "name": "x", "tail": 50, "since": 60, "follow": 1}))
        self.assertEqual(("inspect", {"cmd": "unit-logs", "name": "x"}),
                         route({"cmd": "unit-logs", "name": "x"}))
        for extra in ({"tail": True}, {"since": True}, {"tail": 0}, {"since": -5}, {"tail": "5"}):
            with self.assertRaises(RequestError, msg=extra):
                route({"cmd": "unit-logs", "name": "x", **extra})
        with self.assertRaises(RequestError):
            route({"cmd": "unit-logs"})

    def test_no_option_injection(self) -> None:
        for cmd in ("unit-show", "unit-status", "unit-check"):
            with self.assertRaises(RequestError, msg=cmd):
                build_argv({"cmd": cmd, "name": "-x"})
        argv = build_argv({"cmd": "unit-show", "name": "ok-1"})
        self.assertEqual("ok-1", argv[-1])

    def test_listed_for_the_operator(self) -> None:
        self.assertIn("unit-logs", [r["request"] for r in access()["inspect"]])
        self.assertIn("plan unit-fix", [r["request"] for r in access()["relay"]])


class ValidationTests(unittest.TestCase):
    def test_shell_metacharacters_are_refused(self) -> None:
        for bad in ("a; rm -rf /", "a b", "../etc", "a|b", "-rf", ""):
            with self.assertRaises(RequestError, msg=bad):
                build_argv({"cmd": "show", "service": bad})

    def test_a_non_string_service_is_refused_not_coerced(self) -> None:
        # str(42) satisfies the regex; accepting it would let a caller smuggle
        # a value through a type the validator never looked at.
        with self.assertRaises(RequestError):
            build_argv({"cmd": "show", "service": 42})

    def test_bad_category_is_refused(self) -> None:
        with self.assertRaises(RequestError):
            build_argv({"cmd": "ls", "category": "apps; id"})

    def test_unknown_command_is_refused(self) -> None:
        with self.assertRaises(RequestError):
            build_argv({"cmd": "exec"})

    def test_a_trailing_newline_is_refused(self) -> None:
        # `$` matches before a final "\n": with .match, "x\n" passed every name check.
        for request in ({"cmd": "show", "service": "apps/x\n"},
                        {"cmd": "check", "service": "apps/x\n"},
                        {"cmd": "ls", "category": "apps\n"},
                        {"cmd": "plan", "action": "edit", "service": "apps/x\n"},
                        {"cmd": "plan", "action": "new", "service": "apps/x", "stack": "x\n"},
                        {"cmd": "apply", "plan_id": "0123abcd\n"},
                        {"cmd": "container", "name": "atuin\n"},
                        {"cmd": "container-logs", "name": "atuin\n"},
                        {"cmd": "container-stats", "name": "atuin\n"}):
            with self.assertRaises(RequestError, msg=request):
                route(request)

    def test_no_extra_option_can_be_smuggled_through_a_request_field(self) -> None:
        argv = build_argv({"cmd": "ls", "extra": "--config /tmp/evil.yaml",
                           "config": "/tmp/evil.yaml"})
        self.assertEqual(["ls", "--json"], argv[1:])


class HandleTests(unittest.TestCase):
    def test_malformed_json_answers_an_error(self) -> None:
        self.assertFalse(handle(b"{not json")["ok"])

    def test_non_object_answers_an_error(self) -> None:
        self.assertFalse(handle(b"[1,2]")["ok"])

    def test_refusal_message_reaches_the_caller(self) -> None:
        self.assertIn("not allowed", handle(b'{"cmd":"exec"}')["error"])
