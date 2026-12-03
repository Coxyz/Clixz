"""Config parsing, structural validation, and the v1 → v2 migration."""

from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest import mock

from clixz.config import DEFAULT_RULES, UnitsConfig, migrate_raw, parse_config, validate_config


def _v2() -> dict:
    return {
        "root_dir": "/srv/docker",
        "categories": {"apps": {"user": "svc_apps", "group": "svc_apps"}},
        "rules": {"dir": {"mode": "750"}, "file": {"mode": "640"},
                  "env": {"mode": "600", "owner": "root:root"}},
    }


def _v1() -> dict:
    return {
        "root_dir": "/srv/docker",
        "settings": {"principals": {"komodo": {"name": "boxyz_komodo", "kind": "group"}}},
        "categories": {"apps": {"user": "svc_apps", "group": "svc_apps"}},
        "rules": {
            "category_dir": {"mode": "750", "acl": {"komodo": "rx"}},
            "service_dir": {"mode": "750", "acl": {"komodo": "rx"}},
            "compose_file": {"mode": "660", "acl": {"komodo": "rw"}},
            "config_dir": {"mode": "750"},
            "data_dir": {"mode": "750"},
            "env_file": {"mode": "600", "owner": "root:root", "acl": {"docker": "r"}},
        },
        "dev": {"compose": "/srv/docker/apps/code-boxyz/compose.yaml"},
        "repos": {"dir": "/opt/repos"},
        "api": {"manifest": "/srv/docker/apps/api/data/manifest.json"},
    }


class ValidateTests(unittest.TestCase):
    def test_clean_v2_config_has_no_issues(self) -> None:
        self.assertEqual([], validate_config(_v2()))

    def test_missing_root_dir(self) -> None:
        cfg = _v2()
        del cfg["root_dir"]
        self.assertTrue(any("root_dir" in i for i in validate_config(cfg)))

    def test_retired_rule_names_point_at_their_replacement(self) -> None:
        issues = validate_config(_v1())
        self.assertTrue(any("rules.compose_file" in i and "rules.file" in i for i in issues))
        self.assertTrue(any("rules.env_file" in i and "rules.env" in i for i in issues))

    def test_retired_sections_explain_themselves(self) -> None:
        issues = validate_config(_v1())
        self.assertTrue(any(i.startswith("'settings' was retired") for i in issues))
        self.assertTrue(any(i.startswith("'dev' was retired") for i in issues))

    def test_repos_takes_dir_owner_and_mode_and_the_v1_acl_stays_retired(self) -> None:
        self.assertEqual([], validate_config(_v2() | {"repos": {
            "dir": "/opt/repos", "owner": "opxyz:opxyz", "mode": "u+rwX,g+rwX,o-w"}}))
        self.assertEqual([], validate_config(_v2() | {"repos": {"mode": "2775"}}))
        issues = validate_config(_v2() | {"repos": {"dir": "/opt/repos", "acl": {}}})
        self.assertTrue(any(i.startswith("repos.acl was retired") for i in issues))

    def test_a_bad_repos_owner_or_mode_is_reported(self) -> None:
        issues = validate_config(_v2() | {"repos": {"owner": "opxyz", "mode": "rwx; rm"}})
        self.assertTrue(any(i.startswith("repos.owner must be") for i in issues))
        self.assertTrue(any(i.startswith("repos.mode must be") for i in issues))

    def test_unknown_rule_is_reported(self) -> None:
        cfg = _v2()
        cfg["rules"]["sockets"] = {"mode": "660"}
        self.assertTrue(any("unknown rule 'sockets'" in i for i in validate_config(cfg)))

    def test_unknown_top_level_key(self) -> None:
        cfg = _v2()
        cfg["nope"] = 1
        self.assertTrue(any("unknown top-level key 'nope'" in i for i in validate_config(cfg)))


class ParseTests(unittest.TestCase):
    def test_omitted_rules_fall_back_to_defaults(self) -> None:
        cfg = parse_config({"root_dir": "/srv/docker",
                            "categories": {"apps": {"user": "u", "group": "g"}}})
        self.assertEqual(DEFAULT_RULES["dir"].mode, cfg.rule("dir").mode)
        self.assertEqual("root:root", cfg.rule("env").owner)

    def test_category_owner(self) -> None:
        cfg = parse_config(_v2())
        self.assertEqual("svc_apps:svc_apps", cfg.category("apps").owner)

    def test_unknown_category_names_the_known_ones(self) -> None:
        cfg = parse_config(_v2())
        with self.assertRaises(KeyError) as ctx:
            cfg.category("nope")
        self.assertIn("apps", str(ctx.exception))

    def test_v1_rule_names_are_ignored_rather_than_misapplied(self) -> None:
        # A v1 file still loads: its retired rules are reported by
        # validate_config, but they must never silently become v2 rules.
        cfg = parse_config(_v1())
        self.assertEqual("640", cfg.rule("file").mode)  # not 660 from compose_file

    def test_npm_section(self) -> None:
        cfg = parse_config(_v2() | {"npm": {"database": "/tmp/db.sqlite"}})
        self.assertEqual("/tmp/db.sqlite", str(cfg.npm.database))

    def test_without_an_npm_section_the_database_is_looked_for_in_the_tree(self) -> None:
        # The migrated host config had no `npm` key, and `clixz exposed` then
        # answered "nothing configured" on a host that runs NPM.
        self.assertEqual("/srv/docker/network/npm/data/app/database.sqlite",
                         str(parse_config(_v2()).npm.database))

    def test_npm_can_be_disabled_explicitly(self) -> None:
        self.assertIsNone(parse_config(_v2() | {"npm": {"database": None}}).npm.database)

    def test_generated_files_default_to_next_to_the_config(self) -> None:
        cfg = parse_config(_v2())
        self.assertEqual("/etc/clixz/manifest.json", str(cfg.resolved_manifest_path))

    def test_repos_dir(self) -> None:
        self.assertEqual("/opt/repos", str(parse_config(_v2()).repos_dir))
        self.assertIsNone(parse_config(_v2()).repos_owner)
        cfg = parse_config(_v2() | {"repos": {"owner": "dev:dev", "mode": "g+rwX"}})
        self.assertEqual(("dev:dev", "g+rwX"), (cfg.repos_owner, cfg.repos_mode))
        cfg = parse_config(_v2() | {"repos": {"dir": "/srv/git"}})
        self.assertEqual("/srv/git", str(cfg.repos_dir))


class StateTests(unittest.TestCase):
    def test_state_defaults_to_var_lib_clixz_and_the_docker_group(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLIXZ_STATE_DIR", None)
            state = parse_config(_v2()).state
        self.assertEqual(Path("/var/lib/clixz"), state.dir)
        self.assertEqual("docker", state.group)
        self.assertEqual(Path("/var/lib/clixz/plans"), state.plans_dir)
        self.assertEqual(Path("/var/lib/clixz/todo.yaml"), state.todo_file)

    def test_state_section_overrides_the_defaults(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLIXZ_STATE_DIR", None)
            state = parse_config(_v2() | {"state": {"dir": "/srv/state", "group": "ops"}}).state
        self.assertEqual(Path("/srv/state"), state.dir)
        self.assertEqual("ops", state.group)

    def test_the_environment_wins_over_the_config(self) -> None:
        with mock.patch.dict(os.environ, {"CLIXZ_STATE_DIR": "/tmp/clixz-state"}):
            state = parse_config(_v2() | {"state": {"dir": "/srv/state"}}).state
        self.assertEqual(Path("/tmp/clixz-state"), state.dir)

    def test_state_and_komodo_are_known_sections(self) -> None:
        raw = _v2() | {"state": {"dir": "/var/lib/clixz"}, "komodo": {"server": "boxyz"}}
        self.assertEqual([], validate_config(raw))


class KomodoTests(unittest.TestCase):
    def test_without_a_section_the_komodo_step_is_off(self) -> None:
        self.assertFalse(parse_config(_v2()).komodo.enabled)

    def test_a_section_without_credentials_uses_the_default_file(self) -> None:
        komodo = parse_config(_v2() | {"komodo": {"server": "boxyz"}}).komodo
        self.assertTrue(komodo.enabled)
        self.assertEqual(Path("/etc/clixz/komodo.yaml"), komodo.credentials)
        self.assertEqual("boxyz", komodo.server)
        self.assertEqual("komodo-core", komodo.container)
        self.assertEqual(9120, komodo.port)
        self.assertEqual("/services", komodo.run_root)

    def test_every_key_can_be_set(self) -> None:
        komodo = parse_config(_v2() | {"komodo": {
            "credentials": "/root/k.yaml", "container": "core", "port": 9000,
            "run_root": "/stacks"}}).komodo
        self.assertEqual(Path("/root/k.yaml"), komodo.credentials)
        self.assertEqual(("core", 9000, "/stacks"), (komodo.container, komodo.port, komodo.run_root))
        self.assertIsNone(komodo.server)

    def test_a_v1_komodo_principal_is_reported_with_its_migration_hint(self) -> None:
        issues = validate_config(_v2() | {"komodo": {"name": "boxyz_komodo", "kind": "group"}})
        self.assertTrue(any("komodo.name" in i and "DAC_OVERRIDE" in i for i in issues), issues)

    def test_a_non_mapping_section_is_reported(self) -> None:
        self.assertTrue(any("komodo" in i for i in validate_config(_v2() | {"komodo": "yes"})))


class SnapshotRetiredTests(unittest.TestCase):
    def test_npm_snapshot_is_reported_as_retired(self) -> None:
        issues = validate_config(_v2() | {"npm": {"database": "/x.sqlite", "snapshot": "/y.json"}})
        self.assertTrue(any("npm.snapshot" in i and "2.3" in i for i in issues), issues)


class UnitsConfigTests(unittest.TestCase):
    def test_default(self) -> None:
        units = parse_config(_v2()).units
        self.assertEqual(UnitsConfig(), units)
        self.assertEqual(Path("/opt/units"), units.dir)
        self.assertEqual("root:root", units.owner)
        self.assertEqual(0o755, units.mode("script"))
        self.assertEqual(0o755, units.mode("dir"))
        self.assertEqual(0o644, units.mode("file"))
        self.assertEqual(("clixz-*",), units.stray_ignore)

    def test_a_section_overrides_the_defaults(self) -> None:
        units = parse_config(_v2() | {"units": {
            "dir": "/srv/units", "owner": "root:ops", "rules": {"file": "640"},
            "stray_ignore": ["clixz-*", "backup-*"]}}).units
        self.assertEqual(Path("/srv/units"), units.dir)
        self.assertEqual("root:ops", units.owner)
        self.assertEqual(0o640, units.mode("file"))
        self.assertEqual(0o755, units.mode("script"))  # omitted rule keeps its default
        self.assertEqual(("clixz-*", "backup-*"), units.stray_ignore)

    def test_group_or_other_write_is_refused(self) -> None:
        for rules, name in (({"file": "664"}, "file"), ({"dir": "757"}, "dir")):
            with self.assertRaises(ValueError) as ctx:
                parse_config(_v2() | {"units": {"rules": rules}})
            self.assertIn(name, str(ctx.exception))

    def test_setuid_is_refused(self) -> None:
        for mode in ("4755", "2755", "1755"):
            with self.assertRaises(ValueError, msg=mode):
                parse_config(_v2() | {"units": {"rules": {"script": mode}}})

    def test_relative_dir_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            parse_config(_v2() | {"units": {"dir": "opt/units"}})

    def test_unknown_rule_key_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            parse_config(_v2() | {"units": {"rules": {"exe": "755"}}})

    def test_a_bad_owner_or_mode_type_is_refused(self) -> None:
        for section in ({"owner": "root"}, {"rules": {"file": 644}}, {"rules": {"file": "6x4"}},
                        {"stray_ignore": "clixz-*"}, {"stray_ignore": [1]}):
            with self.assertRaises(ValueError, msg=str(section)):
                parse_config(_v2() | {"units": section})

    def test_mode_of_an_unknown_role_raises(self) -> None:
        with self.assertRaises(KeyError):
            UnitsConfig().mode("exe")

    def test_rules_are_not_shared_between_instances(self) -> None:
        a, b = UnitsConfig(), UnitsConfig()
        self.assertIsNot(a.rules, b.rules)

    def test_rules_are_immutable(self) -> None:
        # Frozen dataclass, frozen content: a caller cannot loosen a rule after validation.
        units = UnitsConfig(rules={"dir": "755", "script": "755", "file": "644"})
        with self.assertRaises(TypeError):
            units.rules["file"] = "666"  # type: ignore[index]
        with self.assertRaises(TypeError):
            UnitsConfig().rules["dir"] = "777"  # type: ignore[index]
        source = {"dir": "755", "script": "755", "file": "644"}
        copied = UnitsConfig(rules=source)
        source["file"] = "666"   # nor through the dict it was built from
        self.assertEqual("644", copied.rules["file"])
        self.assertEqual(UnitsConfig(), copied)
        self.assertEqual(UnitsConfig(), UnitsConfig(rules=dict(UnitsConfig().rules)))

    def test_validate_config_accepts_the_section(self) -> None:
        self.assertEqual([], validate_config(_v2() | {"units": {"dir": "/opt/units"}}))

    def test_a_system_or_ambiguous_dir_is_refused(self) -> None:
        # Root acts on units.dir (clixz-apply): a system tree there would hand it to a plan.
        for directory in ("/", "/etc", "/usr/local/x", "/var/lib/x", "/opt/my units", "/opt/../etc",
                          "/opt/units/", "/opt//units", "/opt/un\tits", "/opt/un\x7fits", "/tmp/units",
                          "/home/opxyz/units", "/srv/docker", "/srv/docker/units", "/srv",
                          "/var/lib/clixz/units", "//etc", "//var/lib/x", "//", "///etc"):
            with self.subTest(directory=directory):
                with self.assertRaises(ValueError):
                    parse_config(_v2() | {"units": {"dir": directory}})
                issues = validate_config(_v2() | {"units": {"dir": directory}})
                self.assertTrue(any("units.dir" in i for i in issues), issues)

    def test_root_or_state_dir_under_units_dir_is_refused(self) -> None:
        raw = _v2() | {"root_dir": "/opt/units/docker", "units": {"dir": "/opt/units"}}
        with self.assertRaises(ValueError):
            parse_config(raw)
        self.assertTrue(any("units.dir" in i for i in validate_config(raw)))
        raw = _v2() | {"state": {"dir": "/opt/units/state"}, "units": {"dir": "/opt/units"}}
        with mock.patch.dict(os.environ, {"CLIXZ_STATE_DIR": ""}):
            with self.assertRaises(ValueError):
                parse_config(raw)
        self.assertTrue(any("units.dir" in i for i in validate_config(raw)))

    def test_overlap_check_reads_root_dir_with_a_double_slash(self) -> None:
        # normpath keeps two leading slashes: //srv/docker is /srv/docker on Linux.
        raw = _v2() | {"root_dir": "//opt/units/docker", "units": {"dir": "/opt/units"}}
        with self.assertRaises(ValueError):
            parse_config(raw)
        self.assertTrue(any("units.dir" in i for i in validate_config(raw)))

    def test_opt_units_and_neighbours_are_accepted(self) -> None:
        for directory in ("/opt/units", "/opt/unitsx", "/srv/units", "/etcetera/units"):
            with self.subTest(directory=directory):
                units = parse_config(_v2() | {"units": {"dir": directory}}).units
                self.assertEqual(Path(directory), units.dir)
                self.assertEqual([], validate_config(_v2() | {"units": {"dir": directory}}))

    def test_owner_and_mode_must_match_whole(self) -> None:
        for section in ({"owner": "root:root\n"}, {"rules": {"file": "644\n"}}):
            with self.subTest(section=section):
                with self.assertRaises(ValueError):
                    parse_config(_v2() | {"units": section})

    def test_validate_config_reports_units_issue(self) -> None:
        issues = validate_config(_v2() | {"units": {"dir": "opt/units", "rules": {"file": "666"},
                                                    "colour": 1}})
        self.assertTrue(any("units.dir" in i for i in issues), issues)
        self.assertTrue(any("units.rules.file" in i for i in issues), issues)
        self.assertTrue(any("units.colour" in i for i in issues), issues)
        self.assertTrue(validate_config(_v2() | {"units": "yes"}))


class MigrateTests(unittest.TestCase):
    def test_carries_identity_forward(self) -> None:
        out = migrate_raw(_v1())
        self.assertEqual("/srv/docker", out["root_dir"])
        self.assertIn("apps", out["categories"])
        self.assertEqual("/srv/docker/apps/api/data/manifest.json", out["api"]["manifest"])

    def test_drops_acl_sections_entirely(self) -> None:
        out = migrate_raw(_v1())
        self.assertNotIn("settings", out)
        self.assertNotIn("dev", out)
        self.assertNotIn("repos", out)

    def test_env_owner_is_forced_regardless_of_the_old_value(self) -> None:
        raw = _v1()
        raw["rules"]["env_file"]["owner"] = "svc_apps:svc_apps"
        self.assertEqual("root:root", migrate_raw(raw)["rules"]["env"]["owner"])

    def test_result_validates_cleanly(self) -> None:
        self.assertEqual([], validate_config(migrate_raw(_v1())))
