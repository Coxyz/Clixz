"""Typed configuration loader for clixz.

Three rules, no ACLs
--------------------
v1 carried seven per-path rules and a POSIX ACL engine. The audit of 2026-08-29
retired both:

- the ``komodo`` ACL let Komodo Periphery read the compose files. The audit
  called it decorative because Periphery runs as uid 0; it missed that it also
  drops every capability, and root without CAP_DAC_OVERRIDE obeys file modes.
  The ACL stays retired, and Periphery's compose carries ``cap_add:
  [DAC_OVERRIDE]`` instead — nothing the Docker socket had not already given;
- the ``dev`` ACL served code-server, which is not deployed;
- the ``docker:r`` ACL on ``.env`` had no reader either: the Docker daemon reads
  env files as root.

What is left is three rules over two axes — is it a directory, a file, or a
secret — which is the whole of what the audit found worth enforcing.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from importlib.resources import files
from pathlib import Path
from types import MappingProxyType

import yaml

from .repo import MODE_RE
from .rules import Policy, load_policy

# Where the config lives when nothing says otherwise, and therefore where the
# files clixz generates next to it (manifest, NPM snapshot) go by default.
DEFAULT_CONFIG_DIR = Path("/etc/clixz")

CONFIG_LOCATIONS: tuple[Path, ...] = (
    DEFAULT_CONFIG_DIR / "config.yaml",
    Path.home() / ".config" / "clixz" / "config.yaml",
)


def env(name: str, default: str = "") -> str:
    """Read a ``CLIXZ_``-prefixed environment variable."""
    return os.environ.get(f"CLIXZ_{name}", default)


@dataclass(frozen=True)
class CategoryConfig:
    user: str
    group: str

    @property
    def owner(self) -> str:
        return f"{self.user}:{self.group}"


@dataclass(frozen=True)
class RuleConfig:
    """Owner and mode expected on a path.

    ``owner`` overrides the category account (used by ``env``, which is
    ``root:root`` so a container running as the category user cannot read it).
    """

    mode: str
    owner: str | None = None


@dataclass(frozen=True)
class NpmConfig:
    """Where to find the Nginx Proxy Manager database, for ``clixz exposed``.

    Reading it needs root, and clixz degrades to a warning when it cannot. The
    point is not enforcement — it is that the audit found 24 proxy hosts where
    the service descriptors declared 9, and nothing in the system noticed.

    Until 2.3 a timer copied the hosts to a snapshot for the unprivileged
    gateway. Since 2.3 the gateway relays ``exposed`` to ``clixz-apply``, which
    runs as root for that one request and reads the database live.
    """

    database: Path | None = None


@dataclass(frozen=True)
class StateConfig:
    """What clixz keeps between runs: the plans the AI prepared, and the todo.

    ``plans/`` is root's alone — nobody else can write a plan, which is what
    makes a plan id worth trusting. ``todo.yaml`` is readable by everyone and
    writable by ``group``, the operators, so that editing it never needs sudo.
    """

    dir: Path = Path("/var/lib/clixz")
    group: str = "docker"

    @property
    def plans_dir(self) -> Path:
        return self.dir / "plans"

    @property
    def todo_file(self) -> Path:
        return self.dir / "todo.yaml"


DEFAULT_KOMODO_CREDENTIALS = DEFAULT_CONFIG_DIR / "komodo.yaml"


@dataclass(frozen=True)
class KomodoConfig:
    """Where a new service's stack gets created, if anywhere.

    Komodo deploys every service from the tree, which Periphery mounts at
    ``run_root``. Without a ``komodo`` section ``credentials`` is None and
    ``clixz new`` leaves Komodo alone, as it always did.
    """

    credentials: Path | None = None
    server: str | None = None
    container: str = "komodo-core"
    port: int = 9120
    run_root: str = "/services"

    @property
    def enabled(self) -> bool:
        return self.credentials is not None


@dataclass(frozen=True)
class DockerConfig:
    """What the MCP may read of the running containers (2.6).

    Everything ``clixz-inspect`` returns is filtered — no environment value,
    no command line — except logs, which can carry anything a service prints.
    So logs are readable only for the services listed in ``logs``
    (``category/service``). The list lives here, in the operator's config,
    and not in ``service.yaml``: a plan from the MCP can rewrite a
    service.yaml, and the AI must not be able to grant itself a service's
    logs, even through an approval given too quickly.
    """

    socket: Path = Path("/run/docker.sock")
    logs: tuple[str, ...] = ()


UNITS_RULE_NAMES = ("dir", "script", "file")
UNITS_KEYS = ("dir", "owner", "rules", "stray_ignore")
# Exactly three octal digits: a fourth would be setuid/setgid/sticky, which a
# unit's files never need.
_UNITS_MODE_RE = re.compile(r"^[0-7]{3}$")


def _default_units_rules() -> dict[str, str]:
    return {"dir": "755", "script": "755", "file": "644"}


@dataclass(frozen=True)
class UnitsConfig:
    """Where the host's systemd units live, and the rights their files must have (2.7).

    ``unit fix`` only ever removes bits (``current & (rule | 0o111)``), so a
    rule that gave write to group or others would make clixz install the very
    hole ``unit-exec-writable`` reports. Such a rule is a config error, and the
    check lives in ``_units_issues`` so that loading and ``clixz check`` agree.
    """

    dir: Path = Path("/opt/units")
    owner: str = "root:root"
    rules: Mapping[str, str] = field(default_factory=_default_units_rules)
    stray_ignore: tuple[str, ...] = ("clixz-*",)

    def __post_init__(self) -> None:
        # Frozen all the way down: a read-only copy, so neither a caller nor the dict it came
        # from can loosen a rule after validation. Equality still compares the contents.
        object.__setattr__(self, "rules", MappingProxyType(dict(self.rules)))

    def mode(self, role: str) -> int:
        """The mode of ``role`` as an int; KeyError for a role that is not a rule."""
        return int(self.rules[role], 8)


# clixz-apply runs as root and chowns/chmods whatever lies under units.dir, on
# a plan the MCP can ask for. A units.dir equal to or under one of these trees
# would put system files within reach of that plan, so it is a config error.
# "/" itself is refused separately: every path is "under" it.
UNITS_DIR_FORBIDDEN: tuple[str, ...] = (
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/root",
    "/var", "/proc", "/sys", "/dev", "/run", "/tmp", "/home",
)
_UNSAFE_CHAR_RE = re.compile(r"[\s\x00-\x1f\x7f]")


def _within(path: str, top: str) -> bool:
    return path == top or path.startswith(top.rstrip("/") + "/")


def units_dir_issue(directory: object, root_dir: object = None, state_dir: object = None) -> str | None:
    """Why ``directory`` cannot be ``units.dir`` (None = acceptable).

    One predicate for the config (loading and ``clixz check``) and for the
    executor of unit fixes, which re-checks it before acting. ``root_dir`` and
    ``state_dir`` must not overlap it either way: the plans and the service tree
    are not unit files, and a unit fix must never reach them.
    """
    if not isinstance(directory, str) or not directory.startswith("/"):
        return f"units.dir must be an absolute path, not {directory!r}"
    # normpath keeps exactly two leading slashes (POSIX leaves "//" to the
    # implementation), so "//etc" would pass the normpath test; Linux reads it as /etc.
    if directory.startswith("//"):
        return f"units.dir must start with a single /, not {directory!r}"
    if os.path.normpath(directory) != directory or _UNSAFE_CHAR_RE.search(directory):
        return f"units.dir must be a normalised path without spaces or control characters, not {directory!r}"
    if directory == "/":
        return "units.dir cannot be /"
    for top in UNITS_DIR_FORBIDDEN:
        if _within(directory, top):
            return f"units.dir {directory} is a system directory or lies under {top}"
    for name, other in (("root_dir", root_dir), ("state.dir", state_dir)):
        if other is None:
            continue
        # The same reading as Linux: any run of leading slashes is one "/".
        other = os.path.normpath("/" + str(other).lstrip("/")) if str(other).startswith("/") \
            else os.path.normpath(str(other))
        if _within(directory, other) or _within(other, directory):
            return f"units.dir {directory} overlaps {name} {other}"
    return None


def _units_issues(raw: object, root_dir: object = None, state_dir: object = None) -> list[str]:
    """Every problem of a ``units`` section (empty = OK). Shared by parsing and validation."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        return ["'units' must be a mapping"]
    issues: list[str] = []
    for key in raw:
        if key not in UNITS_KEYS:
            issues.append(f"unknown key units.{key} (known: {', '.join(UNITS_KEYS)})")
    directory = raw.get("dir")
    problem = units_dir_issue(str(UnitsConfig.dir) if directory is None else directory,
                              root_dir, state_dir)
    if problem:
        issues.append(problem)
    owner = raw.get("owner")
    if owner is not None and (not isinstance(owner, str) or not _OWNER_RE.fullmatch(owner)):
        issues.append(f"units.owner must be 'user:group', not {owner!r}")
    rules = raw.get("rules")
    if rules is not None and not isinstance(rules, dict):
        issues.append("units.rules must be a mapping")
    elif isinstance(rules, dict):
        for name, mode in rules.items():
            if name not in UNITS_RULE_NAMES:
                issues.append(f"unknown rule units.rules.{name} (known: {', '.join(UNITS_RULE_NAMES)})")
            elif not isinstance(mode, str) or not _UNITS_MODE_RE.fullmatch(mode):
                issues.append(f"units.rules.{name} must be three octal digits as a string "
                              f"(setuid/setgid/sticky are refused), not {mode!r}")
            elif int(mode, 8) & 0o022:
                issues.append(f"units.rules.{name} = {mode} gives write to the group or others")
    ignore = raw.get("stray_ignore")
    if ignore is not None and (not isinstance(ignore, list) or not all(isinstance(p, str) for p in ignore)):
        issues.append("units.stray_ignore must be a list of glob patterns")
    return issues


def _parse_units(raw: object, root_dir: object = None, state_dir: object = None) -> UnitsConfig:
    issues = _units_issues(raw, root_dir, state_dir)
    if issues:
        raise ValueError(issues[0])
    if not isinstance(raw, dict):
        return UnitsConfig()
    default = UnitsConfig()
    return UnitsConfig(
        dir=Path(raw["dir"]) if raw.get("dir") else default.dir,
        owner=raw["owner"] if raw.get("owner") else default.owner,
        rules=_default_units_rules() | (raw.get("rules") or {}),
        stray_ignore=tuple(raw["stray_ignore"]) if raw.get("stray_ignore") is not None
        else default.stray_ignore,
    )


# Every rule, with its built-in default. A config may override any of them; one
# that omits a rule still works, which keeps `clixz check` usable on a host
# whose /etc/clixz/config.yaml has not been updated yet.
DEFAULT_RULES: dict[str, RuleConfig] = {
    # category/, service/, config/, data/ — the whole directory skeleton.
    "dir": RuleConfig(mode="750"),
    # compose.yaml, service.yaml, and anything else at the service root.
    "file": RuleConfig(mode="640"),
    # .env — secrets. root:root 600: the Docker daemon reads it as root, and no
    # other account has a reason to. This is the one control the audit found
    # still standing against an attacker already on the machine.
    "env": RuleConfig(mode="600", owner="root:root"),
}

RULE_NAMES = tuple(DEFAULT_RULES)


@dataclass(frozen=True)
class Config:
    root_dir: Path
    categories: dict[str, CategoryConfig]
    rules: dict[str, RuleConfig] = field(default_factory=lambda: dict(DEFAULT_RULES))
    exclude: list[str] = field(default_factory=list)
    manifest_path: Path | None = None
    images_dir: Path = Path("/opt/images")
    repos_dir: Path = Path("/opt/repos")
    # "user:group" and a chmod spec for the checkouts; None leaves them alone.
    repos_owner: str | None = None
    repos_mode: str | None = None
    npm: NpmConfig = field(default_factory=NpmConfig)
    state: StateConfig = field(default_factory=StateConfig)
    komodo: KomodoConfig = field(default_factory=KomodoConfig)
    docker: DockerConfig = field(default_factory=DockerConfig)
    units: UnitsConfig = field(default_factory=UnitsConfig)
    # The directory config.yaml was read from; None for the bundled default.
    config_dir: Path | None = None
    # lint.yaml and ignore.yaml, read from config_dir.
    policy: Policy = field(default_factory=Policy)

    def category(self, name: str) -> CategoryConfig:
        if name not in self.categories:
            raise KeyError(
                f"Unknown category '{name}'. "
                f"Authorized: {', '.join(sorted(self.categories))}"
            )
        return self.categories[name]

    def rule(self, name: str) -> RuleConfig:
        return self.rules.get(name) or DEFAULT_RULES[name]

    @property
    def resolved_manifest_path(self) -> Path:
        # Next to the config, not inside a service: the manifest describes the
        # whole tree, and whichever container serves it mounts it from here.
        if self.manifest_path is not None:
            return self.manifest_path
        return (self.config_dir or DEFAULT_CONFIG_DIR) / "manifest.json"


# ─── loading ─────────────────────────────────────────────────────────────────

def _load_yaml(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top-level YAML must be a mapping")
    return data


def _bundled_default() -> dict:
    resource = files("clixz").joinpath("default_config.yaml")
    return yaml.safe_load(resource.read_text(encoding="utf-8"))


def find_config_path(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        if not explicit.is_file():
            raise FileNotFoundError(f"Config not found: {explicit}")
        return explicit
    for candidate in CONFIG_LOCATIONS:
        if candidate.is_file():
            return candidate
    return None


def parse_config(raw: dict) -> Config:
    try:
        categories = {
            str(name): CategoryConfig(user=str(c["user"]), group=str(c["group"]))
            for name, c in raw["categories"].items()
        }
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"Invalid 'categories' section: {exc}") from exc

    rules = dict(DEFAULT_RULES)
    for name, r in (raw.get("rules") or {}).items():
        if name not in DEFAULT_RULES:
            continue  # reported by validate_config, not fatal here
        if not isinstance(r, dict) or "mode" not in r:
            raise ValueError(f"rules.{name} must be a mapping with a 'mode'")
        rules[str(name)] = RuleConfig(mode=str(r["mode"]), owner=r.get("owner"))

    exclude_raw = raw.get("exclude") or []
    if not isinstance(exclude_raw, list):
        raise ValueError("exclude must be a list of glob patterns")

    api = raw.get("api")
    manifest_path = (
        Path(str(api["manifest"]))
        if isinstance(api, dict) and api.get("manifest")
        else None
    )

    images = raw.get("images")
    images_dir = (
        Path(str(images["dir"]))
        if isinstance(images, dict) and images.get("dir")
        else Path("/opt/images")
    )

    repos = raw.get("repos")
    repos_dir = (
        Path(str(repos["dir"]))
        if isinstance(repos, dict) and repos.get("dir")
        else Path("/opt/repos")
    )
    repos_owner = repos_mode = None
    if isinstance(repos, dict):
        repos_owner = str(repos["owner"]) if repos.get("owner") else None
        repos_mode = str(repos["mode"]) if repos.get("mode") else None

    root_dir = Path(str(raw["root_dir"]))
    npm_raw = raw.get("npm")
    # Without an `npm` section the database is looked for where this layout
    # puts it; `npm: {database: null}` is how a host without NPM says so.
    npm = NpmConfig(database=root_dir / "network" / "npm" / "data" / "app" / "database.sqlite")
    if isinstance(npm_raw, dict):
        npm = NpmConfig(
            database=Path(str(npm_raw["database"])) if npm_raw.get("database") else None,
        )

    state = _parse_state(raw.get("state"))
    return Config(
        root_dir=root_dir,
        categories=categories,
        rules=rules,
        exclude=[str(p) for p in exclude_raw],
        manifest_path=manifest_path,
        images_dir=images_dir,
        repos_dir=repos_dir,
        repos_owner=repos_owner,
        repos_mode=repos_mode,
        npm=npm,
        state=state,
        komodo=_parse_komodo(raw.get("komodo")),
        docker=_parse_docker(raw.get("docker")),
        units=_parse_units(raw.get("units"), root_dir, state.dir),
    )


def _parse_state(raw: object) -> StateConfig:
    state = StateConfig()
    if isinstance(raw, dict):
        state = StateConfig(
            dir=Path(str(raw["dir"])) if raw.get("dir") else state.dir,
            group=str(raw["group"]) if raw.get("group") else state.group,
        )
    # The environment wins: it is how tests and a development checkout point
    # clixz at a scratch directory without touching the host's config.
    override = env("STATE_DIR")
    if override:
        state = replace(state, dir=Path(override))
    return state


def _parse_komodo(raw: object) -> KomodoConfig:
    if not isinstance(raw, dict):
        return KomodoConfig()
    default = KomodoConfig()
    try:
        port = int(raw.get("port") or default.port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"komodo.port must be a number: {exc}") from exc
    return KomodoConfig(
        credentials=Path(str(raw.get("credentials") or DEFAULT_KOMODO_CREDENTIALS)),
        server=str(raw["server"]) if raw.get("server") else None,
        container=str(raw.get("container") or default.container),
        port=port,
        run_root=str(raw.get("run_root") or default.run_root).rstrip("/") or "/",
    )


_LOGS_ENTRY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$")


def _parse_docker(raw: object) -> DockerConfig:
    if not isinstance(raw, dict):
        return DockerConfig()
    logs = raw.get("logs") or []
    if not isinstance(logs, list):
        raise ValueError("docker.logs must be a list of category/service")
    # A malformed entry grants nothing: validate_config reports it.
    entries = tuple(str(e) for e in logs if isinstance(e, str) and _LOGS_ENTRY_RE.fullmatch(e))
    return DockerConfig(
        socket=Path(str(raw["socket"])) if raw.get("socket") else DockerConfig.socket,
        logs=entries,
    )


def load_config(explicit: Path | None = None) -> tuple[Config, Path | None]:
    """Load the config. ``source`` is None when the bundled default is used."""
    source = find_config_path(explicit)
    raw = _load_yaml(source) if source is not None else _bundled_default()
    config = parse_config(raw)
    if source is not None:
        config = replace(config, config_dir=source.parent, policy=load_policy(source.parent))
    return config, source


def load_raw_config(source: Path | None) -> dict:
    return _load_yaml(source) if source is not None else _bundled_default()


# ─── structural validation (for `clixz check`) ───────────────────────────────

KNOWN_TOP_LEVEL = {"root_dir", "categories", "rules", "exclude", "api", "images",
                   "repos", "npm", "state", "komodo", "docker", "units"}

# Sections v1 understood and v2 does not. Naming them explicitly turns "unknown
# key" — which reads like a typo — into an actionable migration message.
RETIRED_KEYS = {
    "settings": "ACL principals are gone: v2 uses owner/mode only.",
    "dev": "`clixz dev` is gone: code-server is not deployed.",
}

# `komodo` came back in 2.3 with another meaning: where to create a new
# service's stack. A key outside this set is most likely v1's ACL principal.
KOMODO_KEYS = ("credentials", "server", "container", "port", "run_root")
DOCKER_KEYS = ("socket", "logs")

# `repos` came back in 2.2 with a single key; 2.4 brought owner and mode back,
# for Komodo, which pulls as root. v1's ACL and `recursive` stay retired.
REPOS_KEYS = ("dir", "owner", "mode")
RETIRED_REPOS_KEYS = ("acl", "recursive")
_OWNER_RE = re.compile(r"^[a-z_][a-z0-9_.-]*:[a-z_][a-z0-9_.-]*$", re.IGNORECASE)

RETIRED_RULES = {
    "category_dir": "dir", "service_dir": "dir", "config_dir": "dir", "data_dir": "dir",
    "compose_file": "file", "service_file": "file", "spec_file": "file",
    "env_file": "env",
}


def validate_config(raw: dict) -> list[str]:
    """Return every structural problem found (empty list = OK).

    Deliberately exhaustive rather than fail-fast: a config with three mistakes
    should surface three messages, not force three round trips.
    """
    if not isinstance(raw, dict):
        return ["top-level YAML must be a mapping"]

    issues: list[str] = []

    if not str(raw.get("root_dir", "")).strip():
        issues.append("missing or empty 'root_dir'")

    categories = raw.get("categories")
    if not isinstance(categories, dict) or not categories:
        issues.append("'categories' must be a non-empty mapping")
    else:
        for name, c in categories.items():
            if not isinstance(c, dict) or not c.get("user") or not c.get("group"):
                issues.append(f"categories.{name} must define 'user' and 'group'")

    rules = raw.get("rules")
    if rules is not None and not isinstance(rules, dict):
        issues.append("'rules' must be a mapping")
    elif isinstance(rules, dict):
        for name, r in rules.items():
            if name in RETIRED_RULES:
                issues.append(
                    f"rules.{name} was retired in v2 — use rules.{RETIRED_RULES[name]}"
                )
                continue
            if name not in DEFAULT_RULES:
                issues.append(
                    f"unknown rule '{name}' (known: {', '.join(RULE_NAMES)})"
                )
            elif not isinstance(r, dict) or "mode" not in r:
                issues.append(f"rules.{name} is missing 'mode'")

    if raw.get("exclude") is not None and not isinstance(raw["exclude"], list):
        issues.append("'exclude' must be a list of glob patterns")

    npm = raw.get("npm")
    if npm is not None and not isinstance(npm, dict):
        issues.append("'npm' must be a mapping with a 'database' path")
    elif isinstance(npm, dict) and "snapshot" in npm:
        issues.append("npm.snapshot was retired in 2.3 — `exposed` reads the database live, "
                      "through clixz-apply; remove the key")

    docker = raw.get("docker")
    if docker is not None and not isinstance(docker, dict):
        issues.append("'docker' must be a mapping")
    elif isinstance(docker, dict):
        for key in docker:
            if key not in DOCKER_KEYS:
                issues.append(f"unknown key docker.{key} (known: {', '.join(DOCKER_KEYS)})")
        logs = docker.get("logs")
        if logs is not None and not isinstance(logs, list):
            issues.append("docker.logs must be a list of category/service")
        elif isinstance(logs, list):
            known = categories if isinstance(categories, dict) else {}
            for entry in logs:
                if not isinstance(entry, str) or not _LOGS_ENTRY_RE.fullmatch(entry):
                    issues.append(f"docker.logs: {entry!r} is not category/service (ignored)")
                elif entry.split("/", 1)[0] not in known:
                    issues.append(f"docker.logs: {entry!r} names an unknown category")

    state = raw.get("state")
    state_dir = state.get("dir") if isinstance(state, dict) and state.get("dir") else StateConfig.dir
    root_dir = str(raw["root_dir"]) if str(raw.get("root_dir", "")).strip() else None
    issues.extend(_units_issues(raw.get("units"), root_dir, state_dir))

    for section in ("state", "komodo"):
        if raw.get(section) is not None and not isinstance(raw[section], dict):
            issues.append(f"'{section}' must be a mapping")
    if isinstance(raw.get("komodo"), dict):
        for key in raw["komodo"]:
            if key not in KOMODO_KEYS:
                issues.append(
                    f"unknown key komodo.{key} (known: {', '.join(KOMODO_KEYS)}) — v1's Komodo "
                    "ACL principal is gone: give Komodo Periphery cap_add DAC_OVERRIDE instead"
                )

    repos = raw.get("repos")
    if repos is not None and not isinstance(repos, dict):
        issues.append("'repos' must be a mapping with a 'dir' path")
    elif isinstance(repos, dict):
        for key in repos:
            if key in RETIRED_REPOS_KEYS:
                issues.append(f"repos.{key} was retired in v2 — no ACL on /opt/repos, "
                              "only 'dir', 'owner' and 'mode' are read")
            elif key not in REPOS_KEYS:
                issues.append(f"unknown key repos.{key} (known: {', '.join(REPOS_KEYS)})")
        owner = repos.get("owner")
        if owner is not None and not _OWNER_RE.fullmatch(str(owner)):
            issues.append(f"repos.owner must be 'user:group', not {owner!r}")
        if repos.get("mode") is not None and not MODE_RE.fullmatch(str(repos["mode"])):
            issues.append(f"repos.mode must be octal or a chmod symbolic spec "
                          f"(u+rwX,g+rwX), not {repos['mode']!r}")

    for key in raw:
        if key in RETIRED_KEYS:
            issues.append(f"'{key}' was retired in v2 — {RETIRED_KEYS[key]}")
        elif key not in KNOWN_TOP_LEVEL:
            issues.append(f"unknown top-level key '{key}'")

    return issues


def migrate_raw(raw: dict) -> dict:
    """Best-effort translation of a v1 config into the v2 shape.

    Only the parts that carry information forward: root_dir, categories,
    exclude, api.manifest, images.dir. The ACL sections are dropped rather than
    translated — they have no v2 equivalent, which is the point.
    """
    out: dict = {"root_dir": raw.get("root_dir", "/srv/docker")}
    if isinstance(raw.get("categories"), dict):
        out["categories"] = {
            str(n): {"user": c.get("user"), "group": c.get("group")}
            for n, c in raw["categories"].items()
            if isinstance(c, dict)
        }
    if raw.get("exclude"):
        out["exclude"] = list(raw["exclude"])

    old = raw.get("rules") or {}
    rules: dict[str, dict] = {}
    for v1_name, v2_name in (("service_dir", "dir"), ("compose_file", "file"),
                             ("env_file", "env")):
        r = old.get(v1_name)
        if isinstance(r, dict) and r.get("mode") and v2_name not in rules:
            rules[v2_name] = {"mode": str(r["mode"])}
    # The env rule keeps its owner override whatever the old config said: the
    # whole point of root:root is that it does not follow the category.
    rules.setdefault("env", {"mode": "600"})["owner"] = "root:root"
    out["rules"] = rules

    if isinstance(raw.get("api"), dict) and raw["api"].get("manifest"):
        out["api"] = {"manifest": raw["api"]["manifest"]}
    if isinstance(raw.get("images"), dict) and raw["images"].get("dir"):
        out["images"] = {"dir": raw["images"]["dir"]}
    return out
