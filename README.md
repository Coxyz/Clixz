# clixz

CLI to inventory, check and create the Docker services under `/srv/docker`.

It is a tool **for the operator**: see what is deployed, verify it still matches
the rules, scaffold a new service, keep its metadata. It is not a compose
generator and not a security engine.

## What changed in 2.0

v1 tried to make bad configurations *inexpressible*: `compose.yaml` was rendered
from a closed typed structure (`spec.json`), and anything the structure could
not describe simply could not be deployed. The reasoning was sound and the
outcome was not — a closed model meets a service that needs a published port, a
USB device or host networking, and it reopens. The repository showed it: an
`Exceptions` dataclass with ten fields, then an `/etc/clixz/elevated.yaml`
allowlist, both added to widen a model that had been narrowed deliberately.

An audit of the running infrastructure on 2026-08-29 settled it. Roughly 70 % of
the system's effort went into filesystem permissions, while ~90 % of the real
risk sat in three privileged containers and in what the reverse proxy published
to the internet — including the MCP server itself, which nothing in clixz could
see because the exposure lived in a database and every check looked at files.

So 2.0 moves the effort:

| v1 | v2 |
|---|---|
| `spec.json` → generated `compose.yaml`, "do not hand-edit" | `compose.yaml` is the source of truth; `clixz new` writes a hardened template you edit |
| Reject what the model cannot express | `clixz check` lints and **warns**; it never rewrites |
| Seven path rules + a POSIX ACL engine | Three rules, no ACLs at all |
| `clixz-runnerd` + `clixz-admind` (root, CAP_DAC_OVERRIDE) | one unprivileged `clixz-mcpd` that cannot write |
| Nothing looked at the reverse proxy | `clixz exposed` cross-checks it |
| 6 126 lines | ~2 900 lines at 2.0 (~4 100 at 2.2, with rules, repos and categories) |

`docs/REFONTE.md` records the reasoning and the decisions. The host-side actions
the audit produced are in `clixz todo`.

## What changed in 2.3

2.0 made the MCP side read-only: the model proposed a plan, the operator typed
the command. 2.3 lets a plan prepared through the MCP server be **applied**
there, once the operator approves the `plan_apply` call in the Claude client —
without bringing back a long-running root daemon:

| 2.2 | 2.3 |
|---|---|
| Mutations planned, then typed by hand | Service plans (`new`, `edit`, `fix`, `rm`) stored by root and applied on approval |
| `clixz new` writes a template | `clixz new`/`edit` also take your compose and service.yaml, and refuse an unaccepted lint error |
| A timer copied the proxy database every 15 min | `exposed` reads it at the moment of the question |
| Units copied by hand from `deploy/` | `clixz daemon install` writes the units the package ships |
| — | `clixz todo`: what is left to do, shared with the AI |
| — | A new service's stack is created in Komodo (not deployed) |

The design is in `docs/specs/2026-10-06-clixz-2.3.md`.

## Install

Published on PyPI as [`clixz`](https://pypi.org/project/clixz/). Write commands
need root (`chown`/`chmod`), so install it system-wide:

```bash
sudo sh -c 'umask 022 && pipx install --global clixz'
sudo clixz daemon install   # the MCP gateway and the root applier (optional)
sudo clixz upgrade          # every later upgrade
```

The `umask` matters on a hardened host: with `UMASK 027` in `/etc/login.defs`,
pipx and uv create an environment only root can read, and `clixz` then fails
with "permission denied" for everyone else — including `clixz-mcpd`.
`clixz upgrade` sets it for you and calls the installer that put clixz there
(pipx or uv), so there is nothing to remember after the first install. It asks
PyPI for the latest release and installs it with caching off — a release minutes
old is otherwise not seen — then runs `clixz daemon install` from the new
version. `clixz-mcpd` also restarts by itself within 30 s of any upgrade, by
whatever route.

Write commands re-exec themselves through `sudo` automatically — set
`CLIXZ_NO_SUDO=1` to opt out (containers, CI, and `clixz-mcpd`, which must never
gain privilege).

Optional shell completion for your user: `clixz --install-completion`.

## Commands

```bash
# read
clixz ls [-C apps]              # services with image and published ports
clixz ls --archived
clixz show apps/atuin           # permissions, compose lint, paths, one screen
clixz check [service]           # audit + lint. exit 1 on a permission error
clixz exposed                   # what NPM publishes vs what service.yaml declares (sudo)
clixz rules                     # the compose rules in effect, and what is ignored
clixz unit ls|show|status|check [name]   # host units under /opt/units (2.7)
clixz unit logs <name> [--tail N] [--since M]   # only if unit.yaml says logs: true (sudo)

# write  (each accepts --plan: prints what it would do, writes nothing)
clixz new apps/myapp [--compose F] [--service-file F]   # tree + compose + .env + service.yaml
clixz edit apps/myapp --compose F                       # the old file goes to .archive/
clixz fix [service]             # repair ownership and modes
clixz unit fix [name]           # same for host units: owner, mode, ACL only
clixz rm apps/myapp             # archive under .archive/  (--force deletes, TTY only)
clixz category add media        # system account + directory + config entry
clixz plan ls|show|apply|drop   # plans prepared through the MCP server

# to do — the same list the AI reads and writes
clixz todo ls [--all]           # todo and doing, by default
clixz todo add "title" -d "description"
clixz todo start|done|archive|rm <id>
clixz todo edit <id>            # $EDITOR, or --title / -d / --state

# housekeeping
clixz meta [service] [--scaffold]
clixz manifest [--dry-run]
clixz image add|rm|ls <name>    # build contexts under /opt/images
clixz repo add|rm|ls <name>     # git checkouts under /opt/repos (add --url clones)
clixz repo fix [name] [--plan]  # give the checkouts back to repos.owner
clixz repo hook                 # the On Pull command for Komodo Repos
clixz category ls
clixz rules --edit | --edit-ignore
clixz config [--migrate] [--edit]
clixz mcp                       # what the MCP gateway runs, relays, and never does
clixz daemon install|status|restart
clixz upgrade [--plan]          # latest release, no cache, then its units
```

Every command takes `--json` for machine-readable output. That is what
`clixz-mcpd` consumes.

## Layout

```
/srv/docker/<category>/<service>/
├── compose.yaml     640   source of truth — edit it
├── .env             600   root:root, secrets
├── service.yaml     640   dashboard/MCP metadata
├── config/          750   inputs, mounted :ro
└── data/            750   state, written by the container
```

Contents of `config/` and `data/` are never audited and never touched. A
recursive chown across a running container's state directory is a good way to
break it, and clixz has no opinion about what a service stores.

## Configuration

Read from `--config FILE`, then `/etc/clixz/config.yaml`, then
`~/.config/clixz/config.yaml`, then the bundled defaults.

```yaml
root_dir: /srv/docker
categories:
  apps: { user: svc_apps, group: svc_apps }
rules:
  dir:  { mode: "750" }                        # category/, service/, config/, data/
  file: { mode: "640" }                        # compose.yaml, service.yaml
  env:  { mode: "600", owner: "root:root" }    # .env
images: { dir: /opt/images }
repos:  { dir: /opt/repos, owner: "opxyz:opxyz", mode: "u+rwX,g+rwX,o-w" }
npm:
  database: /srv/docker/network/npm/data/app/database.sqlite
```

`manifest.json` is generated next to the config rather than inside a service,
because it describes the whole tree; the container that serves it mounts it
read-only from there. `clixz manifest` writes it, and so does every applied plan
that touches a `service.yaml`.

clixz's own state — the stored plans and the todo — lives in `/var/lib/clixz`
(`state: {dir, group}`): `plans/` is root's alone, `todo.yaml` is readable by
everyone and writable by the `group` (default `docker`, the operators).

### Repos owned by the development account

Komodo Periphery runs as root, so every file a Komodo pull or rebase rewrites
in `/opt/repos` comes back root-owned. With `repos.owner` set, `clixz repo ls`
shows the checkouts that drifted and `clixz repo fix` gives them back (and
`clixz repo add` hands a new one over at once). To stop the drift at the
source, `clixz repo hook` prints the command to put in each Komodo Repo's
*On Clone* and *On Pull*, with numeric ids since the names do not exist in the
container:

```
chmod -R u+rwX,g+rwX,o-w . && chown -R -h 997:1006 .
```

Periphery's compose then needs the capabilities to do it, and git there must
accept a checkout it does not own — otherwise every pull after the first fails
with "detected dubious ownership". A system gitconfig does it; environment
variables are not enough, since nothing says Komodo hands them to git:

```yaml
cap_add: [DAC_OVERRIDE, CHOWN, FOWNER]   # FOWNER only with repos.mode
volumes:
  - ./config/gitconfig:/etc/gitconfig:ro # [safe] directory = *
```

### Compose rules and accepted exceptions

What `clixz check` says about a compose file is not hard-coded. Two optional
files sit next to `config.yaml`, and `clixz rules` prints what is in effect:

```yaml
# /etc/clixz/lint.yaml — the level of each rule, for every service
rules:
  image-latest: error        # error | warn | info | off
  no-healthcheck: off
mounts:
  critical: [/var/run/docker.sock, /root]    # replaces the built-in list
```

```yaml
# /etc/clixz/ignore.yaml — findings looked at and accepted, per service
ignore:
  - service: automation/esphome          # globs work: "apps/*", "*"
    rules: [privileged, network-host]
    reason: "flashes boards over USB and discovers them by mDNS"
```

`clixz rules --edit` and `clixz rules --edit-ignore` create them from a commented
template. An ignored finding disappears from `clixz check` (still counted, and
listed with its reason by `--verbose`) and `clixz fix` leaves it alone. Permission
findings (`missing-dir`, `missing-file`, `owner`, `mode`, `acl`) can be ignored
the same way; their severity is not configurable. An entry without a `reason` is
reported and not applied.

`clixz config --migrate` prints a v2 translation of a v1 file. It carries the
identity forward (root_dir, categories, exclude, manifest, images) and **drops**
the ACL sections rather than translating them — they have no v2 equivalent, and
that is the point.

### Why the per-category accounts stay, and the ACLs do not

The `svc_*` accounts are real isolation: the audit verified that a compromised
non-root container in one category cannot read another's data. That holds for
9 of 17 containers — the rest run as root and bypass it by construction, but the
9 are worth the two lines of config.

The ACLs were not. The `dev` principal served code-server, which is not
deployed. The `docker:r` entry on `.env` had no reader — the Docker daemon reads
env files as root. All of them are gone, and with them `setfacl`, the ACL mask,
and the whole class of "the mode you see is not the mode that applies" confusion.

The `komodo` principal is the one the audit got wrong. It reasoned that Komodo
Periphery runs as uid 0 with the Docker socket and therefore reads everything.
It does run as uid 0 — with `cap_drop: ALL`, and root without `CAP_DAC_OVERRIDE`
is subject to file modes like anyone else: the ACL was the only thing letting it
read a compose file, and removing it locked Komodo out of every stack. The fix
is not to bring the ACL back but to say what is true in the one place it
belongs, Periphery's own compose:

```yaml
    cap_add: [DAC_OVERRIDE]
    cap_drop: [ALL]
```

That grants nothing the Docker socket had not already granted. Komodo Core is in
the same position for its own `/config`. **If you deploy with Komodo, add the
capability to both before running `clixz fix` on a tree that still carries v1
ACLs** — a container keeps working until its next restart, so the breakage shows
up later and looks unrelated.

`clixz check` still *detects* leftover ACL entries from v1 and `clixz fix`
clears them with `setfacl -b`.

## Host units

Home-grown host jobs (outside Docker) live in `/opt/units`, one folder per unit
with a `unit.yaml` descriptor (name, kind `timer|daemon|oneshot`, `units:` — the
systemd files it ships — and optional `logs`). The unit files are symlinked from
`/etc/systemd/system`. That code runs as root, so a script another account can
modify is root for that account: clixz audits it.

```yaml
# /etc/clixz/config.yaml
units:
  dir: /opt/units
  owner: "root:root"                                 # must resolve on the host
  rules: {dir: "755", script: "755", file: "644"}    # script = target of an Exec* line
  stray_ignore: [clixz-*]                            # globs, never reported as stray
```

- **Read** (`ls`, `show`, `status`, `check`, `logs`). Unprivileged, through
  `systemctl show` (closed list of properties, never `Environment`), `dpkg -S`
  and `lstat` — except `logs`, which needs `sudo` from the CLI (`clixz unit
  logs` reads the host journal as root). `show` includes
  `README.md` (64 KiB, control characters removed). `logs` reads the journal of
  the units the descriptor lists, and only if `unit.yaml` says `logs: true` — a
  root-owned file no plan can write, unlike `docker.logs` in `config.yaml`.
  Over MCP the journal goes through `clixz-inspect`, which reads at most 8 MB of
  `journalctl` output, then kills it and marks the answer `truncated`. In `ls`,
  a timer with only a monotonic next elapse gets it as wall-clock time
  (boot time from `/proc/uptime` + the monotonic value); empty when unknown.
- **Fixed** (`sudo clixz unit fix [--plan]`, or the `unit-fix` plan): owner, mode
  and POSIX ACL, nothing else. A fix only **removes** bits
  (`new = current & (rule | 0o111)`): it never adds one, never touches `x`, and
  never writes, creates, moves or deletes a file. The executor opens each path
  without following links (`O_NOFOLLOW`, `O_PATH` + `/proc/self/fd` on Linux),
  refuses hard-linked files, and accepts only `chown <units.owner>`, a
  bit-removing `chmod` (the `x` bits are re-read at the gesture and kept), and
  `setfacl -b` under `units.dir`, run in that order: chown, setfacl, chmod.
  `units.dir` must be a normalised absolute path outside the system trees
  (`/etc`, `/usr`, `/var`, `/tmp`, `/home`…) and must not overlap `root_dir` or
  `state.dir`: the config is refused otherwise, and the executor checks again.
- **Never**: start, stop, restart or enable a unit; edit a script, unit file,
  `unit.yaml` or README; fix `unit-exec-*`, `unit-not-linked` or drop-ins; accept
  an `error` rule, edit `lint.yaml` or `config.yaml` from the MCP.

| Rule | Level | Flags |
|---|---|---|
| `unit-no-descriptor`, `unit-descriptor` | warn | folder without a valid `unit.yaml` |
| `unit-owner`, `unit-mode`, `unit-acl` | error | wrong owner, mode more permissive than the rule, extended ACL (fixable) |
| `unit-symlink` | error | a link inside the folder (never followed) |
| `unit-exec-outside` | error | an Exec* line (or an interpreter's script) outside the folder and the system bin dirs; inline code (`-c`, `-s`); a launcher such as `sudo`, `nsenter`, `xargs` |
| `unit-exec-writable` | error | an Exec* target or one of its parents is modifiable by a non-root account |
| `unit-not-linked`, `unit-not-loaded` | error | not a link to the folder, not loaded |
| `unit-orphan` | error | still running but `LoadState=not-found`: its file or link is gone (usually `systemctl disable` of a linked unit); relink with `systemctl link` |
| `unit-failed` | error | `failed` or `Result` other than `success` |
| `unit-not-enabled`, `unit-dropin`, `unit-secret` | warn | see `clixz unit check` |
| `unit-timer-late` | warn | an active timer that has not fired for 3 periods, or has no next run at all (except `elapsed`: a one-shot timer) |
| `unit-exec-bit` | info | executable that no Exec* line targets |
| `unit-stray` | info | a `/etc/systemd/system` unit or `/usr/local` file that no package owns and that is outside `/opt/units` |

Levels are set in `lint.yaml` like the compose rules. Accepting a finding uses
`unit:` instead of `service:`, and `rules` and `reason` are required:

```yaml
ignore:
  - unit: textfile-collector            # a glob works
    rules: [unit-exec-outside]
    reason: "wraps the collector with nice on purpose"
```

A `unit:` entry only matches the findings of that unit folder: host-wide
findings (the units dir itself, a folder without `unit.yaml`, a stray) are
never matched, so `unit: backup` does not hide `/usr/local/bin/backup`. Strays
are silenced by `units.stray_ignore` in `config.yaml` only.

A "could not audit" finding (unreadable folder, `dpkg` missing, ACLs that
cannot be checked — said once per audit) is never silenced by `ignore.yaml` or
`off`. A path whose name holds control or invisible characters is reported that
way too, with no fix: a fix's path would reach the model raw in a plan. A
`unit-fix` plan over 500 commands is blocked: run `sudo clixz unit fix` on the
host.

systemd changes (`sudo clixz daemon install` renders them): `clixz-apply` gets
`ReadWritePaths=-<units.dir>`, since `chmod` cannot be allowed without write
access — the "content is read-only" guarantee is carried by the executor, not by
systemd; `clixz-inspect` gains the `systemd-journal` group; `clixz-mcpd` is
unchanged. Design and security notes: `docs/specs/2026-12-02-clixz-2.7.md`.

## The MCP gateway

Three processes, one boundary:

- **`clixz-mcpd`** — unprivileged, on a Unix socket mounted into the MCP
  container. Reads run the CLI, here. The unit keeps `ProtectSystem=strict` and
  `ReadOnlyPaths=/srv/docker`: it writes nothing itself.
- **`clixz-apply`** — root, started by systemd **for one request**
  (`clixz-apply.socket`, `Accept=yes`) and gone with it. Only `clixz-mcpd` can
  reach its socket. It computes and stores service plans, applies them, reads
  the proxy database live for `exposed`, and writes the todo. It validates every
  field again, and its sandbox can write the tree, its state directory, the
  manifest and `ignore.yaml` in place (an ignore plan, which never accepts an
  error-level rule) — not the config, not `lint.yaml`, and nothing new in
  `/etc/clixz`.
- **`clixz-inspect`** (2.6) — the running containers, for one request
  (`clixz-inspect.socket`, `Accept=yes`), reachable from `clixz-mcpd` only. A
  dynamic account whose one privilege is the `docker` group: no capability, no
  writable path, no network. It reads dockerd in **GET only** and filters what it
  read: containers, state and health, the security-relevant `HostConfig`, mounts,
  stats, `docker info` — never an environment value, a command line, or a label
  value outside compose's. **Logs** only for the services in the config's
  `docker.logs`, masked (environment values of the container, credentials in
  URLs, `Authorization`, `key=value` secrets, JWTs, private keys, opaque tokens)
  and bounded. That list is edited by hand: no plan writes `config.yaml`.

The host's own health (`host`: load, memory, pressure, disks, temperature) is
read from `/proc` and `/sys` by `clixz-mcpd` itself.

A service plan is the unit of trust:

1. the model asks for it (`service_create`, `service_update`, `service_fix`,
   `service_delete`); clixz computes it — commands, diff, lint — and refuses it
   when the result carries an error-level lint finding that `ignore.yaml` does
   not accept;
2. root stores it under a random id in `/var/lib/clixz/plans/` (0700): nothing
   else can write a plan, so an id is proof clixz computed it;
3. the operator approves `plan_apply` in the Claude client;
4. clixz recomputes it against the disk, refuses if the service changed in
   between, applies it once, refreshes the manifest, and — for a new service —
   creates its stack in Komodo (configured, not deployed).

`.env` is never written by a plan, `rm --force` and `repo rm` stay at the
keyboard, and category and repo plans are only ever printed. `clixz mcp` lists
exactly what each half accepts.

```bash
sudo clixz daemon install    # renders the units from the config, starts what is new
clixz daemon status          # are the installed units this version's? are they running?
```

The gateway's groups are the categories' groups, computed at install time: after
`clixz category add`, run `sudo clixz daemon install` again.

The operator is in no `svc_*` group and not in `docker` (2026-11-27): every
`clixz` command runs with `sudo`. A `check` without it reports the categories it
could not read and says so.

To create stacks in Komodo, give clixz an API key of a Komodo service user
(non-admin) in `/etc/clixz/komodo.yaml` (`key:`, `secret:`, root 0600) and add a
`komodo:` section to the config (see `default_config.yaml`).

## Development

```bash
make test       # run the test suite
make lint       # ruff on src/ and tests/ (pip install -e '.[dev]')
make build      # sdist + wheel into dist/
make release    # bump, tag, push and publish a GitHub release (CI publishes to PyPI)
```

Releasing: `make release [PART=patch|minor|major]` bumps `__version__`, tags,
pushes and publishes a GitHub release. The release — not the tag — triggers
`.github/workflows/publish.yml`, so GitHub and PyPI always show the same version.
