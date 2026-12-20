# Architecture

Part of the [keepwatch README](../README.md).

keepwatch is one binary with two ways of working. `check` is a short run: it
looks at the host, compares what it sees with the last run and exits. `watch`
is a daemon: it follows the journal and keeps incidents. Both write their
files to one state directory (`/var/lib/keepwatch` by default, the
`state_dir` key), and both can send a message to one notification channel,
the ntfy server you configure. That server is the only thing keepwatch talks
to over the network.

```mermaid
flowchart TD
    subgraph Entry["Entry points"]
        CLI["keepwatch commands<br/>internal/cli"]
        TIMERS["systemd timers<br/>keepwatch-check.timer<br/>keepwatch-report.timer"]
        SVC["systemd service<br/>keepwatch-watch.service"]
    end
    subgraph Check["check and report"]
        ENG["engine + catalog<br/>internal/engine, internal/catalog"]
        PROBES["probes<br/>internal/probes"]
        EXEC["allowlisted programs<br/>internal/execx"]
        DIFF["diff + render<br/>internal/diff, internal/render"]
    end
    subgraph Watch["watch daemon"]
        JRN["journalctl --follow<br/>internal/journal"]
        RULES["rules<br/>internal/rules"]
        DAEMON["daemon<br/>internal/watch"]
        ALERT["alert worker<br/>internal/alert"]
    end
    subgraph State["state_dir (default /var/lib/keepwatch)"]
        STATE[("state.json<br/>history.json")]
        INC[("incidents.json<br/>audit.jsonl<br/>cursor<br/>login-baseline.json")]
        REQ[("requests/")]
    end
    NTFY["ntfy server<br/>internal/notify"]

    TIMERS --> CLI
    SVC --> CLI
    CLI --> ENG --> PROBES --> EXEC
    ENG --> DIFF
    DIFF <--> STATE
    CLI --> JRN --> RULES --> DAEMON
    DAEMON --> INC
    STATE --> DAEMON
    CLI -->|"incident ack/close"| REQ --> DAEMON
    DAEMON --> ALERT --> NTFY
    DIFF -->|"--notify"| NTFY
```

In words:

1. A command (`internal/cli`) is started by hand, by a systemd timer (`check`,
   `report --weekly`) or by the watch service (`watch`).
2. `check` builds a plan from the embedded catalog and the configuration, runs
   each enabled check through its probe, compares the results with
   `state.json`, prints the report, optionally notifies, and then stores the
   new state.
3. `watch` reads `journalctl --follow`, feeds each event to the rules, turns
   their signals into incidents and writes every step to the audit log. A
   notification goes through the alert worker to ntfy.
4. `incident ack` and `incident close` do not write the incident store. They
   drop a request file into `requests/`, and the daemon applies it.

## check and watch

| | `check` | `watch` |
|---|---|---|
| Lifetime | one run, then exit | runs until stopped |
| Started by | `keepwatch-check.timer` (every 6 hours by default, `install --interval`), or by hand | `keepwatch-watch.service`, only when `watch.enabled: true` |
| Reads | host state through allowlisted programs and files | the journal, and `state.json` read-only |
| Writes | `state.json`, `history.json` | `incidents.json`, `audit.jsonl`, `cursor`, `login-baseline.json` |
| Notifies | with `--notify`, changes worth an alert | incidents from the journal rules, through a bounded queue |

`report --weekly` is a third, small path: it runs no checks and reads what
`check` stored in `history.json` and `state.json`, and writes the state only
to record a failed delivery (`keepwatch-report.timer`).

The daemon is the only writer of the incident store and the audit log, and a
lock file (`watch.lock`) keeps a second daemon out of the same state
directory. `check` is not locked. The reasoning is in
[okf/module-watch.md](okf/module-watch.md).

## Incidents, audit log, journal

- Incidents: the rules (ssh brute force, restart loop, OOM kill, login from
  an unknown source) emit signals; the daemon opens, updates and closes
  incidents in `incidents.json`. Alert-worthy changes between two timer
  runs also become incidents: the daemon polls `state.json`, and the first
  state after a start is only a baseline. These are recorded, not notified,
  because `check --notify` is the path that notifies about posture. Each
  posture incident keeps the hash of its check (and item), and a run that
  shows the problem is gone (the check passes, or the item left a complete
  list) closes it, also the first run after a start.
- Audit log: `audit.jsonl` is append-only, and each record carries the SHA-256
  of its own bytes and the hash of the record before it. `keepwatch audit
  verify` walks the chain. See [okf/invariant-audit-chain.md](okf/invariant-audit-chain.md).
- Journal: the daemon runs `journalctl --output=json --follow` and keeps the
  position in the `cursor` file, so a restart continues where it stopped; a
  first start begins at "now" and reads no backlog.

## What leaves the host

Only the notification: an HTTPS (or loopback HTTP) POST to the ntfy server
and topic from `notify.ntfy`, with an optional bearer token read from a file.
Nothing else in the code opens a network connection. Checks, state, incidents
and the audit log stay on the host. Programs that probes run are limited to
an allowlist taken from the embedded catalog, and every string from host text
passes the redactor before it is printed, stored or sent. The installed
systemd units add a sandbox on top; see [install.md](install.md).

## Package map

All packages are under `internal/`.

| Package | Role |
|---|---|
| `alert` | delivers incident notifications through a bounded queue, never stalling the daemon |
| `audit` | the hash-chained, append-only audit log: writer, verify, show |
| `catalog` | the embedded list of checks, as data |
| `cli` | the command line: dispatcher and one file per command |
| `config` | strict loading and validation of the configuration and `conf.d` |
| `diff` | compares two run snapshots and says what changed |
| `doctor` | diagnoses whether keepwatch will work on this host |
| `engine` | turns catalog plus configuration into results, applies exceptions |
| `event` | the data flowing from journal and posture readers through rules to incidents |
| `execx` | the single seam for running external programs: no shell, allowlist, bounded time and output |
| `history` | bounded record of changes between runs, for the weekly report |
| `incident` | the incident model and its store |
| `install` | writes and removes the systemd units |
| `journal` | builds the `journalctl` arguments and decodes its JSON lines |
| `lockfile` | one `watch` per state directory |
| `notify` | delivers a message to the notification channel (ntfy) |
| `posture` | turns the `state.json` of the timer runs into signals for the daemon |
| `probes` | the check kinds; each turns parameters and host state into an outcome |
| `redact` | removes secrets and makes untrusted text safe to print |
| `render` | writes a report as text, JSON or Markdown |
| `requests` | the spool through which the CLI asks the daemon to ack or close an incident |
| `result` | the check result model shared by probes, engine, state, diff and render |
| `rules` | pure state machines turning events into signals |
| `securefile` | trust checks and atomic writes for the files in the state directory |
| `state` | the state of the last run, `state.json` |
| `version` | build metadata set at link time |
| `watch` | the core loop of the daemon |

## Further reading

The [knowledge bundle](okf/index.md) maps the code in more depth:
[the life of one check run](okf/overview-run.md), [the watch
daemon](okf/module-watch.md), the invariants that must not break and the known
limits. The user-facing reference is in [running.md](running.md),
[configuration.md](configuration.md) and [checks.md](checks.md).
