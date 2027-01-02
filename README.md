# keepwatch

A small, self-hosted guardian for Linux servers.

keepwatch answers one question for a server you run yourself: is it still
configured the way you meant it to be, and did anything change since last
time? It checks the security posture of the host (for example: is fail2ban
running, is SSH password login disabled, which ports are listening), reports
only what changed since the last run, and sends the result to a notification
channel. A watch daemon (`keepwatch watch`) adds log-based detection: it
follows the journal, turns ssh brute force, restart loops, OOM kills and logins
from unknown sources into incidents, and records every step in a hash-chained
audit log. The only thing that leaves the host is the notification you
configure. How the parts fit together is in
[docs/architecture.md](docs/architecture.md).

Status: stages 0 and 1 are usable: posture checks, reports of what changed,
ntfy notifications, a weekly report, a systemd install with a hardened
sandbox, and the watch daemon. keepwatch is pre-1.0, so command-line flags,
configuration keys and the JSON report may still change between minor
versions. Later stages add optional triage with a local LLM and policy-gated,
human-approved actions (see the [Roadmap](#roadmap)).

## Requirements

A Linux server with systemd. The checks and `install` run as root.
Tested on Ubuntu 22.04 and 24.04; releases ship static binaries for amd64 and
arm64. Building from source needs Go 1.27 or newer.

## Quick start

Install a release on the server (the full steps, with the verification of the
download, are in [docs/install.md](docs/install.md)), then:

```sh
# download the archive and checksums.txt from the releases page, then:
sha256sum -c checksums.txt --ignore-missing
tar -xzf keepwatch_0.12.0_linux_amd64.tar.gz keepwatch
sudo install -o root -g root -m 0755 keepwatch /usr/local/bin/keepwatch
sudo keepwatch init                 # write an example configuration
sudoedit /etc/keepwatch/keepwatch.yaml  # set notify.ntfy (or remove it), listeners, ...
sudo keepwatch config check         # validate it
sudo keepwatch install              # install the systemd units
sudo keepwatch doctor               # check the installation
```

The example configuration points `notify.ntfy` at a placeholder server: set your
own server and topic, or remove the block to run without notifications (see
[docs/configuration.md](docs/configuration.md)).

A first run on a fresh Ubuntu 24.04 container (output of `keepwatch check`,
text format, shortened; the first run is the baseline, so no changes are
listed):

```text
keepwatch check: host web-01, 2026-12-02T17:31:22Z
21 checks: 1 pass, 3 fail, 2 warn, 0 error, 15 skipped, 0 excepted
fail-on medium, exit code 1
state: baseline run, no changes are reported: no previous state (first run)

findings:
  [FAIL] packages.fail2ban_installed (high) package fail2ban is not installed
      - fail2ban: not installed
  [FAIL] packages.unattended_upgrades_installed (medium) package unattended-upgrades is not installed
      - unattended-upgrades: not installed
  [FAIL] packages.needrestart_installed (low) package needrestart is not installed
      - needrestart: not installed
  [WARN] updates.security_pending (high) no pending security updates in the package lists, but the lists have no InRelease file, so their age is unknown, so newer updates may exist; 0 other upgrade(s) pending
      - apt-lists: package lists have no InRelease file, so their age is unknown; limit is 48 hours
  ...

passing (1): system.reboot_required
skipped (15): services.fail2ban_active, services.unattended_upgrades_active, ssh.password_authentication, ssh.permit_root_login, ssh.keyboard_interactive_authentication, ssh.x11_forwarding, fail2ban.sshd_jail, network.listeners, network.firewall_default, docker.exposure, ssh.authorized_keys, certs.expiry, backups.freshness, docker.health, system.failed_units
```

Later runs list the changes since the previous run. With `--notify`, the
changes worth an alert are sent (on a first run, the open findings). The exit
code (here 1) depends on the current findings
only, see [docs/running.md](docs/running.md).

## Usage

- `keepwatch check`: run the checks and report what changed since the last run.
- `keepwatch report --weekly`: send the weekly report.
- `keepwatch watch`: run the watch daemon (needs `watch.enabled: true`; `install` runs it as a service).
- `keepwatch incidents`: list the incidents of the watch daemon.
- `keepwatch incident show|ack|close <id>`: show an incident, or ask the daemon to acknowledge or close it.
- `keepwatch audit verify|show`: check the hash chain of the daemon's audit log, or print its records.
- `keepwatch config check`: load the configuration and report every error.
- `keepwatch init`: write an example configuration.
- `keepwatch install`: install and start the systemd units for scheduled runs.
- `keepwatch uninstall`: remove the units (`--purge` also removes the state).
- `keepwatch doctor`: check that the installation works as intended.
- `keepwatch version`: print the version and commit.

Every command takes `--help` for its flags; the details of each are in the
[documentation](#documentation).

## Documentation

The reference material lives in `docs/`:

- [docs/architecture.md](docs/architecture.md): how the commands, the checks, the watch daemon, the state files and the notification fit together, and a map of the packages.
- [docs/configuration.md](docs/configuration.md): the configuration file, its keys and the `conf.d` drop-ins.
- [docs/checks.md](docs/checks.md): every check, what it reads and what it reports.
- [docs/running.md](docs/running.md): `check` in detail (exit codes, the comparison with the last run, state, notifications, the weekly report, history), the watch daemon (rules, incidents, requests, notifications, the audit log) and output safety and redaction.
- [docs/install.md](docs/install.md): installing from a release, and the scheduled runs: `install`, `uninstall`, `doctor`, the paths and the hardening of the units.
- [docs/development.md](docs/development.md): build, test, end-to-end tests and the sandbox measurement.
- [docs/okf/index.md](docs/okf/index.md): the knowledge bundle: how a run is wired, the invariants that must not break, and the known limits.
- [CONTRIBUTING.md](CONTRIBUTING.md): rules for changes.
- [SECURITY.md](SECURITY.md): reporting a vulnerability.

## Roadmap

The later stages below are planned, not built, and carry no dates:

- Optional triage with a local LLM: a local model may summarize and rank the
  findings, with no data leaving the host.
- Policy-gated, human-approved actions: keepwatch may propose a fix, a
  policy decides whether it may propose it at all, and nothing runs without
  a person approving it.
- An audit log anchored off the host: the audit log of the watch daemon is
  hash-chained, but a cut-off end is not detected until its last hash is kept
  off the host.

## Development

```sh
make build    # bin/keepwatch (host) and bin/keepwatch-linux-amd64, static
make test     # go test -race ./..., then ./internal/probes again without -race
make lint     # gofmt, go vet, staticcheck
```

See [docs/development.md](docs/development.md) for what each target does and
[CONTRIBUTING.md](CONTRIBUTING.md) for the rules.

## Status

Stage 0 (posture checks, change reports, ntfy notifications, the weekly
report, the systemd install with a hardened sandbox) and stage 1 (the watch
daemon with its rules, incidents, audit log and `keepwatch-watch` service) are
implemented. `report` without `--weekly` is still a stub that exits with
status 3. The later stages are listed in the [Roadmap](#roadmap).

## License

MIT, see [LICENSE](LICENSE).
