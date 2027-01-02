# Changelog

All notable changes to keepwatch are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a
minor version may change command-line flags, configuration keys and the JSON
report.

## [Unreleased]

## [0.12.0] - 2027-01-02

The example configuration that `keepwatch init` writes no longer hides a
listener on port 8080. Replace the binary and restart `keepwatch-watch.service`
where it runs; the unit files, the configuration keys and the state file did not
change. A configuration that an earlier `keepwatch init` wrote keeps its
exception until you remove it.

### Changed

- The example configuration that `keepwatch init` writes no longer ships an active `exceptions` entry: the `exceptions` block is commented out, so a configuration that is left unedited suppresses no finding (uncomment the block to add a suppression). A configuration written by an earlier `keepwatch init` still holds that exception and should be checked and removed if it is no longer wanted.
- `docs/install.md` now says that `keepwatch install` rewrites the timers from the flags it is given: each of `--interval` and `--weekly-report` that a run leaves out goes back to its own default (`6h`, `Mon 08:00`), so pass every custom value again.

### Fixed

- The release workflow no longer installs the unused cosign signing tool; the permissions and the build provenance attestation are unchanged.

## [0.11.0] - 2026-12-30

The updates check no longer fails for a new package that only a normal update
brings in, sees packages an upgrade would remove, and reads the pocket of more
repositories; a new package from a repository without a suite can now fail it.
Every password of a list of URLs is redacted in one pass. Replace the binary
and restart `keepwatch-watch.service` where it runs; the unit files, the
configuration keys and the state file did not change.

### Security

- The redaction hides every password of a list of URL addresses in one pass (`tcp://h1, a:p1@h2, b:p2@h3`, parted by spaces, tabs or a comma and a space), where before each pass hid one; the host names between the passwords, and every word there that holds an `@` or a redacted value, are replaced along with them. A secret value behind a listed address is still redacted as before. An entry with two such gaps before its user and password and no such word between them (`tcp://h1, a:p1@h2, h3, b:p2@h4`) is still shown, and a list also ends at an address or password that holds a `/`, `?` or `#`.

### Fixed

- `updates.security_pending` no longer fails for a package that is not installed and that only a normal update brings in: a new package from a security pocket is left out when an installed package whose own update is not a security update pulls it in, no security update does, and no installed package of its source package has another source version (so that a security fix under a new package name is still counted), and the summary names it. To find that out, `apt-cache show --no-all-versions` is run for the packages of the simulation and `dpkg-query -W` for the installed ones, only when there is such a package. Kernel image, modules and headers packages are always counted, and so is every new package when a lookup fails or cannot be read.
- `updates.security_pending` no longer misses two kinds of pending security update. A package that the upgrade would remove (a `Remv` or `Purg` line) is looked up like a kept back one and fails the check when a security pocket has a newer version than the installed one. The pocket of an `Inst` line is now also read from `<label>:<suite>`, which apt prints for a repository whose `Release` file has no `Version`. A new package whose origin shows only a site or `localhost` and no suite now counts, with a detail that says that the pocket is unclear, so a new package from a third party repository without a suite can now fail the check. A removal line that cannot be read makes the result `error`.

## [0.10.0] - 2026-12-28

The disk check copes with a very large mount table, secret flag values in
quoted arrays are redacted, and a change of the warnings of a failing check is
named as one. Replace the binary and restart `keepwatch-watch.service` where it
runs; the unit files, the configuration keys and the state file did not change.
`history.json` gains an optional field: after a downgrade, 0.9.0 or older does
not read a history that holds it.

### Security

- `disk_usage` reads `/proc/self/mountinfo` line by line, so the size of the mount table no longer decides whether it works: a table above 8 MiB, which was an `error` before, is now judged, and lines of file system types that are not examined are dropped while reading. A line above 1 MiB, more than 100000 mounts of the examined types or a table above 64 MiB is an `error` that names the bound. A mount point now takes its place in the order from its first line of an examined type, so where mount points of one device are equally short, the one named for the device can change once after the upgrade.
- The redaction hides the value of a secret flag that is the next element of a quoted array, as in an exec-form command (`["mysql","--password","secret"]`, also with single quotes and with white space or line breaks between the elements); the quotes and commas stay. As behind a NUL byte, the value of a password or passphrase flag may start with `-`. An array inside a string, with escaped quotes, is still shown.

### Changed

- A change of the warnings of a check that is `fail` or `error` (`authorized_keys`) is written as one: `new warning`, `warning gone`, a count of new or gone warnings or `the warnings changed`, in the report, the notification and the weekly report; JSON has `"warning": true`. The counts of changes that are not listed are separate for items and warnings. The state file did not change, and a history file of an earlier version loads as it is; its changes are shown as before. `history.json` gains the field `warning` with the first such change. An older keepwatch does not read a history that holds it: it warns, its weekly report says that the history is incomplete, and its next write replaces the file with its own run only.

## [0.9.0] - 2026-12-28

`uninstall --purge` refuses paths that `install` could not have written before
it stops or removes anything, and text from the host is printed escaped by
`install`, `uninstall` and `config check`. A purge that worked before can now
stop with exit 2, for example with a `state_dir` that ends in a slash; the
message names the path to write. Replace the binary and restart
`keepwatch-watch.service` where it runs; the unit files, the configuration keys
and the format of the state files did not change.

### Security

- `uninstall --purge` now refuses, with exit 2 and before anything is stopped or removed, a `--config` or `ReadWritePaths` of an installed unit that is relative, not clean, outside the accepted characters or `/`, and a `state_dir` of the configuration that is not clean or is `/`. This includes a `state_dir` with a trailing slash, which `install` accepts; the message names the cleaned path to write. A configuration that does not load, for example one with a relative `state_dir`, is not refused: purge warns and falls back as before. `uninstall` without `--purge` still removes the units.
- Control characters (C0, DEL, C1, bidirectional controls, a line break inside a value) from file names, configuration values and systemd are now printed escaped in the lines and errors of `install`, `uninstall` and `config check`, so one name with a line break is one line. Output without such characters is unchanged.

## [0.8.0] - 2026-12-27

Three checks now report what they could not see, a new warning about the
authorized keys alerts also while that check fails, and more secrets are
redacted from what keepwatch shows. A host that looked healthy can fail or warn
after the upgrade: with a broken certificate link, with a Docker daemon that
listens on TCP and that the pid file does not name, or with security package
lists older than 14 days. Replace the binary and restart
`keepwatch-watch.service` where it runs. The unit files did not change, the
configuration gained the optional `max_security_list_age_hours`, and the state
file gained the field `warnings`, which older versions do not know.

### Security

- A new warn item of `ssh.authorized_keys` (an expected key that is missing, a key file or line that could not be read, an `AuthorizedKeysCommand`) now alerts also while the check fails or stays in `error`; before, the comparison of two runs did not see it, so it caused no change, notification or watch incident. The state file holds these items in a new field, `warnings`; its schema version did not change. The first run after the update reads the old file as before and reports nothing about warn items that are already there. After a downgrade an older keepwatch that finds the field takes a new baseline. Replace the binary and restart `keepwatch-watch.service` where it runs: `install` restarts it only when it rewrites the unit file, which a new binary at the same path does not. Until the restart the old daemon cannot use a state file that holds the field (written while `ssh.authorized_keys` fails or is in a partial error): it opens and closes no posture incident from it and records an `input_error` in the audit log. What came up meanwhile does not become an incident after the restart; `check --notify` still reports it.
- `cert_expiry`, `docker_exposure` and `security_updates` now report what they could not see, so some hosts that looked healthy change their result. `cert_expiry`: a glob match that is a link without a target (a broken `live/` entry of certbot) was passed over and is now an `error`; repair the renewal or delete the leftover directory. `docker_exposure`: besides the pid file, every dockerd process of the host is found through `/proc` and its command line and `--config-file` are examined, so a daemon without a pid file or a second daemon that listens on TCP now fails, one that runs without the `docker` program is an `error`, and a run without root that cannot examine such a process is an `error`; where `docker ps` answers or a pid file exists and no daemon is found, the pass now says so. `security_updates`: a new parameter `max_security_list_age_hours` (default 336) warns, with the item `apt-security-lists`, when the newest `InRelease` of the security suites is older, even though another repository keeps the lists young; run `apt update` and look for errors of the security repository, or, for a suite that publishes rarely, raise the limit (at most 8760) or switch the check off. A host whose lists are all older than that now lists both `apt-lists` and `apt-security-lists`.
- Redaction now takes the whole value behind a name, a flag or an `Authorization` header. An `Authorization` header with any scheme word (`ApiKey`, `Negotiate`, `NTLM`, `AWS4-HMAC-SHA256`, `Digest` with quoted parameters) is redacted to the end of its line, or to the closing quote when the header is a quoted argument. A quoted flag value is taken with its spaces; behind a NUL byte the flag value is the whole argument and may start with `-` for the password and passphrase flags. An unquoted `name=value` runs to white space or NUL, and `,`, `;` and `&` end it only before a further `name=`, so a password that holds these characters or a quote is taken as a whole where no `name=` follows them; a comma before a quoted name and a colon (compact JSON) ends the value too. A name or a flag that is taken as a value asks for the value behind it (`pwd: pwd: secret`), and quoted strings, backslash pairs and characters joined to a flag value belong to it. Operator patterns (`redact.patterns`) see the text after the built-in rules, so a longer built-in value can take away the context a pattern needs. A `Cookie` header no longer takes the lines behind it with it. Some text is now redacted that was shown before, for example what follows an `Authorization:` header on its line.

## [0.7.0] - 2026-12-26

The ssh checks no longer rest on `sshd -T` alone: the four `sshd` option checks
and `ssh.authorized_keys` report a running sshd that was started with `-o` or
`-f`, and `ssh.authorized_keys` also reports a trusted user CA. A host that uses
one of them on purpose fails the checks concerned after the upgrade until the
item is covered by a dated exception. Login notices have their own limit, and a
notice that the global limit holds back is sent later instead of dropped at
once; other than a login notice, one that waits for more than an hour is given
up, and the limit per incident is unchanged. Replace the binary and restart
`keepwatch-watch.service` where it runs; the unit files, the configuration keys
and the format of the state files did not change.

### Security

- The four `sshd` option checks and `ssh.authorized_keys` now look at the command line of the running sshd listener: `sshd -T` does not see an option given with `-o` or a configuration file given with `-f`, so such a host no longer passes on its output. The checks then fail with an item with the subject `sshd_command_line`, which names the option letters and no value; a failure that `sshd -T` shows by itself stays. A host that passes such options on purpose (for example through `SSHD_OPTS` in `/etc/default/ssh`) fails these checks from the update on until they are removed or the subject is covered by a dated exception. The listener is found in `/proc` as a process named `sshd` that runs a program named `sshd`, owned by root in the pid and network namespace and the root directory of process 1, so an sshd in a container does not count. A host where no listener is found or can be read keeps its result (socket activation before the first connection, `sshd -i` per connection, no permission, a title cut before the option), see [Checks](https://github.com/LanNguyenSi/keepwatch/blob/v0.7.0/docs/checks.md#the-command-line-of-the-running-sshd). A list of more than 100 items now keeps this item listed, and `ssh.authorized_keys` keeps its `AuthorizedKeysCommand` warning listed too.
- Notices of other rules can no longer use up the global limit before a notice about an unknown login: `login_anomaly` has its own window of `watch.notify.global_per_minute` notices per minute and the other rules share a second one, so up to twice the value can be sent per minute. A notice the global limit holds back is no longer given up at once: the incident stays unnotified and is sent once its window has a free slot, `login_anomaly` first, then the longest waiting first. An incident other than `login_anomaly` that has waited for more than one hour is marked as notified without a message, and an audit record says how many. The limit per incident behaves as before.
- `ssh.authorized_keys` now fails when the output of `sshd -T` names a `TrustedUserCAKeys` other than `none`: such a host accepts a login with a user certificate of that CA without any entry in any authorized keys file, so the check cannot see who gets in. The failing item has the subject `trustedusercakeys` and names the option and the path `sshd -T` printed, never the content of the file. A host that uses a CA on purpose fails this check from the update on until `TrustedUserCAKeys` is removed from the sshd configuration or the subject is covered by a dated exception. Output without the option, or with it more than once, is an `error` like for the other options this check requires; `none`, in any letter case, changes nothing, and without `authorized_keys.expected` the check stays `skipped` and reports no CA.

## [0.6.0] - 2026-12-20

The watch service closes a `posture` incident when a later run shows that the
problem is gone, and pending security updates are one incident per check
instead of one per package. Replace the binary and restart
`keepwatch-watch.service` where it runs; the unit files did not change.
`incidents.json` gains new fields that keepwatch 0.5.0 refuses: keep a copy of
the state directory from before the upgrade, so that a downgrade can put it
back.

### Changed

- The watch service closes a `posture` incident when a later run shows its problem is gone: every open or acked incident of a check when the check passes (the pending-updates incident of a `security_updates` check only then), and the incident of a new item when the item is no longer in the complete list of a check that still fails or warns (an excepted item still counts, a list too long to keep its keys proves nothing). A check in `error`, `skipped` or `excepted`, a check that warns as a whole and a check missing from the run close nothing. The stored incidents are compared with each run read for the first time, the first one after a start included, so a fix made while the daemon was down closes the incident on the first poll. Each close is audited as `incident_close` with its reason and is not notified; a queued signal for a problem that a newer run shows as gone is dropped and counted. `incident show` says how a closed incident was closed (`closed by`, and `closed_by` in the JSON of `incident show` and `incidents`: `request`, `idle`, `fixed`, or `unknown` for one closed before). Posture incidents opened by an earlier version have no scope and are still closed after 7 days without a signal or by hand. `incidents.json` gains the fields `scope_check`, `scope_item` and `close_reason`, which keepwatch 0.5.0 refuses: to downgrade, restore a backup of `incidents.json` from before the upgrade or remove the file.
- The limit of `state.json` is 24 MiB instead of 16 MiB. The largest state the base catalog can write is 16.4 MB, which left no room for another check whose list can be full. Two states of that size, which is what the watch service holds at most, take about 104 MB of memory; its `MemoryMax` is 256 MiB. The format of the file is the same.
- The watch service records the pending packages of a `security_updates` check as one `posture` incident per check instead of one per package. A later run with other new packages updates the same incident (count, last-seen time, title and summary). The summary says what the last run with new packages brought, not what is pending in all ("3 new packages pending: a, b, c"): the check turning to `fail` counts every failing package, a later run names each new package (the first ten, then "and N more") and counts the ones a cut list does not name; for a list too long to compare it gives the totals before and after and names none. Listed packages an exception covers are neither counted nor named. An acked incident stays acked when new packages come. A check that goes to `error`, a severity change and every other kind of check give the signals they gave before. Incidents that an earlier version opened for pending packages get no further signal: they are closed after 7 days without one, or by hand with `keepwatch incident close`.

## [0.5.0] - 2026-12-20

keepwatch now reports every systemd unit that is failed, and a message says
which subjects a check found when it turns to fail. The new check needs no
configuration: on a host that already has a failed unit the first run after the
upgrade sends an alert that names it. The installed unit files did not change:
replace the binary, and restart `keepwatch-watch.service` where it runs.

### Added

- Check kind `failed_units` and the catalog check `system.failed_units` (severity `medium`): every unit of the system manager that is in the state `failed` is a failing item, of every type (service, timer, socket, mount and the others), also one whose unit file is gone; the subject is the complete unit name with its type suffix, for example `certbot.service`. It asks `systemctl --system list-units --all --state=failed --output=json` and never resets or restarts a unit. It is `pass` only for a listing it understood completely; a timeout, truncated output, an exit status other than 0 (also a host that is not booted with systemd) and output that is not understood are an `error`, and without `systemctl` it is skipped. Units of users' own managers are not reported, and a failed unit that another check asks about by name (`fail2ban.service`) is reported by both. The check runs without a configuration entry, so after the upgrade a host that already has a failed unit gets a `check_added` alert that names it. keepwatch's own `keepwatch-check.service` and `keepwatch-report.service` count too, after an end with exit status 3 or 4.

### Changed

- The message of `check --notify` names the failing subjects in the line of every check that turns to `fail` (`new_failure`, or `check_added` with status `fail`): up to three, each in a code span, then "and N more" where N counts all failing subjects of the check, also those a cut list does not show, without excepted ones. Names are redacted and escaped before they are cut to 200 characters. The report, the history and the weekly report keep their change lines.

## [0.4.1] - 2026-12-15

Two fixes around the watch service. It no longer stays down after a death by
SIGHUP or SIGPIPE, which systemd counts as a clean end, and `install` refuses
when the watcher is on and `journalctl` cannot be found, instead of starting a
service that fails. Run `keepwatch install` once after the upgrade: an
installed unit file changes only then.

### Changed

- With `watch.enabled: true`, `keepwatch install` (also with `--dry-run` and `--print`) refuses with exit 2 before it writes anything when `journalctl` cannot be found the way the watch service finds it. It names the cause and the remedy; `keepwatch doctor` already reported the same as a problem.

### Fixed

- The watch service unit now sets `RestartForceExitStatus=SIGHUP SIGPIPE`.
  systemd counts a death by either signal as a clean end, so with
  `Restart=on-failure` alone the watcher stayed down with `Result=success`
  after it. The watcher dies of SIGPIPE when it writes to a broken stdout or
  stderr. Run `keepwatch install` once after the upgrade so that the unit file
  is rewritten; until then the old unit stays in place.

## [0.4.0] - 2026-12-09

Two new check kinds for the check service: `file_age` reports when the newest
backup is too old, and `docker_health` reports containers whose healthcheck
says `unhealthy`. `file_age` is skipped until globs are configured;
`docker_health` runs on any host with `docker` and containers that have a
healthcheck, so after the upgrade an unhealthy container shows up as a
failing item without a configuration change.

### Added

- Check kind `file_age` and the catalog check `backups.freshness`: the age of the newest regular file that matches each configured absolute glob is a pass, warn (from `warn_hours`, default 26) or fail (from `fail_hours`, default 50). A missing directory, a pattern that matches no regular file and a modification time in the future are errors, never a pass; with no glob configured the check is skipped. It runs in the check service only.
- Check kind `docker_health` and the catalog check `docker.health`: every running container whose healthcheck reports `unhealthy` is a failing item (subject the container name); containers without a healthcheck are not judged, and with none that has one the check is skipped. Without `docker` it is skipped, an unreachable daemon or output that cannot be read is an error, and at most 500 containers are examined, as for `docker_exposure`. It runs in the check service only.

### Changed

- Add `docs/architecture.md` (components, state files, what leaves the host, package map), and open the README with its purpose and a real example of `keepwatch check`.
- A rejected journal line names the same bad field every time: the journald-set fields are now checked in a fixed order, so the error no longer depends on the order a line happens to report its keys in.

## [0.3.0] - 2026-12-02

The watch daemon (stage 1). `keepwatch watch` follows the journal, turns
events into incidents and notifies about them; `keepwatch install` installs
it as `keepwatch-watch.service` when `watch.enabled` is true, `keepwatch
doctor` judges that service, and `keepwatch incidents`, `incident` and
`audit` read and act on what it records. With `watch.enabled` false (the
default) the units and checks of 0.2.0 behave as before, apart from the
changes listed under Security, Changed and Fixed.

### Added

- `keepwatch watch --config FILE [--notify]` runs the watch daemon: it takes
  the lock of `state_dir` (a second instance exits 1 and never touches the
  audit log), follows the journal with `journalctl` as its only allowed
  program, and with `--notify` sends notifications to `notify.ntfy`. It
  needs `watch.enabled: true`. SIGTERM or SIGINT stop it with exit 0;
  a daemon that stops on an error exits 1, and an unusable configuration,
  state directory or audit log exits 3, so `Restart=on-failure` starts it
  again only after a failure. Entries of `authorized_keys.expected` the
  login rule cannot use are told on stderr at start.
- `keepwatch install` writes the watch service unit
  (`keepwatch-watch.service`) on every run and enables and starts it only when
  `watch.enabled` is true; with `watch.enabled` false an enabled or running
  watch service is stopped and disabled, and an updated unit file restarts a
  running one. `keepwatch uninstall` stops and disables it before removing the
  files, `uninstall --purge` also removes the watch service's files in
  `state_dir` (incidents, audit log, journal cursor, login baseline, requests
  and lock), and `keepwatch doctor` reads and judges the watch unit file like
  the other services.
- `keepwatch incidents [--state open|acked|closed|all] [--format text|json]`
  and `keepwatch incident show|ack|close <id>` read the incidents of the
  watch daemon. The incident file is only read. `ack` and `close` check the
  id and the state against it, then hand a request (with `--note`) to the
  daemon through the requests spool; the running `keepwatch watch` applies it
  within about 30 seconds and records it in the audit log. Text output
  escapes control characters; an unknown id exits 1 and an unusable state
  directory or incident file exits 3.
- `keepwatch audit verify` checks the hash chain of `state_dir/audit.jsonl`
  (exit 0 with the record count and last hash, exit 1 with the first broken
  seq and the reason, exit 3 when the log cannot be read) and says that
  truncation at the end of the log is not detected. `keepwatch audit show
  [--kind K] [--incident ID] [--since T] [--format text|json]` prints the
  records, escaped for the terminal in text. Both only read a snapshot of the
  log up to its last complete line, so a record the running daemon is writing
  is never reported as a broken chain, and neither repairs the log.
- `keepwatch install` with `watch.enabled: true` reads the state of the watch
  service after it started or restarted it (for up to two seconds) and says
  what it found (`ActiveState`, `SubState`, `Result`, `NRestarts`). It calls
  the service running only for `ActiveState=active`; a service that is
  failed, inactive, activating (waiting to be started again) or whose state
  cannot be read is an error (exit 1) that names the state and points to
  `systemctl status` and `journalctl -u`, and says that the unit files and
  the timers stay installed. Before the start it clears a failed state
  (`systemctl reset-failed` of the watch service only), because a unit that
  reached its start limit is otherwise left failed by `enable --now` with exit
  0.
- `keepwatch doctor` judges the watch service as the daemon it is: with
  `watch.enabled: true` a service that is not installed, not loaded, not
  enabled, `failed`, restarting (`activating`) or not `active` is a problem,
  more than 5 restarts a warning, and `journalctl` must be found; with
  `watch.enabled: false` an enabled or running service is a warning. The
  oneshot check "has not run since the host booted" does not apply to it, and
  the `--notify` drift check names what it means for the watch service.
- Documentation of the watch daemon: `docs/running.md` describes what it reads,
  its five rules, the incident lifecycle, acknowledging and closing through the
  requests spool, the notification limits, and the audit log with what
  `audit verify` does and does not prove; `docs/configuration.md` and the
  example configuration say that `ssh_bruteforce.threshold` counts sshd failure
  lines (one attempt writes 1 to 3 of them). The knowledge bundle gained notes on
  the watch module and on the audit chain.

### Security

- The watch service unit allows internet sockets only
  (`RestrictAddressFamilies=AF_INET AF_INET6`, no unix or netlink sockets):
  the watcher needs them for notifications alone, since `journalctl` reads the
  journal files and the service's output is an inherited descriptor. Without
  unix sockets code in the watcher cannot ask systemd over its private socket
  to start an unconfined unit. It keeps `ProtectHome=read-only`, like the check
  and report services.
- The watch daemon's set-aside of an untrusted login baseline no longer
  opens the state directory a second time by its path. The state directory
  handle that was opened and checked now does the work: `securefile` gained
  `Link` (checks the source file like a read, refuses an existing target, and
  verifies after the link that the target is the file it checked) and
  `Remove`, so a path swapped in after start can no longer receive the copy
  or make the start keep going without one.
- The incident loader now refuses an incident file that holds control
  characters (a newline, a tab, an escape, a NUL, a DEL or a C1 character)
  or bytes that are not valid UTF-8 in an incident or retired id, and a key
  that is not spelled exactly as the store writes it or is repeated at the
  top level or inside an incident, so a hand-edited or damaged file can no
  longer carry a control character or a lone surrogate escape into a
  displayed id or mean one thing to a strict JSON reader and another to
  keepwatch. The refusal is ErrCorrupt and
  leaves the file alone. Files keepwatch writes are unaffected, and no
  operator action is needed.
- The requests spool (the small files that ask the watch daemon to
  acknowledge or close an incident) no longer opens its directory twice. Listing, looking at, reading and
  removing request files now go through the one directory handle
  that passed the trust checks, through new `securefile` methods (`OpenSelf`,
  `Lstat`, `RemoveAll`, `ReadCappedInfo`), so renaming or replacing the
  requests directory after it was opened can no longer make the daemon list,
  read or delete in another directory. The "no permission bit beyond 0600"
  rule is now also applied to the file that was opened and read, so a request
  file that was chmod-ed between the look at it and the read is rejected
  instead of accepted. No operator action is needed.

### Changed

- Notifications: a failed 429 or 5xx delivery now carries the server's
  `Retry-After` in the error, and the watch daemon paces its retry of the
  incident by it: the next attempt waits at least as long as the server
  asked, capped at the daemon's longest retry gap, so a server that asks
  for a wait longer than the ntfy client sits through no longer goes
  unhonoured, and no server can silence an incident's alerts for longer
  than that cap.

### Fixed

- Notifications: the mark that records a taken-over notification now names
  the incident generation it refers to (the reopen count captured when the
  job was built). A late result of the first notification, arriving after a
  close and reopen, is a stale mark: it changes nothing and is ignored like a
  mark of an unknown incident, so the reopened incident keeps its unnotified
  state and the reopen notification is retried instead of being silenced by a
  result of the generation before it.
- Redaction: `Clean` is now idempotent on its own output. A value behind a
  control byte that follows a keyword separator (a tab, a NUL byte) is now
  redacted on the first pass over the escaped text instead of surviving
  until a second pass hid it, and a field cut at `MaxFieldRunes` ends at a
  point a second pass leaves alone, so cleaning text that was cleaned
  before (the posture path of the watch daemon, where the state file is
  input) changes nothing and can show neither more nor less than the first
  clean.
- Redaction: an extra pattern (`redact.patterns`) that matches inside
  `[REDACTED]` ("E", `D\]`, `\[`) no longer rewrites a replacement on every
  pass. Text that is already `[REDACTED]` is kept as it is, and a match that
  overlaps it redacts only the rest (`[A-Z\]]+` on `[REDACTED]SECRET` gives
  `[REDACTED][REDACTED]`). Known limit, as before this change: a pattern whose
  match can run into or out of `[REDACTED]` (`D\]x`, `\w\[`, `x\[`) or that
  depends on context (`\b`, `\B`, an optional group) may take more text on
  each later pass, and a cut at the length limit inside such a replacement can
  change on the next clean; avoid such patterns. Nothing a pattern matched is
  left in clear.

## [0.2.0] - 2026-11-13

Groundwork for the watch daemon (stage 1): the parts it is built from, each
tested on its own. `keepwatch watch` itself is not in this release: the
`watch` configuration section is checked but has no effect yet, and
`keepwatch install` writes the same units as before. Stage 0 behaviour
changes only as listed under Security, Changed and Fixed.

### Added

- Configuration: a `watch` section for the watch daemon and its install:
  `enabled` (default off), `learning_period` (default `7d`), the
  `ssh_bruteforce` and `restart_loop` rules with a `threshold` (1 to
  10000) and a `window`, and notification queueing (`notify.queue`,
  `notify.per_incident_interval`, `notify.global_per_minute`), all with
  defaults and ranges that `config check` enforces; durations are one
  number and one unit of `s`, `m`, `h` or `d` (`90m`, `2h`, `7d`), at
  least 1h for `learning_period`, 1m for `per_incident_interval` and
  1s for the windows, and at most 720h (30 days); the keys are
  documented in `docs/configuration.md`.
- A posture source for the daemon: it compares each new timer run in the state
  file with the one it saw before and turns alert-worthy changes into signals
  that do not notify on their own, so `check --notify` stays the only
  notification path for posture.
- Notification worker for the watch daemon: a bounded queue with its own
  goroutine, a per-incident and a global rate limit, reported drops, and an
  incident notice that is cleaned before it is cut.
- A single-instance lock for the state directory: an exclusive non-blocking
  `flock` on `watch.lock`, opened under the secure file rules (no symlink,
  mode `0600`, trusted owner), so a second lock attempt on the same directory
  reports that the lock is held instead of running twice; the lock file is
  kept after release, and the lock is unsupported rather than silently absent
  on platforms without `flock`.
- An incident store for the watch daemon: signals are grouped by fingerprint
  into incidents with a short stable id, and a repeated signal updates the
  count and last-seen time, a closed incident reopens (and counts the
  reopening), and a new or reopened incident asks for a notification that
  stays pending until it is marked as sent. Incidents live in `incidents.json`
  in the state directory (versioned, written atomically, at most 500). Open or
  acked incidents idle for 7 days are closed, and when the store is full the
  least severe incident is evicted for a signal that is at least as severe
  (closed incidents go first), so a flood of low-severity incidents cannot
  blind the daemon. A file that is corrupt or of another version is reported
  and left as it is.
- A request spool for the watch daemon: acknowledging or closing an incident
  is asked for by dropping a small file into `requests/` in the state
  directory, which the daemon reads with owner, mode, size and schema checks
  (a file that fails one is reported with its reason instead of being
  applied) and consumes. At most 100 request files are looked at per pass,
  other entries of the directory are reported apart (at most 20, never
  opened) so they cannot hold requests back, and at most 10000 directory
  entries are examined per pass, with a flag when there are more (while it is
  set, order is kept among the examined entries only). Leftover temporary files
  are swept by age, and those dated ahead of the clock are swept at once.
- An audit log for the daemon: an append-only file in the state directory in
  which every record carries the SHA-256 of its own canonical bytes and of the
  record before it, synced to disk on every append, with a size limit at which
  it refuses to write; ordinary records stop a little earlier, so that one
  last record (a stop or an error) and the recovery record still fit. Opening
  the log reads only its end, so a log of any size opens in constant memory.
  Whatever a crash left after the last intact record, also a crash while the
  log was being recovered, is kept as it is and accounted for by one recovery
  record that names its offset, length and hash, and only the log's own open
  can write that record. The reader checks the whole chain from the first
  record (content, order, links), refuses what the writer could not have
  stored, notices a recovery record whose torn region was cut out of the log,
  and can filter records by kind, incident and time. It does not notice a log
  that was cut off at its end, and anyone who can write the file can rewrite
  all of it consistently; both limits are documented.
- Rules for the daemon that turn journal events into signals: an ssh brute
  force rule (failed and invalid-user logins, plus refused pre-auth
  connections, per source address or IPv6 /64), a restart loop rule (systemd
  automatic restarts per unit) and an OOM kill rule (kernel and systemd lines,
  by unit where the unit is known, otherwise by command name). They count only
  lines whose sender journald vouches for (sshd as root in the ssh unit, PID
  1, the kernel), so a local user cannot inject lines, and a name a user can
  choose inside a genuine line (a cgroup name, a command name, an ssh user
  name) does not decide which unit or address a signal names. They keep a
  capped amount of state per rule.
- Streaming execution for long-running commands such as `journalctl --follow`:
  stdout is delivered line by line to a callback with a per-line cap, an idle
  and a total timeout, and cancellation; after the program exits, what it left
  in a pipe of the default size is still delivered in full, while output that
  a leftover process keeps writing is cut after a grace period or a pipe's
  worth of bytes, and a stream cut short is reported as incomplete instead of
  silently losing lines.
- A login rule for the daemon: successful sshd logins (every `Accepted
  <method> ... ssh2` line, whichever method sshd printed, with the same sender
  trust gate as the brute force rule) are learned for a configurable learning
  period as info findings that do not notify; after it a login from a source
  address or key the rule does not know raises one high notifying signal and
  is then added, so it alerts once. A certificate publickey line is read to
  the user key's fingerprint (the ID, serial and CA parts are ignored), and a
  line whose key part does not parse (an MD5 fingerprint, for instance) is
  checked by source address only. A line that admits more than one split into
  user, address and port (a free-text certificate ID can carry a ` from
  <addr> port <n> ssh2` fragment of its own) raises one high notifying signal
  saying it was ambiguous and learns nothing, so no trusted Accepted line is
  ever dropped on the split. Keys from `authorized_keys.expected` are
  given to the rule as an input and count as known from the start without
  entering the baseline; once the learning period has elapsed the baseline
  records that, and a clock step back does not reopen the phase. The baseline
  has a versioned, capped JSON form so the learning can live in the state
  directory: at most 256 users and 128 source addresses and keys per user, a
  user name of at most 64 bytes of valid UTF-8 without control bytes, a
  source address that is an IP address in canonical form (what the rule
  writes: a non-address, a control byte or a spelling such as
  `::ffff:1.2.3.4` is refused) of at most 64 bytes whose IPv6 zone is
  `A-Za-z0-9._-` only, and a key fingerprint that normalizes to 1 to 64 bytes
  of the base64 alphabet (a leading `SHA256:` prefix, however many times it
  is repeated, and base64 padding are equal spellings of one key); the
  loader's size bound is derived from those caps and lengths, and a document
  carrying a field that fails a check is refused. Its fingerprint comparison
  treats the config and log spellings of a `SHA256:` fingerprint as equal.

### Security

- Probes no longer cut, escape or replace characters of command output and
  error text before it is redacted. The firewall, security updates, listeners,
  reboot, package, sshd, fail2ban and service checks used to cut such text to a
  few dozen characters (and replace control characters by `?`) first, so a
  token that straddled the cut kept a prefix that no pattern matched and
  reached the report. The one change is now made where the text leaves the
  program, as for the other checks. The note about a failed `ss -p` run in the
  listeners check now stands once in the summary instead of in every item.
- Redaction closes two gaps. A GitHub, GitLab or Slack token glued to the text
  in front of it (`aghp_...`, a digit or an underscore before it) is found, and
  so is any token behind a terminal color sequence. URL user info of the form
  `user:password` is found when host text and a comma, a space or a tab stand
  between the scheme and the user info (`tcp://host, user:password@host`), and
  a URL scheme glued to a digit or an underscore is recognised. Token-only user
  info behind host text and short or common token prefixes glued to a word stay
  as before, to keep ordinary text from being redacted. Keyword rules
  (`Authorization`, `Cookie`, `bearer`, `--password`, `pass=`, `pwd=`) now also
  work directly behind a terminal color sequence, and a second `user:password`
  behind the first one in a list of URLs is found too.

### Changed

- Report texts of the firewall, security updates, listeners, reboot, package,
  sshd, fail2ban and service checks show host text as it is: control
  characters appear escaped (`\x1b`) instead of as `?`, texts are no longer
  cut at 20 to 400 characters, quotes inside a quoted line are no longer
  escaped, and sshd values keep the case the host printed.

### Fixed

- The disk usage check now reads a file system through another mount point of
  the same device when the one it kept cannot be statted (a permission problem,
  a hung path, a lazily unmounted point), instead of reporting the whole device
  as unreadable. The device is still judged once, on the same mount point it
  always reported, and the finding names the mount that answered.

- `keepwatch doctor` escapes every line it prints. A control byte (an escape
  sequence, for one) in a unit-file value such as the `--config` path or in a
  systemd error text reached the terminal raw, where it could move the cursor
  or forge a line of the report the operator pastes into an issue. The area
  and the message of a finding are now escaped once, as they are printed, so
  the report is plain text and the finding keeps its raw text in memory.

## [0.1.0] - 2026-11-11

The first release: stage 0, static posture checks of a Linux server with
reports of what changed, notifications and a scheduled install.

### Added

- `keepwatch check`: eighteen checks of twelve kinds (services, packages, effective sshd
  settings, fail2ban jails, listening sockets against an allowlist, reboot
  required, firewall default policy, pending security updates, Docker
  exposure, authorized keys, disk usage, certificate expiry), with severities,
  exceptions with expiry dates, and text, JSON and Markdown reports.
- Comparison with the last run: only new, changed and resolved findings are
  reported; state and history are kept in `state_dir`.
- Notifications through ntfy for changes worth an alert, and a weekly report
  (`keepwatch report --weekly`).
- A strict configuration loader with `conf.d` drop-ins: unknown keys, wrong
  types, repeated keys and kind changes between files are errors with file
  and line; every directory on the path of the configuration and the token
  file is checked for ownership, permissions and symbolic links.
- `keepwatch install`, `uninstall` and `doctor`: systemd timers for the check
  and the weekly report, run in a hardened sandbox; install refuses paths the
  sandbox would hide or that someone other than root can change, and a
  `state_dir` that cannot be written; doctor judges the units systemd
  actually loads (hand edits, drop-ins, a unit loaded from elsewhere, a
  pending daemon-reload).
- Redaction of secrets in everything keepwatch shows or stores, and output
  escaping of host text.
- Release archives for linux/amd64 and linux/arm64 with SHA-256 checksums and
  a build-provenance attestation.

[Unreleased]: https://github.com/LanNguyenSi/keepwatch/compare/v0.12.0...HEAD
[0.12.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/LanNguyenSi/keepwatch/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/LanNguyenSi/keepwatch/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/LanNguyenSi/keepwatch/releases/tag/v0.1.0
