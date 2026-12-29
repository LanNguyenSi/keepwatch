# Running a check

Part of the [keepwatch README](../README.md).

```sh
keepwatch check [--config FILE] [--format text|json|markdown] [--no-state] [--fail-on SEVERITY] [--notify]
```

`check` loads the configuration, runs every enabled check of the catalog,
compares the result with the previous run, prints a report and stores the
result as the new "previous run".

| Flag | Meaning |
|---|---|
| `--config FILE` | main configuration file (default `/etc/keepwatch/keepwatch.yaml`) |
| `--format` | `text` (default), `json` or `markdown` |
| `--no-state` | only check: the state of the last run is neither read nor written, and the report has no comparison |
| `--fail-on SEVERITY` | lowest severity that makes the exit code 1: `info`, `low`, `medium` (default), `high`, `critical` |
| `--notify` | send the changes worth an alert (and on a first run the open findings) to the ntfy topic, see [Notifications](#notifications); cannot be combined with `--no-state` |

The JSON report carries `schema_version` 2. Version 2 added the change kinds
`hidden_gone` and `set_changed` (with the fields `hidden_gone`, `old_total` and
`new_total`) and no longer produces `count_change`, which version 1 reports could
hold.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | no result counts at `--fail-on` |
| 1 | at least one result counts at `--fail-on` |
| 2 | usage error (unknown flag, bad `--format` or `--fail-on`, extra argument) |
| 3 | keepwatch could not do its job: invalid configuration (also `--notify` without `notify.ntfy`), a state directory that cannot be trusted or a state that cannot be saved, a state of the run itself that contradicts itself (an internal error), an interrupted run, a failed write of the report |
| 4 | `--notify` (or `report --weekly --notify`) could not deliver the notification, see [Notifications](#notifications) |

What counts for exit code 1, per status, when the check's severity is at least
`--fail-on`:

| Status | Counts | Why |
|---|---|---|
| `fail` | yes | a deviation |
| `error` | yes | the check could not be evaluated; an unknown state must not look green |
| `warn` | only for the `authorized_keys` check | a warn there can stand for keys that were never examined; every other warn is a soft deviation and leaves the exit code at 0 |
| `pass`, `skipped`, `excepted` | no | an excepted failure is covered by a dated exception with a reason |

The expired-exception result (`exception_expired`) is a `fail` of severity low,
so it counts only with `--fail-on low` or `--fail-on info`.

The exit code depends on the current results only, never on the comparison with
the last run: a timer that runs `check` every few hours sees exit 1 for as long
as the host stays bad. The comparison decides what is worth a notification.
Precedence: 3 wins over 4, 4 wins over 1, 1 wins over 0. Exit code 3 wins over
everything: if the state could not be handled, the run is not reliable, even
when the report (which is still printed) shows findings, and nothing is sent.
Exit code 4 wins over 1: while the host stays bad, 1 is what every run exits
with and says nothing new, whereas 4 says that an alert did not arrive. The
report was printed in both cases, and the next run repeats the checks' verdict. The
`exit_code` in a report is the one decided before the state is saved; a state
that cannot be saved is found after the report was written (see "State"), so it
is told on stderr and the process exits 3 although the report says 1 or 0.

## The comparison with the last run

Per check the report lists, in the order of the checks:

- `new_failure`: the check fails now and did not before (from `pass`, `skipped`,
  `excepted`, `warn` or `error`);
- `fixed`: it failed and passes now;
- `status_change`: every other change of status (`pass` to `error`, `fail` to
  `warn`, `excepted` to `pass`, ...);
- `severity_change`: the check has the same status (`fail`, `warn` or `error`) in
  both runs and another severity, for example because a configuration override
  changed it; it is an alert when the severity went up and the status counts
  toward the exit code (see above), since a failure that was below `--fail-on`
  can have crossed it;
- `check_added` and `check_removed`: the catalog gained or lost the check;
- for a check that is `fail` (or `warn`) in both runs: `subject_new` and
  `subject_gone` for items that appeared or disappeared, `hidden_new` and
  `hidden_gone` for items that did but that the check does not list, and
  `set_changed` for a list too long to compare item by item (see below);
- the checks that keep failing or warning unchanged ("still failing", "still
  warning").

A change is marked as an alert (worth a notification) when a check starts to
fail or to be in `error`, when a new check is failing or in `error`, when a
failing check has a new item (named, or counted as `hidden_new`) or a changed list that is too long to compare (`set_changed`), when a failing check or one
in `error` gets a higher severity, and when an `authorized_keys` check starts to
warn, is new and warns, or has a new warn item. That last one holds also while the
check keeps failing or keeps being in `error` (see below).
Everything else (fixed, gone items, a status change to `skipped`, `excepted` or
a `warn` of another check) is reported without the alert mark.

Three rules keep the comparison honest:

- An `error` is a partial picture: the check could not see everything. Its
  evidence is never compared item by item; the change of status is reported once.
  The one exception are the warn items of `authorized_keys` (next point): while the
  check stays in `error`, a new one is reported, and none is reported as gone.
  This leaves one gap: after an `error` that could not examine the keys, the next
  run in `error` has no list to compare with, so a warn item that came up in
  between is never reported as new while the check stays in `error`.
- The warn items of a failing `authorized_keys` check (an expected key that is
  missing, a line or file that could not be read, an `AuthorizedKeysCommand`, see
  [checks.md](checks.md)) are not in its evidence, but the state keeps them as a
  second list, compared with the rules of the next point: while the check stays
  `fail`, a new warn item is `subject_new` (or counted in `hidden_new`), an alert,
  and a removed one `subject_gone`, no alert. These changes are written as changes
  of warnings (`new warning`, `warning gone`, `the warnings changed`; in JSON
  `"warning": true`), and the hidden warnings are counted apart from the hidden
  failing items. An item that moves between the
  failing and the warn items is gone from one list and new in the other. When the
  status changes, the change of status is reported as for any check. A run that did
  not record the list (a state file of an older version, or an `error` in which the
  keys could not be examined at all) is compared without it: the first run after an
  update reports nothing about warn items that were already there. The status, the
  exit code and the exceptions of the check do not depend on any of this.
- A check that has more than 100 items lists the first 99 sorted by subject and a
  marker "(N more not shown)"; an item a check keeps listed (see
  [checks.md](checks.md), `trustedusercakeys`) takes the place of the last of
  them. The marker is not an item: a change of N never
  produces new or gone subjects. Besides the 99 items the state keeps the
  complete list as a set of keys (the SHA-256 of each subject as the check
  produced it, sorted, without duplicates) and a digest of that list, so two runs are compared as sets and not
  by what happened to be listed. The failing set of a check is its keys without
  the keys of the items an exception covers. A list that is not cut is its own
  set, so a cut and a complete list compare like any other pair:
  - Both sets have at most 10,000 keys: the difference is exact. A key that is
    new in the failing set is `subject_new` (an alert) when its subject is among
    the items listed, and otherwise counted in one `hidden_new` change with the
    exact number (also an alert); a key that left it is `subject_gone` or counted
    in one `hidden_gone` (no alert). For example, a listener below the cut stops
    and a new one starts above it: `subject_gone` for the first and `hidden_new` 1
    for the second, although the total is the same. A subject that the report
    has to escape, redact or cut for display is still compared by the subject the
    check produced, not by its display text (see below).
  - A set has more than 10,000 keys: its keys are not stored, only its total and
    the digest. Equal digests mean the same list. Different digests are one
    `set_changed` change with both totals, an alert: that something changed is
    certain, which items is not told.
  So the limits are: the report names up to 99 items, counts exactly up to
  10,000, and detects any change above that. An item that appeared and went away
  between two runs is invisible, as it is for any comparison of two runs. An
  exception only marks the items that are listed; an excepted item that falls out
  of the listed part (because new items sort before it) is a failing item again
  and is reported as new.

Items are compared by the SHA-256 of the subject the check produced, and every
check produces the raw subject: the listener address and port, the file path of
`cert_expiry`, the glob of `file_age`, the mount point of `disk_usage`, the TCP findings and container
names and ids of `docker_exposure` and `docker_health`, the unit names of `failed_units` (an escape such as `\x2d` stays as systemd writes it), the path, pattern and line warnings and key
fingerprints of `authorized_keys`, and the package names of `security_updates`.
Only what is shown is cleaned: the report, the state and the notifications
redact secrets, escape control characters and cut long names. So two subjects
that look the same after that (they differ in a control character, say, or only
past the length the report shows) are still two items, and swapping one for the
other is a change.

## State

The state is `state.json` in `state_dir` (default `/var/lib/keepwatch`): JSON
with `schema_version` (4; files of version 1 to 3 are not read), the time of the
run, the record of a failed delivery (see [Notifications](#notifications)) and, per check, its id, kind, status, severity and items (hash and cleaned,
redacted subject, and whether an exception covers it). For a check whose list was
cut it also holds the total, the sorted key list (up to 10,000 keys) and the
digest described above; the stored keys must be sorted, unique, hash-sized, match
the digest and include every stored item, otherwise the file is not used. A
failing or partly seen `authorized_keys` check also has `warnings`: its warn items
with their own total, keys and digest, under the same rules; an empty list says
there were none, a missing field that they were not recorded. A keepwatch that does
not know the field does not use a file that holds it: after a downgrade it starts
with a new baseline. It holds
no evidence detail text and no summaries, and nothing from a subject that is not
already in it as displayed. A key set costs 72 bytes per key in the file; the
largest state keepwatch can write (every check capped and full, with the longest
subjects, except two that list at most 50 and 500 items, and the warn list of
`authorized_keys` full as well) is 17.3 MB; the limit below is 24 MiB.

keepwatch runs as root and the state decides what the operator is told, so it is
checked:

- `state_dir` is cleaned with `filepath.Clean` and must be absolute. It is created
  with mode 0700 if it does not exist; otherwise it must be a real directory (not
  a symlink) owned by root or the running user that group and other cannot write
  to. Ancestors above it are not examined by `check` itself (known limit of a run by
  hand): they must be root-owned. `install` and `doctor` do examine them, see
  [Where the paths must lie](install.md#where-the-paths-must-lie).
- The state file is opened without following links and checked on the open
  descriptor: a regular file of at most 24 MiB, owned by root or the running user,
  not writable by group or other.
- It is written atomically: a temporary file in the same directory (created
  exclusively, mode 0600), flushed, renamed over `state.json`, then the directory
  is flushed. If a step fails, the previous file stays and the temporary file is
  removed.

Recovery. A missing state file is a first run: a baseline, no changes are
reported. A state file that is a symlink, foreign-owned, group- or
other-writable, too large, truncated, not valid JSON, of another schema version
or invalid is reported as a warning (stderr and in the report) and the run is a
new baseline (this includes a file of an older schema version, which has no key
sets to compare with: the first run after an upgrade to a new schema version is a
baseline, and an older keepwatch that finds a file above its own, lower size limit
starts with one as well); it is never an abort and never a silent "nothing changed". The
file is replaced at the end of the run, so nothing needs repairing; to start from
scratch, delete `state.json`. A state directory that cannot be trusted (or a
state that cannot be saved) is different: the report is still printed, state is
not read or written, and the exit code is 3, because the next run could not be
compared reliably.

Before the comparison, keepwatch checks the state it built from this run for
consistency: for each check with a key set, the digest is hash-sized and no
more items are listed than the total; and (for sets small enough to list their
keys) the keys are sorted, unique and hash-sized, the total and the digest match
them and every listed item is in the set. This cannot fail on a correct
build; if it does, it is a defect in keepwatch, not a property of the host. The
run then takes the same path as an unusable state directory: the report is still
printed, no changes are reported, a warning names the check and the rule (never
a subject), the stored state is left as it was and the exit code is 3.

The report is built first, written to stdout, then (with `--notify`) the
notification is sent, and only then is the state saved. A report that could not
be written (a closed pipe, a full disk) therefore leaves the state as it was: the
next run reports the same changes again instead of losing them, and the exit code
is 3. A notification that could not be delivered leaves the snapshot as it was too
(see [Notifications](#notifications)). A failed save cannot be part of the
report any more; it is a warning on stderr and exit code 3.

The state is written after a successful run, never after an interrupted one. A
manual `keepwatch check` counts as a run: it moves the "previous run" forward,
so a scheduled run after it reports changes only since that manual run. Use
`--no-state` for a look that must not do that.

## Notifications

`keepwatch check --notify` sends one message per run to an
[ntfy](https://docs.ntfy.sh/) topic, and only when there is something to tell.
ntfy is the only channel of stage 0. Nothing else is ever contacted: keepwatch has
no telemetry, and the address comes from the configuration only.

```yaml
notify:
  ntfy:
    url: https://ntfy.example.com        # the server, not the topic
    topic: keepwatch-alerts              # 1-64 characters of A-Z a-z 0-9 _ -
    token_file: /etc/keepwatch/ntfy.token  # optional, an access token (tk_...)
```

The message is posted to `<url>/<topic>` (a path prefix in `url`, for a server behind a
reverse proxy at `/ntfy`, is kept). `url` must be https, or http for a loopback host,
and holds no credentials, query or fragment; a bad `url` or `topic` is a configuration error
(`config check` finds it), and `--notify` without `notify.ntfy` is exit code 3 before any check runs. The token is read from
`token_file` every time a message is sent (through the same checks as at load time:
regular file, mode 0600, owned by the running user, no symlink) and goes only into the
`Authorization: Bearer` header; a token with a space, a control or a non-ASCII
character is refused. `token_file` is optional for a server that accepts anonymous
publishing.

**What is sent when.** The decision is made from the comparison with the last run
(the report's counts), never from the exit code: the exit code says that something
fails now, not that something changed.

| Run | Sent |
|---|---|
| first run, or the previous state was not usable | one notice: the counts and the open findings (`fail`, `warn`, `error`; for `fail` and `warn` up to three subjects, for `error` none) |
| at least one change is an alert (see "The comparison") | one message with the alerts, then the other changes (fixes, items that are gone), then the checks that keep failing |
| only changes that are not alerts (a fix, an item that is gone), or none | nothing; the state moves forward |
| the last delivery failed, whatever else happened | one message that says so, with the changes since the last delivered report |
| the state could not be used (exit 3) | nothing |

At most one message per run, so a timer that runs every few hours sends at most that
many messages a day, however many things change. A check in `error` is one change of
status; the evidence of an `error` is never listed item by item. `authorized_keys`
adds one thing: while it stays in `error`, a new warn item is a further alert (see
[The comparison with the last run](#the-comparison-with-the-last-run)). If the delivery
of a baseline notice fails, the first state is stored with a `delivery` record of kind
`baseline`; the next run with `--notify` sends the open findings of that run again as a
"first report" (not the changes since a snapshot, because nothing was ever delivered),
and keeps doing so until a delivery works.

**The line of a check that turns to `fail` names what failed.** For a `new_failure` and for
a `check_added` whose status is `fail`, the line ends, after the text it always has, with
the first three failing subjects that the report lists, in its order, each in a code span of its own, and with
"and N more" when there are more:

```
- ` network.listeners ` (` medium `): ` now failing (was pass) `: ` tcp/0.0.0.0:1 `, ` tcp/0.0.0.0:2 `, ` tcp/0.0.0.0:3 ` and 2 more
```

N counts all failing subjects of the check, also the ones that a cut list (more than 100
items, see "The comparison with the last run") does not show, without the ones an exception
covers and without the named ones: 150 failing subjects give "and 147 more". A subject that
is listed twice is named and counted once. A listed subject that an exception covers is
neither named nor counted. A check without evidence, and one whose listed subjects are
all excepted, keeps the line without a name. The marker "(N more not shown)" of a cut list
is never named. Results that share a check id (`exception_expired`) give one line with
the subjects of all of them. A check that turns to `error` or `warn`, a
`severity_change` and every other change name no subject (`subject_new` names its own
one), and neither does the report, the history or the weekly report: the names are in
this message only. Every name is redacted and its control characters are escaped before it is cut to 200
characters, so that a secret that the cut would split is never sent in part. The longer
lines use up the body sooner; a line that does not fit is left out and counted (see below).
The first-run message is not changed: its "and N more" counts the listed subjects.

**Every string of a message is cut at 200 characters** (whole characters, with `...`), so
that one long subject cannot use up the body, and the alerts are listed with the highest
severity first. A line that does not fit any more is left out and counted ("N more lines
not shown"), so it is mostly the low ones that are missing; with several critical checks and
long names it can be a critical one. The counts in the title and heading are always the real ones.

**Use `--notify` for every run that is supposed to tell.** A run without `--notify`
(a manual `keepwatch check`, a script) moves the snapshot forward like any other run, so
the alert-worthy changes it finds are consumed: the next scheduled run with `--notify`
compares with that snapshot and does not send them. When `notify.ntfy` is configured, such
a run says so on stderr ("moved the state forward past N alert-worthy changes that no
notification will tell"). Use `--no-state` for a look that must not do that.

**A signal during the delivery of `check --notify`** (SIGINT, SIGTERM) is an interrupted run like
one during the checks: exit code 3, nothing is stored, the next run reports and sends the same
changes. If the message had already reached the server, it arrives twice; it is never lost.
For `report --weekly --notify` a signal during the delivery counts as a failed delivery (exit
code 4, a weekly failure is recorded).

**Priority and tags.** The priority is that of the highest severity among the alerts
(baseline: among the `fail` and `error` findings): critical 5 (urgent), high 4, medium
3 (default), low 2, info 1. The weekly report has priority 3 (2 when nothing is open).
Tags are fixed words: `keepwatch` plus `rotating_light` (high or critical),
`warning`, `information_source` (baseline) or `calendar` (weekly report). The title is
`keepwatch <host>: N alerts` and the like, in printable ASCII (anything else becomes
`?`, which also keeps a line break or a header out of the title).

**Markdown.** The body is Markdown and is sent with the header `Markdown: yes`. ntfy
renders it only then. Checked against the sources of ntfy (server main at
v2.37.2, web app, Android app): the server does not interpret the body; the web app
renders it with remark-parse 9 (CommonMark, micromark), without the GFM extensions
(so no tables and no autolinks) and without raw HTML (a tag in the source is not
rendered, links and images get a protocol check); the Android app uses Markwon 4.6.2
(commonmark-java) with the image, linkify, table and strikethrough plugins. The
argument of [Output safety](#output-safety) therefore holds for ntfy: everything that
comes from the host or the configuration is put into a code span whose fence is longer
than any run of backticks in it, and nothing outside a code span is anything but bold
words, list markers, numbers and fixed phrases; a link, an image, HTML, a heading, an
`@` or a line that starts a block cannot be made out of evidence. One thing stays:
the Android app's linkify plugin acts on running text only and not on a code span
(Markwon 4.6.2: the listener is fired by the text visitor, not by the code visitor), and
ntfy shows the text of a message
to everybody who can read the topic: on an open server the topic name is the only
secret, so use a long one or an access token. No table is used, because the web app
does not render them. A body is cut at 3,600 bytes (ntfy's limit is 4,096; a longer body
would be turned into an attachment) with a line that says how many lines were left
out; the numbers in the heading are always the real ones.

**Redaction.** Every string of a message, the title included, goes through the
redactor (built-in patterns plus `redact.patterns`, control characters escaped) before
it is sent, the same as in the report. A message holds names of checks, item subjects
as the report shows them, counts, statuses and severities; never evidence detail, a
summary, a file content or a command line.

**The HTTP client.** It uses no proxy from the environment (`HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY` are ignored: the token would travel through whatever they name; there is
no proxy setting), verifies TLS certificates (TLS 1.2 or newer), does not follow
redirects (a redirect could take the token to another host: it is an error, and the
`url` in the configuration should be the final address), keeps no connection between
runs, times out after 15 seconds per request and reads at most 64 KiB of an answer.
There is one retry after 2 seconds, and only for a network error, a timeout, a 5xx or
a 429; a `Retry-After` of up to 30 seconds is waited for, a longer one means no retry
in this run but is carried by the error and honoured by the watch daemon instead: a
failed incident attempt then waits for its retry gap raised to the asked-for time,
never past the bound `max(watch.notify.per_incident_interval, 30s)`, so a server can
hold back a failing incident's retries by at most that long and can never silence them.
Other 4xx answers (a refused token, an unknown topic) are not retried.
Error messages name the status and ntfy's own error text, never the topic or the token
(a network error names the address and port that could not be reached, as the system
reports it, which is the server you configured).

**When a delivery fails.** The exit code is 4, and the snapshot in `state.json` is not
moved forward: it is stored again as it was, with a `delivery` record (time, number of
failed runs in a row, kind, a short redacted reason). The history is not written
either. The next run therefore compares with the last snapshot whose changes were
delivered and reports the same changes again, together with "last delivery failed",
in the report (a warning), on stderr and in the message. The record is cleared when a
message is delivered. Without `--notify`, a run does not move a snapshot that holds
undelivered changes forward either (it says so on stderr), because that would mark
changes as seen that nobody was told; `--no-state` is the way to look without
touching anything. If the state cannot be saved after a successful delivery (exit
3), the next run tells the same changes a second time. Delivery is at least once.

## Weekly report

```sh
keepwatch report --weekly [--config FILE] [--format text|markdown] [--notify]
```

The digest of the open findings of the last run (from `state.json`, per check: status,
severity and up to three subjects) and of the changes of the last 7 days (from the
history, newest first, at most 25 lines, alerts marked). It runs no checks. Without
`--notify` it is printed (text, or Markdown); with `--notify` it is sent to ntfy (the
Markdown form, priority 3) and the command prints one line. A state or history that
cannot be used is a warning on stderr and a note in the digest, never an abort (an
untrusted state directory is exit code 3). A weekly report that cannot be delivered
is exit code 4 and a `delivery` record of kind `weekly` in the state (unless there is
a record already: the one about undelivered changes is the more important); the next
`check --notify` mentions it. `report` without `--weekly` is not implemented (exit
code 3).

## History

`history.json` in `state_dir`, next to `state.json`, written by `check` when it moves
the state forward (not with `--no-state`, not when a delivery failed): the last 60
runs and per run the changes of the comparison (kind, check id, severities, statuses,
the cleaned and redacted subject, counts, alert mark, warning mark; at most 100 per run, the rest
is counted), nothing from evidence or summaries. A baseline run is recorded without
changes. The file follows the rules of the state file (real directory owned by root or
the running user, no group or other write, no symlink, regular file of the right owner
and mode, written to a temporary file and renamed) with a limit of 8 MiB: an ordinary
full history (60 runs of 100 changes) is about 1.7 MB, and when hostile subjects would take it past the limit
the oldest runs are dropped. It is a convenience, not a source of truth: a history that
cannot be read or written is a warning on stderr and does not change the exit code; an
unusable file is replaced by the next write. A `check` and a `report` that run at the
same moment are not coordinated, for `history.json` and for `state.json` alike (known
limit, like two `check` runs; there is no lock). `report --notify` narrows the window for
the one write it makes: it reads the state again right after a failed delivery (which
can be a minute after it first read it) and records the failure only if the snapshot and
the record are still the ones it started with, otherwise it only warns. What remains is
the time between that read and the rename.

## The watch daemon

```sh
keepwatch watch [--config FILE] [--notify]
keepwatch incidents [--state open|acked|closed|all] [--format text|json]
keepwatch incident show|ack|close <id> [--note TEXT]
keepwatch audit verify
keepwatch audit show [--kind K] [--incident ID] [--since T] [--format text|json]
```

`keepwatch watch` is the long-running part of stage 1. Where `check` looks at the
posture of the host at a point in time, the daemon follows the journal and turns
what it sees into incidents. It needs `watch.enabled: true` (see
[Configuration](configuration.md#watch)); `keepwatch install` installs and starts it
as its own systemd service, see [The watch service](install.md#the-watch-service).
By hand it runs in the foreground until SIGTERM or SIGINT (exit 0). It exits 1 when
another `keepwatch watch` holds the lock of `state_dir` or when the daemon stopped on
an error (the journal could not be followed again, the audit log is full), and 3 when
the configuration, `state_dir`, a file in it or the audit log cannot be used (also
`watch.enabled: false`, and `--notify` without `notify.ntfy`). Only exit 0 is a clean
stop, so `Restart=on-failure` starts it again after a failure, and
`RestartForceExitStatus=SIGHUP SIGPIPE` after a death by one of those two signals
as well, which systemd would count as a clean end.

### What it reads and writes

It reads the journal through `journalctl --follow`, the one program it is allowed to
start, and the state file `state.json` that `check` writes. From the configuration it
takes the `watch` section, `authorized_keys.expected`, `notify.ntfy` (with `--notify`)
and `redact.patterns`. It writes only in `state_dir`: `incidents.json`, `audit.jsonl`,
`cursor` (how far the journal was read), `login-baseline.json`, and the requests it
consumes in `requests/`; `watch.lock` keeps a second instance out.

The daemon is the only writer of those files. The commands `incidents`, `incident
show` and `audit` only read them, and `incident ack` and `incident close` do not
change an incident themselves: they hand a request to the daemon (see
[Acknowledging and closing](#acknowledging-and-closing)).

### The five rules

Each rule turns journal lines into signals. A rule counts a line only when journald
vouches for its sender (sshd as root in the ssh service, PID 1 as root for systemd
lines, the kernel transport for kernel lines), so a local user cannot make the daemon
count a forged line, and a name a user can choose inside a genuine line does not decide
which unit or address a signal is about.

| Rule | Fires when | Severity | Notifies |
| --- | --- | --- | --- |
| `ssh_brute_force` | one source address (IPv6: one /64) causes `watch.ssh_bruteforce.threshold` sshd failure lines within `watch.ssh_bruteforce.window` | high | yes |
| `restart_loop` | systemd schedules `watch.restart_loop.threshold` automatic restarts of one unit within `watch.restart_loop.window` | medium | yes |
| `oom_kill` | the kernel or systemd reports a kill by the OOM killer (the several lines of one kill give one signal) | high | yes |
| `login_anomaly` | after the learning phase, a successful sshd login from a source address or key that the baseline does not know | high | yes |
| `posture` | a new run of `check` in `state.json` shows an alert-worthy change against the run before | the change's own | never |

`ssh_bruteforce.threshold` counts sshd failure lines, not login attempts, and one
attempt writes one to three such lines: an unknown user, for example, gives an `Invalid user` line
and a `Failed password for invalid user` line, and a refused connection can add a
`[preauth]` close line. A threshold of 5 is therefore reached after as few as two
attempts, and after five at most.

**Learning phase.** The login rule learns for `watch.learning_period` (default `7d`)
from the first start. In that time a successful login from an unknown source is added
to the baseline as an `info` finding that does not notify. After it, a login from a
source or key the rule does not know raises one high notifying signal and is then
added to the baseline, so it alerts once. Keys listed in `authorized_keys.expected`
count as known from the start. The baseline is saved in `login-baseline.json`, so a
restart does not start the learning again. A baseline that cannot be trusted (corrupt,
over its size limit, an unknown schema version) is set aside as
`login-baseline.json.bad` and replaced by an empty one without a learning phase, so
every login from an unknown source notifies until it is learned; the daemon audits the
reset and sends a notice. A login line whose user and address cannot be told apart
(a certificate ID can carry text that looks like the address part) raises one high
signal and learns nothing.

**First start at now.** Without a saved cursor, the daemon starts at the end of the
journal: lines written before the first start are not read, so there is no backlog and
a new install does not alert on history. After that, every start continues after the
last line it handled.

**Posture.** `posture` polls `state.json` about every 30 seconds. The first state it
sees is its baseline and opens nothing; new problems show from the second run on.
Posture incidents are recorded but never notified: `check --notify` stays the one path
that notifies about posture. The baseline is in memory, so a problem that came up while
the daemon was down, or across a restart of the daemon, is not turned into an incident;
`check --notify` still reports it.

**Closing when fixed.** Each posture incident remembers which check it is about and,
for a new item of a check, which item (as hashes, not as text). Every run the daemon
reads for the first time, the baseline after a start included, is compared with the
stored incidents, once per run:

- When the check passes, every open or acked incident of that check is closed: the
  check's own incidents, those of its items and the pending-updates incident of a
  `security_updates` check.
- When the check still fails or warns, the incident of an item is closed once the item
  is no longer in the check's complete list, nor in the list of its recorded warn
  items (`authorized_keys`). An item an exception covers still counts
  as there. A list too long for keepwatch to keep all its keys proves nothing, and an
  item whose display text was not unique (two items that show alike) has no item of
  its own: its incident closes only when the check passes.
- A check in `error`, `skipped` or `excepted`, a check that warns or fails as a whole,
  and a check missing from the run close nothing of that check, except item incidents
  as above. The pending-updates incident closes only when no package is pending.

Because the comparison is between the stored incidents and the run, a fix made while
the daemon was down closes its incident on the first poll after the start. Each close
is written to the audit log as `incident_close` with its reason ("the check passes" or
"the item no longer fails"); closes beyond the audit budget of the `posture` rule are
counted in its count record. None is notified. A signal still waiting in the posture
queue for a problem that a newer run shows as gone is dropped and counted in the
audit log (`input_error`), so it does not open or reopen an incident afterwards. A
closed incident reopens on the next signal of the same problem, as before.

Posture incidents stored by a keepwatch before this (no scope stored) are not closed
this way: they close after 7 days without a signal or by hand, unless a new signal of
the same problem gives them a scope first. The new fields make the incident file
unreadable for keepwatch 0.5.0, which refuses keys it does not know: to go back, restore
a backup of `incidents.json` from before the upgrade, or remove the file (the open
incidents are then lost).

The pending packages of a `security_updates` check are one posture incident per
check, whatever the package names are: its subject is the check id, and a later run
with other new packages updates the same incident (count, last-seen time, title and
summary). The summary says what the last run with new packages brought, not what is
pending in all: "3 new packages pending: a, b, c" (singular "1 new package pending:
a"), the first ten names, then "and N more". When the check turns to `fail`, every
failing package is new. After that, each new package is named, and new packages that
a cut list does not name are counted without a name. For a list too long to compare
item by item the number of new packages is not known: the summary then says that the
pending packages changed and gives the totals before and after (excepted packages
included), and names none; such a list gives a signal on every change of its set.
Listed packages an exception covers are neither counted nor named; when the check
turns to `fail`, packages that a cut list does not show are counted. Three things
follow:

- A run in which packages only disappear (in a list that can be compared), or in
  which the check warns, gives no signal. The incident then keeps its text and stays
  open until the check passes (see Closing when fixed), until it is closed by hand or
  after 7 days without a signal. `keepwatch check` shows what is pending now.
- An acked incident stays acked when new packages come. Close it after the updates
  are installed, and the next new package reopens it.
- A check that goes to `error`, a changed severity and every other kind of check give
  one incident per change. A check that goes from `error` to `fail` counts as pending
  packages.

Incidents that an earlier version opened for pending packages (one per package, or
for the check turning to `fail`) get no further signal and have no scope: they are
closed after 7 days without a signal or by hand.

### Incidents

Signals with the same fingerprint (the rule and what it is about) belong to one
incident. An incident has a short id, a state, a severity, a count, and the times it
was first and last seen.

- A new signal opens an incident (`open`). A further signal of the same fingerprint
  updates the count and the last-seen time; it does not notify again.
- `incident ack` moves an open incident to `acked`: someone knows. `incident close`
  moves an open or acked incident to `closed`. Nothing moves a closed incident back by
  request.
- A signal for a closed incident reopens it, counts the reopening and, for a rule that
  notifies, notifies again.
- An open or acked incident that gets no signal for 7 days is closed by the daemon.
- An open or acked posture incident is closed by the daemon when a run shows its
  problem is gone (see Closing when fixed).
- At most 500 incidents are kept. When the store is full, closed incidents go first,
  then the least severe; a signal never pushes out a more severe open or acked
  incident, it is refused and the refusal is audited.

`keepwatch incidents` lists them (`--state` filters, `--format json` for scripts),
`keepwatch incident show <id>` prints one. For a closed incident `incident show` says
how it was closed (`closed by`, and `closed_by` in the JSON of both commands): `request`
(by hand), `idle` (7 days without a signal), `fixed` (a run showed the problem is gone),
or `unknown` for an incident closed before keepwatch stored the reason. Both only read `incidents.json`, and text
output escapes control characters like every other output (see [Output
safety](#output-safety)). An unknown id exits 1, an unusable `state_dir` or incident
file exits 3.

### Acknowledging and closing

`incident ack <id>` and `incident close <id>` check the id and the state against
`incidents.json`, then drop a small request file into `state_dir/requests/`; `--note`
adds text to it. The running daemon applies the request within one housekeeping pass
(about 30 seconds), records it in the audit log and removes the file. The commands
exit 0 when the request was handed over, not when it was applied. They exit 1 for an
unknown id or a state that does not allow the change.

The request directory and its files follow the trust rules of the state file (real
directory, owned by root or the running user, no write for group or other, files with
no permission bit beyond `0600`). A request that fails a rule, names an incident that no
longer exists, or asks for a state the incident already has, is not applied; the daemon
audits it as `request_rejected` with the reason and removes it. At most 100 request
files are looked at per pass. Without a running daemon, requests wait in the directory;
the daemon applies them at its next start.

### Notifications

With `--notify`, the daemon sends the incident of a notifying signal to the topic
configured in `notify.ntfy` (see [Notifications](#notifications) for the client). The
message holds the cleaned title and summary of the incident, its id, severity and
counts. Without `--notify` the daemon records incidents and nobody is told, which is why
`install` adds `--notify` to the watch service exactly when `notify.ntfy` is configured.

Delivery never holds the daemon up. The notifications wait in a queue of
`watch.notify.queue` messages and are sent by a worker of their own, and three limits
apply:

- one notice per incident within `watch.notify.per_incident_interval` (default 1h);
- `watch.notify.global_per_minute` notices per minute (default 6), counted twice:
  `login_anomaly` has a window of its own, all other rules share a second one, and
  neither can use the other's, so up to twice the value can be sent per minute;
- a full queue.

A full queue refuses a notification: the incident stays unnotified and is retried after
the pacing gap, also for `login_anomaly`, so `watch.notify.queue` should hold at least
what both windows admit (twice `global_per_minute`).

A notification that hits the limit per incident is dropped and the incident counts as
notified. One that the global limit holds back stays unnotified: the housekeeping pass
sends it once its window has a free slot, `login_anomaly` first, then the longest
waiting first, and a new incident does not take a free slot of that window ahead of
those waiting (except a `login_anomaly` the full incident store refused: it cannot wait
and would be lost). That backlog ends: an incident that is not `login_anomaly` and has been
held back for more than one hour when its turn comes is marked as notified without a
message, and one `notify_dropped` record per pass says how many were given up.
`login_anomaly` incidents are never given up. The hour starts over after a send that was
accepted and then failed: it counts again from when the limit next holds the incident
back. What is held back is kept in memory, so a restart of the daemon starts that hour
over too. After a restart the waiting order is only known after the first housekeeping
pass, so until then a new incident can take a free slot first. A dropped or held-back
notification is audited as `notify_dropped` with the reason, once per reason and minute
with a count; a held incident is counted once, not on every retry.

A notification that fails (a network error, a 5xx, a 429) is not lost: the daemon
retries an incident that still wants a notification on its housekeeping pass, with
doubling gaps up to the per-incident interval, and honours a `Retry-After` of the server
up to that bound. Notices about the daemon itself (an audit log repaired after a crash,
a spool that is full, an audit log at 80 % or full, a login baseline that was reset) are
sent first and are not counted against the global limit. An `ack` or `close` stops a
retry that was still pending.

### Audit log

Every step of the daemon is recorded in `state_dir/audit.jsonl`: starts and stops,
incident opens, updates, reopens, acks and closes, notification results and drops,
rejected requests and inputs the daemon refused. The log is append-only, one JSON object
per line, and each record carries the SHA-256 of its own canonical bytes and the hash of
the record before it. The daemon writes with an `fsync` per record and does not run
without auditing: when the log cannot be written, it stops. The text of a record is
cleaned (see [Output safety](#output-safety)) before it is written, and the summary of
every record but the terminal one is cut to 512 bytes.

```sh
keepwatch audit verify
keepwatch audit show --kind incident_ack --since 2026-01-01T00:00:00Z
```

`audit verify` reads the log from its first byte and exits 0 with the number of records
and the hash of the last one, 1 with the first broken sequence number and the reason,
or 3 when the log cannot be read. `audit show` prints the records that match `--kind`,
`--incident` and `--since` (RFC 3339), after checking the chain on the way; it stops at
the first break. Both read a snapshot of the log up to its last complete line, so a
record the daemon is writing is not reported as a broken chain, and neither repairs
anything.

**What `verify` proves, and what it does not.** It proves that the file is a consistent
chain from its first record, in order, with no byte changed, inserted, removed or
reordered inside it without recomputing the hashes. It does not prove:

- That the end of the log is complete. A log cut off after a record is again a valid
  chain, and `verify` says so every time it passes. The protection is a copy of the
  record count and the last hash kept off the host, which keepwatch does not yet do for
  you: keep the two values from a run of `audit verify` somewhere else and compare.
- Who wrote it. The hashes are not keyed. Whoever can write the file can rewrite all of
  it with a consistent chain.
- What a torn region was. After a crash the daemon accounts for the bytes after the last
  intact record with one `audit_recovered` record that names their offset, length and
  hash. A crash and bytes someone put there look alike, so the daemon sends a notice
  for every recovery.

**Records that are about the journal.** `cursor_reset` is written when `journalctl`
refused the saved cursor as malformed; the daemon starts again at now, without a
backoff, so the lines between are not read. `journal_gap` is written when the first
line after a restart does not follow the saved cursor: journald numbers the entries of
all its files from one counter, and a number that is not the saved one plus one means
entries may be missing or the journal files were replaced. It does not notify. The
record counts the missing entries only when the sequence id is the same and the number
is further ahead. On a host with systemd 249, journald starts its files with a new
sequence id and number 1 after it was killed, without losing an entry, so a
`journal_gap` after a journald crash is no proof of a loss there.

**A full log.** The log has a size limit (256 MiB). The daemon sends a notice at 80 %
and, at the limit, writes one last record and stops (exit 1). Nothing rotates or
deletes the log. Stop the daemon if it runs, run `audit verify` and keep its count and
last hash with the file, move the file out of `state_dir` (do not truncate it in
place) and start the daemon: it begins a new log from record 1. The two files are
separate chains, verified separately.

The flood of records that a hostile local user can cause (by making the host log lines)
is bounded: per rule and minute the daemon writes at most 10 incident records, counts
the rest into one record, and writes at most one update per incident.

### Limits of the daemon

- The lock covers watch instances only: two `keepwatch watch` on one `state_dir` cannot
  run, but `check` and the timers are not coordinated with it or with each other
  (see [History](#history)).
- Thresholds count lines, as described under the rules.
- A group kill of the OOM killer (`memory.oom.group`) is recognised by its place in the
  journal: the `Killed process` lines that follow a `Tasks in ... are going to be killed`
  line belong to the group and give no signal of their own. For a group outside the
  user slices (a system unit, a container), a `Killed process` line of another victim
  that follows the group's lines directly, without a kill summary of its own, is taken
  as part of the group. That happens only while the kernel's limit on those summaries
  (ten per five seconds) is used up. systemd's own line for a unit is never part of a
  group, so a unit's kill is still reported then.

The complete list of what the guarantees do not cover is in the [knowledge bundle](okf/limit-known-limits.md).

## Output safety

Text in a report comes from probes and can carry what a local user chose (a
container name, a mount point, a file path) or a secret that someone put in a
command line. Every string of a report is cleaned before it is printed, whatever
the format:

1. secrets are replaced with `[REDACTED]` (see [Redaction](#redaction));
2. control characters are escaped into visible sequences: C0 controls and DEL
   (`\n`, `\r`, `\t`, `\x1b`, ...), C1 controls (`\u0085`), Unicode format
   characters including the bidirectional overrides, zero-width characters and
   the byte order mark, line and paragraph separators (`\u2028`), the right-to-left override (`\u202e`), characters
   that draw nothing and could make two names look alike (the Hangul and Khmer
   fillers such as `\u3164`, the combining grapheme joiner `\u034f`, the braille
   blank `\u2800`, the variation selectors `\ufe0f` and `\U000e0100`), private-use and
   unassigned code points, and bytes that are not valid UTF-8 (`\xff`), so an
   escape sequence cannot move the cursor, set a window title, forge a line,
   reverse the text or hide a difference between two names;
3. the result is cut at 2000 characters.

JSON is produced by `encoding/json` only. In Markdown, untrusted text appears
only in code spans whose fence is longer than any run of backticks in the text,
so it cannot open a link, an image, HTML or a heading; pipes are escaped in table
cells. In the text format every field is one line built by keepwatch.

## Redaction

Built-in patterns, applied before escaping, so a multi-line private key is still
one block when it is matched:

- PEM private key blocks (also one cut off before its end line);
- `name=value`, `name: value` and `"name": "value"` when the name ends in
  `password`, `passwd`, `passphrase`, `secret`, `token`, `api_key`, `access_key`,
  `private_key`, `secret_key` (also `auth_`, `signing_`, `encryption_` and
  `master_` plus `key`), `credential` or `credentials`, when it is `pass` or
  `pwd` or ends in them after a separator (`DB_PASS=`, `MYSQL_PWD=`), and
  `NAME_KEY=value` environment style (`token_file`, `passwordauthentication`
  and `bypass` are left alone). A quoted value may hold escaped quotes
  (`"a\"b"`) and a quote that is never closed runs to the end of the text. An
  unquoted value runs to white space or a NUL byte; `,`, `;` and `&` end it only
  before a further `name=` (`token=abc&x=1` keeps `x=1`), and a comma also
  before a quoted name and a colon, as in compact JSON
  (`{"token":null,"user":"bob"}` keeps `user`), so otherwise a comma, a quote or
  an ampersand in a password is taken with it;
- a name or a flag that is taken as a value asks for the value behind it, which
  is then taken too (`pwd: pwd: secret`, `{password: secret`,
  `--password`, `--passphrase` and `secret` separated by NUL bytes);
- `--password value` style flags: a quoted value is taken with its spaces.
  Quoted strings, backslash pairs and other characters that are joined without
  white space are one value, as a shell reads them (`'it'\''s x'`, `"a b""c d"`);
  a quote that is never closed runs to the end of the text at the start of the
  value and behind a quoted string or a pair, not behind plain characters. A NUL byte, as in a command line read from
  `/proc`, may separate the flag from its value; the value is then the whole
  argument, up to the next NUL, and for `--password`, `--passwd` and
  `--passphrase` it may start with `-`. A flag counts only at the start or after
  a separator, so a word such as `prohibit-password` or `x-token` is not a flag;
- a flag and its value as two elements of a quoted array
  (`["mysql","--password","secret"]`, also with single quotes and with white
  space or line breaks between the elements): what stands between the quotes of
  the value is replaced, the quotes and commas stay. As behind a NUL byte, the
  value of `--password`, `--passwd` and `--passphrase` may start with `-`. With
  white space in front of a comma and none behind it, what is glued behind the
  value is replaced too, commas and quotes included (`"--password" ,"secret","x"`);
- `Authorization:` headers with any scheme word (`Basic`, `ApiKey`,
  `Negotiate`, `Digest` with its quoted, unquoted and empty parameters, ...): a
  quoted value, or else the
  rest of the line. A header given as a quoted argument
  (`-H "Authorization: ..."`) ends at the closing quote of the argument.
  `Cookie:` and `Set-Cookie:` values: the rest of the line. The lines behind a
  header stay;
- bearer tokens;
- URLs with credentials (`scheme://user:password@host`, `scheme://token@host`);
  the credentials end at the last `@` before the host, so a password with an `@`
  in it is covered, also when host text and a space or tab, or a comma and then
  a space or tab, stand between the scheme and a `user:password`, which also
  finds every further `user:password` behind the first one in a list of
  addresses, up to an entry with two such gaps before its user and password, or
  up to an address or password that holds a `/`, `?` or `#` (a token alone
  behind such text is not covered); a word with an `@` or a redacted value does
  not end the list and is replaced with it, also a plain `name@host` on a later
  line of the same value;
- AWS access key ids, GitHub tokens (`ghp_`, `github_pat_`, ...), GitLab tokens
  (`glpat-`), API keys of the `sk-` family (`sk-...`, `sk-ant-...`), ntfy tokens
  (`tk_`), Slack tokens, Google API keys, Stripe keys and JSON web tokens.
  GitHub, GitLab and Slack tokens are found glued to the text in front of them
  (`aghp_...`); every built-in shape, the keyword rules above included, is
  found behind a terminal color (CSI) sequence.

Left in clear on purpose: the second word of `name: two words`, a flag value
that starts with `-` behind a space (`--password -x`), or, for a flag other
than the three above, behind a NUL byte or as the next element of a quoted
array, text glued behind the closing quote of a
quoted keyword value (`password="ab"cd`), what follows a comma and a quoted name
and colon (`password=a,"b":secret`), and the value of a name that is itself
taken as a value when a NUL byte stands between the two
(`pwd: password=` NUL `secret`). So is the value of a flag in an array that
stands inside a string, with escaped quotes (`[\"--password\",\"secret\"]`),
in a list without quotes (`[mysql, --password, secret]`), in a YAML block list or
behind a prefix of the quote (`[b'--password', b'secret']`), what follows a doubled
quote in a single-quoted YAML value (`'it''s secret'`),
and, in a header given as a quoted
argument with unescaped quotes of the same kind inside, what follows a
parameter that is not parted by `,` or white space
(`username="bob";response="secret"`), whose name holds another character
(`app.id="q"`), whose quoted value starts with white space or whose `=` has
white space around it. More is redacted than the secret where a secret name has
no value: it takes the next word, through further empty names
(`PASSWORD= TOKEN= USER=bob` loses `USER=bob`). The other shapes left out on
purpose are listed in `docs/okf/limit-known-limits.md`.

Redaction is best effort: it knows the shapes above and cannot know a secret that
has none. The probes keep secrets out of evidence in the first place (they print
fingerprints and counts, never file contents).

Extra patterns go in the configuration:

```yaml
redact:
  patterns:
    - 'corp-[0-9]{4}'          # the whole match is replaced
    - 'session=([a-z0-9]+)'    # a capturing group: only the group is replaced
```

Patterns see the text after the built-in rules have run. A longer built-in
value can take away the context a pattern needs: in `password=a,session: xyz`
the built-in value is `a,session:`, so the pattern `session: (\w+)` no longer
matches and `xyz` is shown. Write a pattern so that it matches the secret by its
own shape where it can.

Patterns use RE2 syntax (no backtracking, no lookahead). They are compiled when
the configuration is loaded: at most 32 patterns of at most 256 bytes, none may
match the empty string or compile to a program of more than 1000 instructions
(a large repeat such as `(a|b|c|d|e){1000}` does; the text of a pattern is
short, but its cost is paid on every byte of every field that is shown), and a
bad one is a configuration error with file and line. Text that is already `[REDACTED]` is kept as it is; a match that overlaps it redacts only the rest. A pattern whose match can run into or out of `[REDACTED]` (`D\]x`, `\w\[`, `x\[`), or that depends on the character next to one or on context (`\b`, `\B`, an optional group such as `(x)?y`), may take more text on each later pass over the same text, and a cut at the length limit inside a replacement such a pattern wrote can change on the next clean; avoid such patterns. Nothing a pattern matched is left in clear. Lists in `conf.d` files are appended to the main file's list. The redaction
function (`redact.Redactor.Clean`) is what the notification code uses as well.
