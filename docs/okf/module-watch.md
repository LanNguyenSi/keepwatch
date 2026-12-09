---
type: module
title: watch, the daemon that turns journal lines into incidents
description: The fixed order of work for one journal line, how one mutex and a request spool make the daemon the only writer, how the cursor gives at-least-once handling, and what the single-instance lock does and does not cover.
tags: [watch, daemon, journal, incidents, audit]
timestamp: 2026-12-09T12:50:31Z
sources:
  - internal/watch/daemon.go
  - internal/watch/line.go
  - internal/watch/housekeeping.go
  - internal/watch/stream.go
  - internal/watch/cursor.go
  - internal/watch/requests_apply.go
  - internal/watch/assemble.go
  - internal/journal/args.go
  - internal/posture/posture.go
  - internal/lockfile/lockfile.go
  - internal/cli/watch.go
  - docs/running.md
---

`keepwatch watch` is one process with one job: follow the journal, and for every
line decide what it means, remember it and say so. The package comment of
`internal/watch` is the contract (`internal/watch/daemon.go:1#"Package watch is the core loop"`);
`docs/running.md` ("The watch daemon") is what an operator needs. This note
collects what lies between the files.

**The order of work for one line is fixed.** `handleLine` decodes the line,
checks the cursor against the saved one for a gap, hands the event to every
rule in journal order, applies each signal to the incident store (which also
audits and enqueues the notification), saves the login baseline when the line
changed it, and only then calls the line handled
(`internal/watch/line.go:64#"d.deps.Engine.Evaluate(ev, ev.Time)"`,
`internal/watch/line.go:70#"d.saveBaseline(sigs)"`,
`internal/watch/line.go:73#"return d.handled(ev.Cursor, len(sigs) > 0)"`).
Every event goes to the rules, unfiltered, because the OOM rule needs the
kernel lines in between to know that a group kill has ended. A line that
cannot be decoded is skipped and audited at a rate limit, and the cursor moves
past it when it names one (`internal/watch/line.go:90#"journal_line_invalid"`),
so one malformed line never stops the follow.

**Single writer, by construction.** The daemon is the only writer of the
incident store, the audit log, the cursor and the login baseline
(`internal/watch/cursor.go:25#"The daemon is the only writer"`), and the one
mutex of the `Daemon` is held while a line, a notification result or a
housekeeping pass is handled, because the incident store does no locking of
its own (`internal/watch/daemon.go:515#"mu            sync.Mutex"`). The
stream callback, the housekeeping tick and the result loop of the alert worker
are three goroutines, and they take turns on that mutex. Two consequences:
a slow step under the mutex (a store write, an audit `fsync`) holds up the
journal read for its duration, and the commands `incident ack` and
`incident close` cannot write the store, because that would make a second
writer; they drop a request file and the daemon applies it
(`internal/watch/requests_apply.go:29#"func (d *Daemon) applyRequests"`).
The command side of that spool is `internal/requests`; it never opens the
store.

**The lock keeps a second daemon out, and nothing else.** `runWatch` takes the
lock of `state_dir` before it assembles the daemon, because assembling opens
the audit log and repairs a torn end of it, which a second instance must never
do (`internal/cli/watch.go:103#"lockfile.Acquire(cfg.StateDir)"`,
`internal/cli/watch.go:122#"assembleWatch(cfg, cfg.StateDir"`). The lock is an
exclusive `flock` on `watch.lock`, and `internal/lockfile` states the limit
itself: `check` and the timer services stay unlocked
(`internal/lockfile/lockfile.go:18#"Only watch takes this lock"`). A `check`
that moves `state.json` while the daemon runs is therefore legal; the posture
source reads that file read-only and tries a load that raced a save once more
(`internal/posture/posture.go:43#"A load that races with a save is tried once more"`).

**At least once, never lost, and why that is enough.** Only handled lines move
the cursor, and the cursor is saved after the work: a signal at once, other
lines at most every `CursorInterval`, and at the stream end, the housekeeping
pass and shutdown (`internal/watch/daemon.go:14#"at least once, never lost"`,
`internal/watch/line.go:98#"func (d *Daemon) handled"`). A crash between the
work and the save replays the line on the next start. What a replay does is
the part worth knowing: the rule windows live in memory, so the replayed line
of a threshold rule meets an empty window and gives no signal again, and a
rule that fires on one line (the OOM rule) gives its signal again, which the
audit log then shows as an `incident_update`. A crash between the store write
and its audit record leaves an incident the log does not mention; the
housekeeping pass finds it and writes a record that says "found without a
recorded notification" the first time it takes such an incident over in a
process (`internal/watch/housekeeping.go:63#"func (d *Daemon) housekeep"`).
Requests have the same shape: apply, then audit, then remove, so a crash
replays the request, which then finds its target state reached and is audited
as rejected, never as a second `incident_ack`
(`internal/watch/requests_apply.go:50#"_ = d.deps.Requests.Remove(it.Name)"`).

**First start, resume and the two cursor records.** Without a saved cursor the
stream starts at now and reads no backlog
(`internal/journal/args.go:18#"--lines=0"`), so a new install does not alert
on history; with one it continues after it. `journalctl` refuses only a
malformed cursor, and the daemon then writes `cursor_reset` and starts at now
without a backoff (`internal/watch/stream.go:119#"func cursorRejected"`). A
cursor whose entry was vacuumed is not an error for `journalctl`: it continues
at the oldest entry it has. That is why the first line after a restart is
compared with the saved cursor, once per stream, and a seqnum that is not the
saved one plus one is audited as `journal_gap`
(`internal/watch/stream.go:190#"journal gap: "`). The record cannot tell a loss
from a journal that was replaced (systemd 249 starts its files with a new
seqnum id and seqnum 1 after journald was killed, losing nothing), so it says
what it knows and does not notify (`internal/watch/daemon.go:126#"journald of systemd 249"`).

**Where the one cleaning happens.** Every string that began as host text goes
through `Daemon.safe`, the only call of the injected `Clean` in the package, and
a test pins that there is exactly one call site
(`internal/watch/line.go:16#"func (d *Daemon) safe"`). The incident, the audit
record and the notification only ever see its output; the notification text is
built from the incident's own fields with an identity function, so nothing is
cleaned twice. The one exception is the posture source, whose subject and
summary come out of the state file already cleaned and are cleaned again; see
`invariant-single-transformation.md`.

**Bounded under hostile input.** Whoever can make the host log lines can make
signals at will, so every audit record about an incident goes through one
function, `admit`, which writes at most a budget per rule and interval and
counts the rest into one record (`internal/watch/admission.go:34#"func (d *Daemon) admit"`);
the arithmetic that gives the worst growth of the log per minute is in the
package comment and is not repeated here. The incident store itself is not
limited by it. A rule's flood therefore cannot use up another rule's budget,
and the one record of an incident whose notification the worker accepted is
written even over the budget, so nothing is sent for an incident the log does
not mention.

**What Assemble owns.** The values the configuration does not have (the OOM
window, the idle close, the key caps) and the precedence of `watch.notify`
(a set value wins, zero is the default) are decided once, in `Assemble`
(`internal/watch/assemble.go:135#"func Assemble"`); the daemon and the alert
worker get their limits from one value, so they cannot disagree.

**Failure ends the process.** An audit write failure stops the daemon with an
error, because there is no unaudited operation; a full log writes one terminal
record into the reserve and stops with `ErrAuditFull`; `Run` returns nil only
after its context was cancelled, so every other end is a non-zero exit and the
service manager starts it again (`internal/watch/daemon.go:607#"func (d *Daemon) Run"`).
