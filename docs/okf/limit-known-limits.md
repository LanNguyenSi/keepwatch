---
type: limit
title: What the guarantees do not cover
description: The known limits of the trust, redaction and coordination machinery, collected with the code or reference line that states each, so a reviewer can tell a gap from a promise.
tags: [limits, trust, redaction, concurrency]
timestamp: 2026-12-30T10:17:08Z
sources:
  - internal/cli/report.go
  - internal/lockfile/lockfile.go
  - internal/audit/verify.go
  - internal/posture/posture.go
  - internal/rules/rules.go
  - internal/rules/oom.go
  - internal/watch/daemon.go
  - internal/install/watchunit.go
  - internal/install/units.go
  - internal/install/uninstall.go
  - internal/config/walk.go
  - internal/install/trustedpath.go
  - internal/result/result.go
  - internal/redact/redact.go
  - internal/execx/execx.go
  - internal/probes/sshd.go
  - internal/probes/sshdcmdline.go
  - internal/probes/listeners.go
  - internal/execx/real.go
  - internal/execx/stream.go
  - internal/doctor/doctor.go
  - internal/history/history.go
  - docs/running.md
  - docs/install.md
---

Each limit below is stated somewhere; what is missing from any single file is
that they compose: a reviewer reasoning about one guarantee should know which
adjacent ones stop short.

- **The lock exists for watch instances only.** Two `keepwatch watch` on one
  `state_dir` cannot run (an exclusive `flock` on `watch.lock`), and nothing
  else takes it: `check`, `report --weekly`, the timer services and their files
  (`state.json`, `history.json`) are not coordinated with each other or with
  the daemon (`internal/lockfile/lockfile.go:18#"Only watch takes this lock"`,
  `docs/running.md:417-418#"not coordinated"`). A `check` that moves
  `state.json` while the daemon polls it is legal, and the daemon's posture
  source only tries a load that raced a save once more. The one place the code
  narrows the window is the weekly delivery failure record: the state is read
  again immediately before the write and the record lands only if nothing
  committed in between, leaving the read-to-rename gap
  (`internal/cli/report.go:139-140#"there is no lock"`).
- **Permissions are mode bits and owner, nothing more.** Neither the loader
  walk (`internal/config/walk.go:78#"POSIX ACLs and file capabilities are not examined"`)
  nor the placement walk (`internal/install/trustedpath.go:36#"POSIX ACLs and file capabilities are not examined"`)
  reads ACLs, file capabilities or the mount table, so a POSIX ACL or a
  writable bind mount over a checked directory passes
  (`docs/install.md:182#"bind mounts over a checked directory"`).
- **Trust is a photograph.** The placement walk says who can change a path
  now; it notices no later change, and a failing unit tells nobody until
  `doctor` or the next run looks   (`docs/install.md:184#"does not notice a change later"`).
  The watch daemon stretches the photograph over a much longer process
  lifetime: it opens `state_dir` once, through the checks of `securefile`, and
  its incident store, audit log, cursor and login baseline go through that one
  handle for as long as it runs, so an owner or a mode that changes after the
  start is not looked at again until the next start (the request spool is the
  exception, it is checked on every pass). `check` re-walks on every run, a
  daemon that runs for weeks does not.
- **`check` alone trusts fewer ancestors than `install` and `doctor`.** A
  manual run judges `state_dir` itself, not its ancestors; the two commands
  that plan the scheduled root runs do walk them
  (`docs/running.md:183-184#"not examined by"`). A hostile ancestor makes the
  manual and the scheduled answer differ, on purpose.
- **A probe's text is as long as the output it came from.** No probe cuts
  host text, so a summary or a detail can hold up to the stream limit of the
  command it was taken from (1 MiB, or the larger limit a run asks for by
  name: `internal/execx/execx.go:19#"DefaultMaxOutput"`,
  `internal/probes/listeners.go:23#"trustedMaxOutput"`) until `Clean` cuts a
  field at `MaxFieldRunes`. That is memory held for one run, not output.
- **Two parsers still tidy white space.** The sshd probe collapses the white
  space of a value (`internal/probes/sshd.go:161#"raw := strings.Join"`) and the
  listeners probe does the same for the process column of `ss -p`
  (`internal/probes/listeners.go:376#"strings.Join(f[5:]"`): a run of white
  space, including characters such as U+000B that the redactor does not count
  as white space, becomes one space before the text is shown.
- **The sshd checks see the command line only of a listener they can find.**
  A host without a running listener that can be read keeps what `sshd -T` says:
  socket activation before the first connection, a per connection `sshd -i`, a
  caller that may not examine the process, an `sshd` that is a link to a program
  with another file name, a title that was cut before the option, and, for a daemon not started by an absolute path, a title cut before
  the end of its `[listener]` mark
  (`internal/probes/sshdcmdline.go:48#"Known limits: nothing is found"`,
  `docs/checks.md:65#"a host where no listener is found"`).
- **Redaction is shape-matching.** It knows the listed shapes and "cannot
  know a secret that has none" (`internal/redact/redact.go:19-20#"it cannot know a secret"`);
  extra patterns are RE2 only, bounded and checked at load time
  (`internal/redact/redact.go:57-61#"func ValidatePattern"`); text that is
  already `[REDACTED]` is kept by an extra pattern, but one whose match can
  run into or out of it (`D\]x`, `\w\[`, `x\[`) or that depends on context
  (`\b`, `\B`, an optional group) may take more text on each later pass, and a
  cut at `MaxFieldRunes` inside a replacement such a pattern wrote can change on
  the next `Clean`, so the result is not a fixed point after one pass
  (`internal/redact/redact_test.go#"TestExtraPatternThatCrossesTheReplacementBoundaryIsAKnownLimit"`).
  The first line
  of defense stays the probes printing fingerprints and counts, never file
  contents. The shapes it leaves out on purpose are pinned by
  `TestShapesLeftOutOnPurpose` in `internal/redact/redact_test.go`, because
  each would cost false positives in text that is no secret:
  - a token with a short or common prefix (AWS key id, `sk-`, ntfy `tk_`,
    Google, Stripe, JWT) glued to a letter, digit or underscore in front of it
    (the start rule is `internal/redact/redact.go:211#"const tokenStart"`; GitHub,
    GitLab and Slack tokens, and the scheme of a URL, are found after any
    character, and every built-in shape is found behind a CSI (color) sequence;
    other escape sequences are not recognised: `ESC ( B`, `ESC c`, the 8-bit CSI
    `U+009B` and a CSI that never ends hide the shapes as a letter would);
  - a token directly followed by a word character or an underscore, since the
    pattern ends at a word boundary;
  - URL user info behind host text and a separator
    (`tcp://host, user:password@host`) only in the form `user:password`:
    a token alone (`tcp://host, token@host`) cannot be told from a list of
    addresses, and user info behind two separators, a newline or a NUL byte is
    not looked for; the `user:password` form can also redact ordinary text such
    as `https://example.com mailto:admin@example.com`, which is accepted and
    pinned in the tests (the URL rule is
    `internal/redact/redact.go:224#"scheme://user:password@host and scheme://token@host"`);
  - the keyword rules for `pass`, `pwd`, `NAME_KEY` and flags take the
    character in front of the keyword into their match, so a second value that
    starts right where a quoted first one ended (`pass="A"pass="B"`,
    `DB_KEY="A"DB_KEY="B"`) is not found, and
    neither is `pass`, `pwd` or a flag behind U+017F or U+212A, letters that fold
    to `s` and `k` (the rules for `Authorization`, `Cookie` and `bearer` use a
    zero-width boundary and do find these); pinned by
    `TestMoreShapesLeftOutOnPurpose`;
  - an unquoted value of a name ends at white space, so `name: two words`
    keeps the second word, and text glued behind the closing quote of a quoted
    keyword value (`password="ab"cd`) stays;
  - a comma followed by a quoted name and a colon ends an unquoted value
    (compact JSON), so `password=a,"b":secret` keeps the rest; what is glued
    behind a quoted value stays also when a name inside the quotes would have
    reached it;
  - a flag value that starts with `-` behind a space (`--password -x`), or,
    for a flag other than `--password`, `--passwd` and `--passphrase`, behind a
    NUL byte or as the next element of a quoted array (`["--token","-x"]`);
  - in a header given as a quoted argument, a quote of the same kind without a
    backslash ends the argument, unless it opens a parameter (`name="..."`)
    behind a scheme word. It does end the argument, and what follows is shown,
    where `;` parts the parameters (`username="bob";response="secret"`), where a
    name holds another character (`app.id="q"`), where the quoted value starts
    with white space (`realm=" x"`) and where white space stands around the `=`;
  - a secret name with no value takes the next word as its value, through any
    further names with no value, so ordinary text behind them is lost
    (`PASSWORD= TOKEN= USER=bob` loses `USER=bob`; more is redacted, not less);
  - an array that stands inside a string, so that its quotes are escaped
    (`[\"--password\",\"secret\"]` in JSON): the array rule reads plain
    quotes only. For the same reason the value is shown in a list without
    quotes (`[mysql, --password, secret]`), in a YAML block list and where a
    prefix stands in front of the quote (`[b'--password', b'secret']`); a
    doubled quote in a single-quoted YAML value (`'it''s secret'`) ends the
    value, and what follows it is shown;
  - in a list of URL addresses, an entry with two gaps (runs of spaces or tabs)
    before its user and password stays uncovered, also behind the entries that
    are hidden (`tcp://u:p@h1, h2, bob:pw@h3` keeps `bob:pw`), and a list also
    ends at an address or password that holds a `/`, `?` or `#`; a word with an
    `@` or a redacted value between the gaps does not end the list and is hidden
    with it, also ordinary text such as a mail address. `Clean` writes a line
    break, a NUL byte and a tab as text (`\n`, `\x00`, `\t`) first, so they are
    part of a word there: a list runs on across them and can hide ordinary text
    of the lines behind it, and a tab between two spaces counts as a word, so
    a further entry behind it has two gaps and stays visible; the further
    entries are taken after all other redaction
    (`internal/redact/redact.go:265#"listRule takes the further user:password entries"`);
  - a URL that holds a value with white space which another rule replaces (an
    `Authorization` or `Cookie` header, say): a second `Clean` can take what is
    left as user info and hide more;
  - a name or a flag that is taken as a value asks for the value behind it
    (the values of the rules are matched together and followed on, see
    `internal/redact/redact.go:284#"var valueRules"`); where only a NUL byte
    stands between the two (`pwd: password=` NUL `secret`), the second name is
    replaced and the value behind it is shown;
  - `redact.patterns` see the text after the built-in rules, so a longer
    built-in value can take away the context a pattern needs
    (`session: (\w+)` in `password=a,session: xyz`);
  - an `Authorization` or `Cookie` header with no value on its line takes text
    of the following lines with it (more is redacted, not less);
  - a secret with no shape of its own, as before.
- **A check-then-exec gap remains.** Trust in execx rests on the trusted
  directories being root-owned; Go has no `fexecve`, so anyone who could
  write into those directories still races the final exec
  (`internal/execx/real.go:162-163#"Go has no fexecve"`).
- **The process-group kill does not reach a new session.** `Run` and `Stream`
  SIGKILL the child's process group when they return
  (`internal/execx/stream.go:179#"cleanup := func() {"`), which covers
  everything the child left in that group. A grandchild that starts a new
  session (`setsid`) and ignores SIGPIPE is outside the group, survives the
  call and keeps holding stdout and stderr. A silent holder makes both return
  after their grace period with `IOIncomplete` set instead of waiting for it;
  a holder that keeps writing is cut by `Stream`'s post-exit budget or by its
  byte bound (a volume, not a time: behind a slow callback a flood of short
  lines lasts for as many calls as the bound has lines, unless the caller set
  a `Timeout`), and `Run` stops at its grace period whatever the holder
  writes. The process itself keeps running until it ends on its own. Pinned
  for `Stream` by `TestStreamEscapeeHoldingPipesIsBounded` and
  `TestStreamChattyEscapeeAfterExitIsBounded`.
- **Audit tail truncation is not detected.** A log without its last records is
  again a valid chain, so `audit verify` passes it, and the hashes are unkeyed,
  so whoever can write the file can rewrite all of it consistently
  (`internal/audit/verify.go:69#"Truncation at the end"`). The only protection
  is a count and a last hash kept off the host and compared by the operator;
  keepwatch does not make that copy until the off-host anchor of a later stage
  exists. See `invariant-audit-chain.md`.
- **Posture changes while the daemon is down are not incidents.** The posture
  source keeps its baseline in memory, so the first state it sees after a
  start is a new baseline: a new problem that came up while the daemon was
  down, or across a restart of it, is never turned into an incident
  (`internal/posture/posture.go:18#"The baseline lives in memory"`). A fix
  made meanwhile is seen: the stored incidents are compared with that first
  state too and closed when it shows their problem gone. `check --notify`
  still reports such a change, and it stays the one path that notifies about
  posture.
- **Thresholds count lines, not attempts.** The rules count matching journal
  lines, and sshd writes one to three of them for one login attempt, so a
  configured threshold is a count of lines
  (`internal/rules/rules.go:13#"Thresholds count matching log lines"`).
- **A group kill outside the user slices can absorb a line.** The OOM rule
  tells the lines of a `memory.oom.group` kill by their place, after the
  `Tasks in ... are going to be killed` line. For a group outside the user
  slices (a system unit, a container), a `Killed process` line of another
  victim that follows the group's lines directly, without a kill summary of its
  own, is taken as part of the group, which can happen only while the kernel's
  limit on those summaries is used up; whoever may set `memory.oom.group`
  there can use it. systemd's line for the unit is never part of a group, so
  the unit's own kill is still reported
  (`internal/rules/oom.go:92#"kernel's rate limit is used up"`).
- **`journal_gap` is no proof of a loss.** After a restart the daemon compares
  the first line with the saved cursor. journald of systemd 249 starts its
  files with a new seqnum id and seqnum 1 after it was killed, without losing an
  entry, so on such a host the record after a journald crash says what the
  cursor shows and proves nothing. `cursor_reset` means `journalctl` refused
  the saved cursor as malformed and the daemon started at now, so the lines in
  between were not read (`internal/watch/daemon.go:129#"journald of systemd 249"`).
- **Install residuals around the watch service.** Every start counts toward
  the unit's start limit (`StartLimitBurst=5` in 300 seconds,
  `internal/install/units.go:477#"Restart=on-failure with RestartSec=10s never reaches"`),
  so several `install` runs within 300 seconds that each start or restart the
  service can trip it; the next `install` clears the failed state. Replacing
  the binary in place, with the same path and so the same unit text, does not
  restart a running watcher: `install` restarts only when it wrote the unit
  file (`internal/install/watchunit.go:66#"if updated && (!known || st.Active())"`),
  so the old code runs until the service is restarted. A unit file removed by
  hand before `uninstall --purge` takes the recorded configuration path and
  state directory with it: the purge then falls back to the default
  configuration path and state directory, and the files of a custom one stay:
  nothing reports them, and a `--config` that names one is refused as not
  provably keepwatch's, to be removed by hand (`internal/install/uninstall.go:322#"stateDir = o.DefaultStateDir"`).
  A hand-edited unit in which `--config` or `ReadWritePaths` cannot be read
  (`--config=PATH`, `-config PATH`, a `--config` without a value, an empty
  `ReadWritePaths=`) counts as recording nothing there. When `--purge` is given
  no explicit `--config` and no other unit records one, it reads the default
  configuration path. A missing `ReadWritePaths` matters only when no other
  installed unit records one and the configuration that is read is missing,
  does not load or names no `state_dir`; the default state directory is then
  purged, if that
  configuration is the default path or one a unit records
  (`internal/install/uninstall.go:267#"func planPurge"`,
  `internal/install/units.go:619#"func Inspect"`).
- **A fork can outlive the group kill on non-linux hosts.** The group is
  signalled once, with no second signal afterwards, so a child that forks at
  the moment of the kill can leave a member of the group behind. This has
  been observed on darwin under load and not on linux. The product targets
  linux; development hosts on darwin can see an orphan after a cancelled
  stream.
- **A stream's backlog bound assumes a pipe of the default size.** After a
  streamed program exited, `Stream` reads at most 16 pages from its stdout
  (`internal/execx/stream.go:28#"var postExitMaxBytes"`), which is what such
  a pipe can still hold. A program that enlarged its own stdout pipe and
  exits with more than that unread loses the rest; the stream is then
  flagged `IOIncomplete`, never silently short.
- **Drop-ins are counted, not read.** `doctor` judges a drop-in's existence
  and location, never its content, and says so in the finding
  (`docs/install.md:529#"judged by its existence"`,
  `internal/doctor/doctor.go:714#"does not judge what they change"`).
- **History degrades under pressure.** `history.json` is capped; when
  unusually long subjects push it past its limit, the oldest runs are
  dropped before anything is refused (`internal/history/history.go:356-357#"until the file fits"`).
  It is a convenience for the weekly report, not a source of truth.
