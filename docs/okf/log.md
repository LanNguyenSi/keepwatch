# Log

<!-- Add new entries at the top, newest first. -->

- 2027-01-02T09:51:17Z, release 0.12.0 changes the version in the install docs and the changelog only. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md.

- 2027-01-02T06:37:51Z, the install guide says what happens to a schedule flag that is left out; the example configuration ships no active exception. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md.

- 2026-12-30T10:17:08Z, release 0.11.0 changes the version in the install docs and the changelog only. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md.

- 2026-12-29T11:00:19Z, the check of pending security updates leaves out a new package that only a normal update brings in (`internal/probes/updates.go`, `docs/checks.md`), and one sentence on tabs in a list was corrected: no other claim of the bundle rests on the check. Re-stamped: limit-known-limits.md.

- 2026-12-29T09:33:35Z, the redaction hides every password of a list of URL addresses in one pass, in a step of `Clean` before the cut (`internal/redact/redact.go`, `docs/running.md`): the order of `Clean` and the limits of a list follow the change, the claims on the audit chain, the watch module and the run order do not touch the patterns and hold. Re-stamped: invariant-audit-chain.md, invariant-single-transformation.md, limit-known-limits.md, module-watch.md, overview-run.md.

- 2026-12-28T17:55:52Z, release 0.10.0 changes the version in the install docs and the changelog only. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md.

- 2026-12-28T17:00:08Z, the redaction reads secret flags in quoted arrays and changes of warnings carry their own mark. Re-stamped: invariant-audit-chain.md, invariant-single-transformation.md, limit-known-limits.md, module-watch.md, overview-run.md.

- 2026-12-28T14:54:24Z, the mount table is read as a stream with bounds, and the sentences on the purge defaults carry their conditions (`internal/probes/disk.go`, `docs/install.md`): the claims on install and purge were read against `docs/install.md`, where only the version in the example changed, and hold. Re-stamped: limit-known-limits.md.

- 2026-12-28T12:22:58Z, with the v0.9.0 release: `docs/install.md` changed only in the version of the example archive, which none of the docs states. Only timestamps changed. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md.

- 2026-12-28T07:03:04Z, the refusals of `uninstall --purge` for a recorded path or a `state_dir` install could not have written, and the escaping of control characters in the output of `install`, `uninstall` and `config check` (`internal/install/uninstall.go`, `internal/install/units.go`, `internal/install/install.go`, `internal/install/placement.go`, `internal/cli/cli.go`, `docs/install.md`): the claims were re-read against the code. `limit-known-limits.md` gains the case of a hand-edited unit whose paths cannot be read, `invariant-placement.md` says that a placement problem is printed escaped. The other sources of `overview-run.md` changed only with the merge the entry of 2026-12-27T14:46:41Z describes. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md, overview-run.md. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md, overview-run.md.

- 2026-12-27T14:59:46Z, with the v0.8.0 release: `docs/install.md` changed only in the version of the example archive, which none of the docs states. Only timestamps changed. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md.

- 2026-12-27T14:46:41Z, the warn items of authorized_keys as a second list in result, state, comparison and posture, and the matching parts of docs/running.md: the claims on cleaning at the boundary, on the comparison by raw keys, on the posture source and on the order of a run were re-read against the code. Re-stamped: invariant-audit-chain.md, invariant-single-transformation.md, limit-known-limits.md, module-execx.md, module-watch.md, overview-run.md.

- 2026-12-27T13:51:18Z, the capability sentence in docs/install.md, the shared process search in sshdcmdline.go and the three checks in docs/checks.md changed: the claims on placement, on doctor and on the limits of the sshd search were re-read against them. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md.

- 2026-12-27T13:01:11Z, the redaction rules in redact.go and the Redaction section of docs/running.md changed: the claims on Clean (redact, escape, redact, cut), on where it is applied and on the limits were re-read against the code. Re-stamped: invariant-audit-chain.md, invariant-single-transformation.md, limit-known-limits.md, module-watch.md, overview-run.md.

## 2026-12-26

- 2026-12-26T09:04:45Z, with the v0.7.0 release: `docs/install.md` changed only in the version of the example archive, which none of the docs states. Only timestamps changed. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, limit-known-limits.md.

- 2026-12-26T08:37:59Z, after the ssh checks learned to look at the command line of the running sshd listener and `docs/install.md` gained a sentence on `CAP_SYS_PTRACE`. Re-verified: the new item is built from fixed words and goes through the one cleaning function, the unit and placement rules did not change; `limit-known-limits.md` names the cases in which the listener is not found. Re-stamped: invariant-doctor-effective-unit.md, invariant-placement.md, invariant-single-transformation.md, limit-known-limits.md.

- 2026-12-26T07:21:55Z, after `ssh.authorized_keys` learned to report a trusted user CA and to keep that item listed when the list is cut. The line citations of `state.go` and `docs/running.md` moved with the changed lines. Re-verified: the subject key and the display subject are still built the same way. Re-stamped: invariant-audit-chain.md, invariant-single-transformation.md, limit-known-limits.md, module-watch.md, overview-run.md.

- 2026-12-26T07:01:55Z, Login notices have their own limit and held-back notices are sent later ('internal/watch', 'docs/running.md', a comment in 'internal/config/config.go'). Re-verified: the claims hold; only line citations and timestamps changed. Re-stamped: invariant-audit-chain.md, invariant-config-trust-walk.md, invariant-single-transformation.md, limit-known-limits.md, module-watch.md, overview-run.md.

## 2026-12-20

- 2026-12-21T09:11:39Z, Re-verified invariant-placement after docs/development.md gained a paragraph on the parallel corpus roles and the check of the full run; the cited section is unchanged.
- 2026-12-20T22:05:54Z, re-stamped `invariant-doctor-effective-unit.md`, `invariant-placement.md` and `limit-known-limits.md` with the v0.6.0 release: `docs/install.md` changed only in the version of the example archive, which none of them states. Only timestamps changed.

- 2026-12-20T21:35:04Z, re-stamped `invariant-audit-chain.md`, `invariant-single-transformation.md`, `limit-known-limits.md`, `module-watch.md` and `overview-run.md` after the daemon learned to close a `posture` incident when a later run shows its problem is gone. Re-verified: fingerprints and the new scopes are hashes of raw values, the close reason is a fixed word and no text is cleaned twice, the limits page now says a fix made while the daemon is down is seen on the first poll while a new problem still is not. Citation lines moved; one claim changed.

- 2026-12-20T18:32:51Z, re-stamped the docs that cite `docs/running.md`, `docs/checks.md`, `diff.go` or `posture.go` after pending security updates became one `posture` incident per check. Re-verified: the posture text is still the one text cleaned twice (the summary joins stored display subjects), the baseline is in memory, a load that races with a save is tried once more. Three line numbers moved; no claim changed.

- 2026-12-20T18:23:46Z, re-stamped `invariant-audit-chain.md`, `invariant-single-transformation.md`, `limit-known-limits.md`, `module-watch.md` and `overview-run.md` after the size limit of `state.json` went from 16 to 24 MiB: none of them states the limit, and the changed lines of `docs/running.md`, `state.go` and `daemon.go` hold only that number, its reason and what an older version does with a larger file. Two line numbers of `state.go` in `invariant-single-transformation.md` moved; the other docs changed only in their timestamps.

- 2026-12-20T16:46:14Z, re-stamped `invariant-doctor-effective-unit.md`, `invariant-placement.md` and `limit-known-limits.md` with the v0.5.0 release: `docs/install.md` changed only in the version of the example archive, which none of them states. Only timestamps changed.

- 2026-12-20T15:23:06Z, re-stamped `invariant-audit-chain.md`, `invariant-placement.md`, `invariant-single-transformation.md`, `limit-known-limits.md`, `module-execx.md`, `module-watch.md` and `overview-run.md` after the check kind `failed_units` and the failing names in the message of `check --notify`. Re-verified: the names go through the one cleaning function before they are cut, the kind starts its program through the injected Runner, the sandbox table and the placement rule did not change, and the state keeps its schema and its limit. Only timestamps changed.

## 2026-12-15

- 2026-12-15T14:57:55Z, re-stamped `invariant-doctor-effective-unit.md`, `invariant-placement.md` and `limit-known-limits.md` with the v0.4.1 release: `docs/install.md` changed only in the version of the example archive, which none of them states. Only timestamps changed.

- 2026-12-15T14:33:55Z, re-stamped `invariant-doctor-effective-unit.md`, `invariant-placement.md` and `limit-known-limits.md` after the watch service unit gained `RestartForceExitStatus=SIGHUP SIGPIPE`. None of them says what a signal does to the watcher, and the sandbox options and placement rules did not change. Only citation lines moved. `invariant-audit-chain.md`, `invariant-single-transformation.md`, `module-watch.md` and `overview-run.md` were re-stamped with them: they cite `docs/running.md`, where one sentence on the restart policy changed.

- 2026-12-15T13:22:36Z, re-stamped `invariant-doctor-effective-unit.md`, `invariant-placement.md`, `limit-known-limits.md`, `module-execx.md` and `module-watch.md` after `install` learned to refuse when the watcher is on and `journalctl` cannot be found. The daemon's allowlist is still `journalctl` alone, its name now comes from `internal/install`; unit contents, placement rules and the order of locking and assembling did not change. Only citation lines moved.

- 2026-12-15T10:49:04Z, okf-staleness workflow re-synced from the okf-kit 0.29.0 template, so text a pull request controls (file names, messages) reaches the job summary and the annotations only escaped; the pin moved from okf-kit@0.21.0 to okf-kit@0.29.0. The newer SHA pins of both actions and `persist-credentials: false` are kept. Measured on this bundle before the change with `okf-kit check --json --require-anchors docs/okf`: at okf-kit@0.21.0, 0 errors, 0 warnings, 0 notices (exit 0); at okf-kit@0.29.0, 0 errors, 0 warnings, 0 notices (exit 0). No error is new.

## 2026-12-09

- 2026-12-09T15:12:48Z, re-stamped `invariant-doctor-effective-unit.md`, `invariant-placement.md` and `limit-known-limits.md` after the v0.4.0 release commit: `docs/install.md` changed only in the version of the example archive (0.3.0 to 0.4.0), and none of the three docs states that version. Only timestamps changed.

- 2026-12-09T12:50:31Z, re-stamp after the file_age and docker_health check kinds: invariant-audit-chain, invariant-doctor-effective-unit, invariant-placement, invariant-single-transformation, limit-known-limits, module-execx, module-watch and overview-run re-verified; their claims are general (catalog-derived allowlist, ProtectHome read-only, state bound) and hold with the two new kinds.

## 2026-12-07

- 2026-12-07T11:40:20Z, re-stamped `invariant-single-transformation.md` after
  `internal/watch/alerts.go` gained `gapBase`, shared by `gap` and
  `gapLimit`: the doc cites `alreadyClean`, which did not move, and the
  notification message is still formatted from the incident's own fields.

## 2026-12-02

- 2026-12-02T16:10:24Z, re-stamped `invariant-doctor-effective-unit.md`,
  `invariant-placement.md` and `limit-known-limits.md` after the v0.3.0
  release commit: `docs/install.md` changed only in the version of the
  install example (lines 12 to 18); no cited line moved and every claim still
  holds.

- 2026-12-02T15:11:08Z, added `module-watch.md` and `invariant-audit-chain.md`, and re-verified
  and re-stamped `invariant-doctor-effective-unit.md`, `invariant-placement.md`,
  `invariant-single-transformation.md`, `limit-known-limits.md`,
  `module-execx.md` and `overview-run.md` after the watch daemon, its
  commands and its install and doctor handling landed. Claims checked against
  the code: the doctor questions and their order, now also for the watch
  service through `loadedUnit` (`doctor.go`, `watch.go`); the placement and
  install order (`CheckPlacement` before any write, the write probe after the
  state directory exists, the sandbox table pinned by `units_test.go` and
  `measured_test.go`); the single cleaning point of the daemon (`Daemon.safe`,
  `TestOneCleanCallSite`) and the posture text cleaned twice, which is sound
  because `Clean` is a fixed point; the limits page (the lock is for watch
  only, audit tail truncation, posture changes while the daemon is down, thresholds count
  lines, the group-kill and `journal_gap` limits, the install residuals); the
  execx streamer, now used by the daemon with the allowlist `journalctl`. The
  `docs/install.md` and `install.go` citations that had moved were re-pinned
  (lines 174, 176, 490; 119, 196, 207, 243), and every range in the doctor and
  placement notes now ends on its anchor line, so `--require-anchors` is clean.
  Check: `npx -y okf-kit@0.21.0 check --require-anchors docs/okf`.
- 2026-12-02T15:14:17Z, re-stamped `invariant-config-trust-walk.md`: `docs/configuration.md`
  changed (the watch section), and the note describes the loader walk, the swap
  check, the sticky exception and the merge rule, none of which that edit or
  the earlier watch-section change of `internal/config` touched; its
  citations into `config.go`, `walk.go`, `secure.go`, `merge.go`, `secrets.go`
  and `trustedpath.go` still resolve.

## 2026-11-30

- 2026-11-30T17:41:48Z, re-stamped invariant-single-transformation.md, limit-known-limits.md, overview-run.md after the extra-pattern redaction change; claims re-verified

## 2026-11-24

- Re-verified and re-stamped `invariant-single-transformation.md`,
  `limit-known-limits.md` and `overview-run.md` after `Clean` became a fixed
  point (`internal/redact/redact.go`: a second `Redact` over the escaped text;
  `FuzzCleanIdempotent`). `invariant-single-transformation.md` was rewritten
  with that change (order redact, escape, redact, cut; the second posture
  cleaning is a no-op) and its anchors `redact.go:250-252` and `redact.go:13`
  still resolve. `limit-known-limits.md` (cut at `MaxFieldRunes`, redaction
  is shape-matching) and `overview-run.md` (`red.Clean` as the single
  transformation) stay true. Check: `npx -y okf-kit@0.22.0 check
  --require-anchors docs/okf`.

## 2026-11-22

- Re-verified `invariant-single-transformation.md`, `limit-known-limits.md` and
  `overview-run.md` after the notification retry change (`notify.Error` carries
  `Retry-After`, the watch daemon paces failed retries by it) changed
  `docs/running.md` (the HTTP client paragraph). None of the three describes
  notification retries; the "not coordinated" citation in the known limits was
  already moved to lines 360-361 and still says so. The older `docs/install.md`
  staleness on `limit-known-limits.md` also holds up: the only change since the
  last stamp was the version in the install example, and the cited lines 137,
  139 and 371 still say what the limits claim.

## 2026-11-13

- Re-stamped `invariant-doctor-effective-unit.md`, `invariant-placement.md` and
  `limit-known-limits.md` after the v0.2.0 release commit: `docs/install.md`
  changed only in the version of the install example; every cited line
  (137, 139, 371) is unchanged and still says what the docs claim.
- Re-verified `module-execx.md` and `limit-known-limits.md` after the line
  reader buffer size in `stream.go` became a named constant; no cited line
  moved and no claim changed.
- Re-verified `module-execx.md`, `limit-known-limits.md`,
  `invariant-single-transformation.md` and `overview-run.md` after
  `internal/execx` gained `Stream`: line-by-line delivery with a per-line cap,
  idle and total timeouts, a post-exit budget that counts only bytes read
  after the exit was seen (bounded by a pipe's worth, 16 pages) and only time
  outside the callback, and a single process-group signal. The cited lines
  in `stream.go` and `execx.go` were checked against the code; the new pipe
  size limit is recorded in the known limits.
- Re-verified `invariant-config-trust-walk.md` after `internal/config` gained
  the strictly validated `watch:` section and `docs/configuration.md` its
  reference. The section has no path keys, so the trust walk is unchanged;
  the cited lines in `config.go` (`openCheckedDir(mainDir`, `descend(dirRoot`)
  still match.
- Re-verified `invariant-placement.md` and `invariant-doctor-effective-unit.md`
  after `internal/install/units.go` split the shared hardening text into the
  sandbox part and per-unit process and resource lines and gained the watch
  service unit renderer. The claims hold: the sandbox table is still coupled
  to every hardening option through the classification test, which now runs
  over the watch unit too; the cited line ranges moved and were re-pinned.

## 2026-11-12

- okf-kit pin moved from 0.20.0 to 0.21.0 in `.github/workflows/okf-staleness.yml`. Measured on this bundle: 0.20.0 reports no findings with and without `--require-anchors`, because it does not collect citations into `.go` files at all; 0.21.0 resolves the bundle's 138 Go citations (no missing file, no range past the end) and, with `--require-anchors`, reported 13 anchor-position warnings (11 anchors not on the last line of their range, 2 anchors occurring twice in one range). Those 13 citations were narrowed so the anchor sits on the range's last line (one moved to a unique anchor); after that both modes report no findings. The workflow's Go deviation comment and the known-limits entry saying Go citations are not checked are removed, since they no longer hold.
- Re-verified `invariant-doctor-effective-unit.md`, `invariant-placement.md`,
  `invariant-single-transformation.md`, `limit-known-limits.md` and
  `module-execx.md` after doctor started to escape every printed line once in
  `Report.Write` and `disk.usage` gained the sibling-mount fallback. The
  doctor claims about quoting were corrected (escaping is done once at the
  output, `listPaths` only keeps the list delimiters visible), and the
  citations into `internal/doctor/doctor.go` moved by a few lines and were
  checked by script again (file, line range, anchor inside the range). No doc
  cites `disk.go` or `docs/checks.md`.
- Re-verified `invariant-single-transformation.md`, `limit-known-limits.md`
  and `overview-run.md` after probes stopped cutting, escaping and replacing
  host text, and the redactor learned the shapes behind a separator, glued to
  text or behind a terminal color sequence. The invariant now covers every
  probe (not four), the limits page lists what the redactor still leaves out
  (each pinned by a test), and the overview needed no change. The citations
  into `.go` files were checked by script again.

## 2026-11-11

- Created the bundle: one overview, one module note, four invariants and one
  limits page, all grounded at commit 8cf6698. okf-kit checked structure and
  staleness; it does not resolve citations into `.go` files, so those were
  checked by script (file, line range, anchor inside the range). The bundle only adds what lies
  between the files; the reference documentation in `docs/` is pointed at and
  not duplicated.
