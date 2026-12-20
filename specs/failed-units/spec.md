---
id: failed-units
source: source/meta.json
base_commit: 43170b154ef11f8172bbc98f108601e002fa3761
commands_ref: 43170b154ef11f8172bbc98f108601e002fa3761
status: proposed
retired_ids: []
---

# Report failed systemd units

## Goal

- GOAL: The operator hears from `keepwatch check` about every systemd unit that is in the state "failed".

## Context

Today keepwatch asks systemd about two units only, by name (`service_active` in
`internal/probes/service.go`, for fail2ban and unattended-upgrades). No check
lists units, so a failed certbot.service stays unseen. The closest model in the
repository is `docker_health`: no parameters, one failing evidence item per
thing found (`internal/probes/dockerhealth.go`).

"The new check" below is the catalog entry `system.failed_units` with the new
kind `failed_units` (DC-5). "Failed" is the active state `failed` of systemd, the one `systemctl`
prints in its ACTIVE column. A unit that systemd is about to restart is in the
state `activating` and is not failed.

The comparison of two runs exists and is used as it is: `new_failure`,
`subject_new`, `subject_gone`, `fixed`, `check_added` (`internal/diff/diff.go`,
`docs/running.md`). A unit that failed and recovered between two runs is
invisible, as for every other check.

keepwatch's own units count like any other (DF-1). `keepwatch-check.service` and
`keepwatch-report.service` end as failed after exit code 3 or 4. The scheduled
check is `activating` while it runs and does not report itself, but a run by
hand after such an end does, so this finding can appear and vanish between the
two. `docs/checks.md` says so in one line.

The message of `check --notify` does change, for every check (DC-1). The ticket
asks for one new check; this part goes beyond it by that decision. Today the
line of a check that starts to fail holds the check id and "now failing (was
pass)" and no subject; only the first-run message (`findingLine` in
`internal/render/notice.go`) and the lines of single items name subjects. From
now on the line reads, for example:

    - ` system.failed_units ` (` medium `): ` now failing (was pass) `: ` certbot.service `
    - ` network.listeners ` (` medium `): ` now failing (was pass) `: ` tcp/0.0.0.0:1 `, ` tcp/0.0.0.0:2 `, ` tcp/0.0.0.0:3 ` and 2 more

The names follow the text that is there today, so
`TestNotifySendsAnAlertForANewFailure` in `internal/cli/notify_test.go`, which
looks for the old part of the line, stays green without an edit. Longer lines
use up the body sooner; the rule for a full body (highest severity first, "N
more lines not shown", `docs/running.md`) stays as it is.

Not recorded anywhere yet: the output of a systemctl listing of failed units on
systemd 249 and 255. It has to be captured with
`internal/probes/testdata/capture.sh` before the parser is written (none, one
and several failed units, a name with a `\x2d` escape, a long name, a unit whose
file is gone).

Places that enumerate the checks or kinds and change with a new one:
`internal/probes/registry_test.go`, `internal/engine/engine_test.go`,
`internal/doctor/doctor_test.go`, the corpus tables in `internal/probes`,
`test/e2e/golden`, `docs/checks.md`, `docs/development.md`, `docs/running.md`,
`README.md` and `CHANGELOG.md`. The section on notifications in
`docs/running.md` describes the new message line.
The container table in `docs/development.md` names the new check as `skipped`. The stated size of the largest state (15.6 MB in
`docs/running.md` and `internal/state/state.go`) changes too.

## Acceptance

- AC-1: When at least one unit of the system manager is in the state "failed", `keepwatch check` finds exactly one failing item per failed unit and reports the new check as `fail`, or as `excepted` when exceptions cover all of them (AC-6); when none is, it reports `pass`. DF-5 says what is listed above 100 units.
  - source: SL-1, SL-2, SL-3, SL-4
  - owner: LanNguyenSi
- AC-2: The subject of each evidence item is the complete name of the unit with its type suffix, for example `certbot.service`.
  - source: SL-4, SL-6
  - owner: LanNguyenSi
- AC-3: When the new check passed in the previous run and a unit that no exception covers is failed now, the run lists a `new_failure` change marked as an alert, the report names the unit, and `check --notify` sends a message that names it as AC-11 and AC-12 say.
  - source: SL-2, SL-4
  - owner: LanNguyenSi
- AC-4: When the new check failed in the previous run and a further unit that no exception covers is failed now, the run lists a `subject_new` change with the name of that unit, marked as an alert, and the message of `check --notify` contains the name. A unit behind the cut of DF-5 is counted in a `hidden_new` alert instead.
  - source: SL-2, SL-4
  - owner: LanNguyenSi
- AC-5: When a unit that the previous run listed is no longer failed, the next run does not list it as a finding and shows the recovery as the existing comparison does. For a unit that no exception covered: `subject_gone` ("item gone") with its name while another unit that no exception covers is failed, `fixed` ("fixed (was failing)") for the check when no unit is failed, and the status change "fail -> excepted" when only excepted units are failed. For a unit that an exception covered: the status change "excepted -> pass" when no unit is failed any more, and no change at all while another unit is failed. None of these changes is an alert, so a run with no other change sends no message, unless an earlier delivery failed and is still to be told (`docs/running.md`).
  - source: SL-5
  - owner: LanNguyenSi
- AC-6: An exception with the id of the new check, `match` set to the name of a unit and a `reason` covers that unit only: the check is `excepted` when every failed unit is covered, and stays `fail` for the units that are not.
  - source: SL-6
  - owner: LanNguyenSi
- AC-7: The new check runs with a configuration that does not mention it, and when it fails in the first run after the upgrade, that run lists a `check_added` change marked as an alert, and the message of `check --notify` names the units as AC-11 and AC-12 say.
  - source: SL-7
  - owner: LanNguyenSi
- AC-8: When systemctl times out, is killed, exits with an unexpected status, or prints truncated output or output that is not understood, the new check is `error`, and the run lists no recovery for units of the previous run. The same holds when it exits with 0, lists no unit and writes a text to stderr. When it exits with 0 and lists failed units, they are reported as AC-1 says, whatever is on stderr.
  - source: SL-8
  - owner: LanNguyenSi
- AC-9: AC-1 and AC-2 hold on Ubuntu 22.04 and on Ubuntu 24.04, also when the check runs as the installed `keepwatch-check.service`.
  - source: SL-9
  - owner: LanNguyenSi
- AC-10: Every command the new check runs is a systemctl query that lists or shows units; none starts, stops, restarts, reloads or resets a unit.
  - source: SL-10
  - owner: LanNguyenSi
- AC-11: For every check, existing or new, that is `fail` in this run and had another status in the previous run (`pass`, `skipped`, `excepted`, `warn` or `error`: change `new_failure`) or was not in it (change `check_added`), the line of that change in the message of `check --notify` names failing subjects of the check after the text it has today. Results that share a check id (`exception_expired`) give one line with the subjects of all of them.
  - source: SL-4
  - owner: LanNguyenSi
- AC-12: Such a line names the first three failing subjects that the report lists, in its order, or all of them when it lists fewer, each in a code span of its own and, when it is longer than 200 characters, cut to the first 200 followed by "...", and ends with "and N more" when N is above 0. N is the number of all failing subjects of the check, also those that a cut list does not show, minus the listed subjects that an exception covers, minus the named ones: 150 failing subjects give "and 147 more", and "and 145 more" when two of the listed ones are excepted. A listed subject that an exception covers is neither named nor counted; one that the cut list does not show counts as failing, as in the comparison of two runs (`docs/running.md`); the marker "(N more not shown)" of a cut list is not named, and a failing check without evidence, or one whose listed subjects are all excepted (DF-7), keeps the line of today.
  - source: SL-4
  - owner: LanNguyenSi
- AC-13: The lines of all other changes in the message stay as they are. In particular a check that turns to `error` or `warn`, and a `severity_change` of a check that keeps failing, name no subject, and `subject_new` names its one subject.
  - source: SL-4
  - owner: LanNguyenSi
- AC-14: The base catalog holds the new check with the id `system.failed_units`, the kind `failed_units`, no parameters and the severity `medium`, so that a failed unit gives exit code 1 with the default `--fail-on` and a message about it alone has priority 3.
  - source: SL-2, SL-3, SL-6
  - owner: LanNguyenSi

- AC-15: Every name of AC-11 goes through the redactor of the configuration before it is used: secrets are replaced (the built-in patterns and `redact.patterns`) and control characters are escaped on the complete raw subject, and only the result is cut to 200 characters and put into a code span whose fence is longer than any run of backticks in it. Cutting first is wrong: a secret that the cut splits no longer matches its pattern, and its first part would be sent.
  - source: SL-4
  - owner: LanNguyenSi

## Non-goals

- NG-1: The watch daemon does not change: not its code, not its unit file, and it still runs journalctl only. As for every check, it records alert-worthy changes between two runs as `posture` incidents and does not notify about them (`docs/architecture.md`).
  - paths: internal/watch/**, internal/posture/**, internal/rules/**, internal/journal/**, internal/incident/**, internal/alert/**, internal/audit/**, internal/requests/**, internal/cli/watch.go, internal/install/testdata/default/keepwatch-watch.service.golden
- NG-2: No faster reaction than the next run of `keepwatch check`: the timer and its interval do not change.
  - paths: internal/install/testdata/default/keepwatch-check.timer.golden
- NG-3: The existing checks keep their ids, parameters, severities, results and change kinds. The one difference for them is the message line of AC-11 and AC-12.
- NG-4: The state file keeps its schema version and its limit of 16 MiB, and the largest state with the new check in the catalog still fits.
- NG-5: The report of `keepwatch check` (text, JSON, Markdown), the history and the weekly report keep their change lines: the names of AC-11 appear in the message of `check --notify` only, and the JSON report keeps its schema version.
- NG-6: Failed units of users' own systemd managers (`systemctl --user`) are not reported. `docs/checks.md` says so.
- NG-7: The comparison of two runs does not change: no new change kind and no new wording for a recovery.
  - paths: internal/diff/diff.go
- NG-8: The first-run message does not change: its "and N more" keeps counting the listed subjects only.

## Defaults

- DF-1: Units of every type count (service, timer, mount, socket and the others), also a failed unit whose unit file is gone.
  - reason: L3-13fb3ab1526c says "systemd units that are in the state failed"; reporting services only would leave out units that this line names
  - affects_behavior: true
- DF-2: A failed unit that an existing check asks about by name (fail2ban.service, unattended-upgrades.service) is reported by that check and by the new one.
  - reason: L3-13fb3ab1526c asks for the units in the state "failed" without leaving any out
  - affects_behavior: true
- DF-3: When systemctl is not installed the new check is `skipped`; when it is installed but systemd is not running, the check is `error`.
  - reason: docs/checks.md settles it for every kind (a program that is not installed is skipped, an unexpected exit status is an error), and internal/probes/service_test.go pins the error without systemd; neither is a pass, as L8-324b5cb064eb asks
  - affects_behavior: true
- DF-4: The subject is the unit name as systemd writes it, including a backslash escape such as `\x2d`, neither shortened nor decoded.
  - reason: docs/okf/invariant-single-transformation.md (a probe hands on the raw host text) and docs/checks.md (an exception matches the raw subject)
  - affects_behavior: true
- DF-5: With more than 100 failed units the report lists 99 and a marker, and the comparison with the previous run counts exactly up to 10,000; above that it only sees that the list changed (`set_changed`).
  - reason: docs/checks.md states this limit for every check, internal/probes/evidence.go implements it; docs/running.md states the limit of the comparison
  - affects_behavior: true
- DF-6: A message with the longer lines keeps its limit of 3600 bytes; lines are added with the highest severity first, and a line that does not fit any more is left out and counted, also when a shorter line after it still fits.
  - reason: bodyBuilder.add and changeNotice in internal/render/notice.go do this for every message, MaxNoticeBytes there is the limit
  - affects_behavior: true
- DF-7: When every listed subject is excepted and the cut list hides further failing ones, the line has no name and no "and N more": it stays as it is today.
  - reason: both places that write "and N more" do so only behind at least one name, findingLine in internal/render/notice.go and openLine in internal/render/digest.go
  - affects_behavior: true

## Decisions

- DC-1: The message of `check --notify` names the subjects when a check turns to fail, for every check and not only the new one: up to three that no exception covers, then "and N more".
  - question: QN-1
  - provenance:
    - channel: chat
    - author: LanNguyenSi
    - time: 2026-12-20T11:34:43Z
- DC-2: A recovery is shown in the existing wording ("fixed", "item gone", "fail -> excepted"); the comparison stays as it is.
  - question: QN-2
  - provenance:
    - channel: chat
    - author: LanNguyenSi
    - time: 2026-12-20T11:34:43Z
- DC-3: The severity of the new check is `medium`.
  - question: QN-3
  - provenance:
    - channel: chat
    - author: LanNguyenSi
    - time: 2026-12-20T11:34:44Z
- DC-4: Only the units of the system manager are reported.
  - question: QN-4
  - provenance:
    - channel: chat
    - author: LanNguyenSi
    - time: 2026-12-20T11:34:44Z
- DC-5: The id of the new check is `system.failed_units`, its kind `failed_units`.
  - question: QN-5
  - provenance:
    - channel: chat
    - author: LanNguyenSi
    - time: 2026-12-20T12:39:20Z
- DC-6: N in "and N more" counts the whole list of failing subjects, not only the listed ones; the first-run message keeps its count of the listed subjects.
  - question: QN-6
  - provenance:
    - channel: chat
    - author: LanNguyenSi
    - time: 2026-12-20T12:41:51Z
- DC-7: An empty listing with exit status 0 and a text on stderr is an `error`, not a pass; listed failed units are reported also when there is a text on stderr.
  - question: QN-7
  - provenance:
    - channel: chat
    - author: LanNguyenSi
    - time: 2026-12-20T12:47:28Z

## Residuals

- RS-1: Whether the message names the unit when the check goes from not failing to failing.
  - class: blind-spot
  - status: resolved
  - question: QN-1
- RS-2: How a recovery is worded, and whether the recovered unit is named in every case.
  - class: blind-spot
  - status: resolved
  - question: QN-2
- RS-3: The severity of the new check.
  - class: blind-spot
  - status: resolved
  - question: QN-3
- RS-4: Whether failed units of users' own systemd managers are reported as well.
  - class: blind-spot
  - status: resolved
  - question: QN-4
- RS-5: The id and the kind name of the new check.
  - class: blind-spot
  - status: resolved
  - question: QN-5
- RS-6: What N counts in "and N more" when the check lists only a part of its failing subjects.
  - class: blind-spot
  - status: resolved
  - question: QN-6
- RS-7: Whether an empty listing counts as an answer when systemctl exits 0 and writes a text to stderr.
  - class: blind-spot
  - status: resolved
  - question: QN-7

## Source ledger

- SL-1: L1-3cbe7c10f7f7 -> AC-1
- SL-2: L2-e4da076dea3d -> AC-1, AC-3, AC-4, AC-14, NG-2, DC-3, RS-3
- SL-3: L3-13fb3ab1526c -> AC-1, AC-14, NG-6, DF-1, DF-2, DC-4, RS-4
- SL-4: L4-487444da78c1 -> AC-1, AC-2, AC-3, AC-4, AC-11, AC-12, AC-13, AC-15, DC-1, DC-6, RS-1, RS-6
- SL-5: L5-7eed6c03ca97 -> AC-5, NG-7, DC-2, RS-2
- SL-6: L6-9bb3e84c35d5 -> AC-2, AC-6, AC-14, DF-4, DC-5, RS-5
- SL-7: L7-24901dd67fed -> AC-7
- SL-8: L8-324b5cb064eb -> AC-8, DF-3, DC-7, RS-7
- SL-9: L9-eaa9a58efcec -> AC-9
- SL-10: L10-e6e104f08409 -> AC-10
- SL-11: L11-39b8a684b9a9 -> NG-1
