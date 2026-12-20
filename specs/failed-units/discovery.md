# Discovery: failed-units

Read at `base_commit` 43170b154ef11f8172bbc98f108601e002fa3761 (equal to
`commands_ref`). Statements with a path were read there; no test, build or
container was run. Statements marked "Inference" were not checked.

## Test command

Test command at commands_ref: unit

Looked at the argv lists of `.spec-gate/commands.yaml`: `unit` runs `go test -count=1 ./... -run {selector}`, `test-all` runs `go test -race ./...` without a selector, `vet` runs no tests, and discovery is `go test -list ^Test ./...`.

A selector is the name of a top-level Go test and `-run` reads it as a pattern,
so the name of a new test that a spec binds must not be a prefix or a part of
another test's name (comment in `.spec-gate/commands.yaml`). Subtests are not
selectors.

## What exists today

- No kind lists units. `service_active` runs `systemctl is-active -- <service>`
  for one configured unit; the catalog uses it for fail2ban.service and
  unattended-upgrades.service only (`internal/probes/service.go`,
  `internal/catalog/catalog.yaml`). No `list-units` or `is-failed` call exists
  in `internal`, `docs` or `test`.
- The base catalog has 20 checks (`internal/doctor/doctor_test.go:139`).
- The closest model is `docker_health`: no parameters, lists things, one failing
  evidence item per thing (`internal/probes/dockerhealth.go`,
  `internal/probes/dockerhealth_test.go`, `internal/catalog/catalog.yaml`).

## Code the request touches

| Place | Fact |
|---|---|
| `internal/probes/probes.go` | `Kind` has `Name`, `Programs`, `Prepare`; new kinds are added to the `kinds` list |
| `internal/probes/run.go` | `run` maps not installed to `skipped`; not allowlisted, timeout, cut pipes, signal and truncated output to `error`. Other non-zero exits are the caller's job (`unexpectedExit`) |
| `internal/probes/evidence.go` | `limitEvidence` sorts and caps at 100 items (99 plus a marker); every probe that can list more must use it and pass on the set |
| `internal/catalog/catalog.yaml` | an entry has id, title, kind, optional params, severity, rationale, fix_hint |
| `internal/engine/engine.go` | a catalog entry without configuration is enabled; the program allowlist is derived from the catalog's kinds, and `systemctl` is already on it through `service_active` |
| `internal/execx/real.go`, `internal/execx/execx.go` | fixed environment (`PATH`, `LANG=C.UTF-8`, `LC_ALL=C`), 10 s default timeout, 1 MiB default output per stream |

## Conventions that settle parts of the request

- L8 (must not pass): the package rule is that only fully understood output can
  give `pass` or `fail`; everything else is `error`, and a program that is not
  installed is `skipped`, never `fail` (`internal/probes/probes.go`,
  `docs/checks.md`). Without systemd as PID 1, `is-active` exits 1 with "System
  has not been booted with systemd" and the existing kind reports `error`
  (`internal/probes/service_test.go`, fixtures `systemctl_no_systemd`).
- L6 (exceptions): an exception has `check`, `match`, `reason`, `expires`;
  `match` equals the raw evidence subject exactly, there is no pattern
  (`internal/engine/engine.go` `applyExceptions`, `docs/checks.md`,
  `internal/config/example.yaml`). A check whose items are all covered becomes
  `excepted`; with some covered it stays `fail`. Exceptions never change an
  `error`. With the unit name as the subject, L6 needs no new exception code.
- Subjects are raw host text; a probe does not escape, redact or cut them
  (`docs/okf/invariant-single-transformation.md`). `unitPattern` in
  `internal/probes/service.go` refuses a backslash, which is right for a
  configured name but not necessarily for listed names.
- L7 (no configuration): when the previous state lacks a check, the diff gives
  `check_added`, and it is an alert when the status is `fail` or `error`
  (`internal/diff/diff.go`).
- L11 (watch daemon): the daemon runs no probes. It polls `state.json` and turns
  alert-worthy changes of any check into `posture` incidents that it does not
  notify (`internal/posture/posture.go`, `docs/architecture.md`). So failed units
  will appear as posture incidents without a change to daemon code.

## How changes are shown (L4, L5)

All from `internal/diff/diff.go`, `internal/render/render.go` and
`internal/render/notice.go`:

| Transition of the check | Change | Alert | Unit named in the change line of the message |
|---|---|---|---|
| `pass` to `fail` | `new_failure`, "now failing (was pass)" | yes | no, only the check id |
| `excepted` to `fail` | `new_failure` | yes | no |
| check new in the catalog and failing | `check_added` | yes | no |
| `fail` to `fail`, another unit failed | `subject_new`, "new item" | yes | yes |
| `fail` to `fail`, one unit recovered | `subject_gone`, "item gone" | no | yes |
| `fail` to `pass` | `fixed`, "fixed (was failing)" | no | no |
| `fail` to `excepted` (only excepted units remain) | `status_change` | no | no |

- The report of `keepwatch check` lists the evidence of a failing check, so the
  units are named there. The notice of a first run names up to three subjects
  per finding (`findingLine` in `notice.go`, `docs/running.md`).
- `TestNotifySendsAnAlertForANewFailure` (`internal/cli/notify_test.go`) pins the
  `new_failure` line without a subject.
- A run whose only changes are not alerts sends nothing (`docs/running.md`), so
  a recovery alone is shown in the report, not sent.

## Tests and how the repository tests

- Go tests beside the code; `make test` is `go test -race ./...`; CI runs gofmt,
  vet, staticcheck, tests and a linux build (`Makefile`,
  `.github/workflows/ci.yml`).
- Probes run against a fake runner fed with captured output from
  `internal/probes/testdata/ubuntu2204` and `ubuntu2404` or with inline results.
  Helpers (`prepare`, `exec`, `wantStatus`, `commonFailures`, `wantCapped`) are in
  `internal/probes/helpers_test.go`. Real output is captured by
  `internal/probes/testdata/capture.sh`, described in the README beside it; it
  already makes a failed unit (`kwfail.service`). The versions captured are
  systemd 249 (22.04) and 255 (24.04).
- Whole command with diff and notification: `internal/cli/check_test.go` and
  `internal/cli/notify_test.go` (mini catalog, fake ntfy server).
- `make e2e` runs the real binary in containers without systemd, where
  `systemctl` is missing and the service checks are `skipped`. `make systemd`
  uses containers whose PID 1 is systemd (`docs/development.md`).
  `CONTRIBUTING.md` asks for both after a probe change.

Existing places that enumerate kinds or checks and will need an update:

- `internal/probes/registry_test.go` (names and programs)
- `internal/engine/engine_test.go` `TestBaseCatalogAgainstCapturedHost` (status
  of every base check)
- `internal/doctor/doctor_test.go:139` ("catalog: 20 checks")
- `internal/state/keyset_test.go` `TestMaxFileSizeHoldsTheWorstCaseState`: a kind
  not in its `bounded` map counts with 10,000 keys. The limit is 16 MiB and the
  stated worst case is 15.6 MB, repeated in `internal/state/state.go` and
  `docs/running.md`. Inference: one more unbounded kind (about 0.85 MB) still
  fits, narrowly, and the stated number changes.
- `internal/probes/corpus_roles_test.go`, `corpus_roles_command_test.go` and
  `rawsubject_test.go`: the tables that follow host text of a probe to the outputs
- all files under `test/e2e/golden/22.04` and `24.04` (one more check)
- docs: `docs/checks.md` (kind table and text), the container table in
  `docs/development.md`, the sample output in `README.md`, `docs/running.md`
  (subjects, state size), `CHANGELOG.md` under Unreleased. `docs/okf/` cites code
  by line, so moved lines there may need new anchors.

## Running as the installed service

- `keepwatch-check.service` allows `AF_UNIX` and is `Type=oneshot`
  (`internal/install/testdata/default/keepwatch-check.service.golden`).
  `doctor` and `install` already call `systemctl`, but outside this sandbox.
- Exit 1 of `check` (findings) counts as success for the unit; 3 and 4 make it
  fail (same golden file). Inference: while it runs the unit is activating, not
  failed, so the check does not report its own earlier failure;
  `keepwatch-report.service` and `keepwatch-watch.service` can be reported.

## Could not be determined

- The exact output of a systemctl listing of failed units on systemd 249 and
  255: no fixture holds one. To capture: none failed, one, several, names with
  escapes, long names, the exit status, and whether JSON output is available on
  both. Inference: such a listing exits 0 with or without failed units, so the
  exit status alone does not tell them apart.
- Whether `systemctl` reaches systemd from inside the check service's sandbox on
  both releases; the existing `service_active` checks rely on it.
- The state of the server in L2. Its three unit names are examples from the
  request, not facts from the repository.

## Open questions

1. Must the notification name the unit when the check goes from `pass` (or
   `excepted`, or not yet in the catalog) to `fail`? Today that message holds only
   the check id; the report names the units. L4 can be read either way, and
   naming them in the message means changing the notice, for this check or for all.
2. Is "shows it as fixed" (L5) met by the existing wording: "fixed" when no unit
   is failed any more, "item gone" with the unit name while others still are, and
   a status change to `excepted` when only excepted units remain?
3. Which severity does the check get? The request names none. With the default
   `--fail-on medium`, `low` would not change the exit code; severity also sets
   the priority of the message.
4. Are all unit types meant (service, timer, mount, socket and so on) or services
   only? L3 says "systemd units"; all examples in L2 are services.
5. Is only the system manager meant, not the managers of logged-in users
   (`systemctl --user`)? The request does not mention them.
6. fail2ban.service or unattended-upgrades.service in the state "failed" would be
   reported by the existing service check and by the new one. Is that accepted?
