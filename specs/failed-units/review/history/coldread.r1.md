---
digest: sha256:7d9e6f591b33bee698e71d56c9365bd51cab8997e3ea3d0264f30a7835b700f3
independent: true
round: 1
open:
  high: 0
  medium: 3
---

Read: full, round 1

## 1. Builder check

- medium (CR-1): AC-5 contradicts NG-7 for a recovered unit that an exception
  covered. AC-5 speaks of any "unit that the previous run listed" and promises
  one of three wordings. `internal/diff/diff.go` gives none of them in two
  cases:
  - Only an excepted unit was failed and it recovers. The check goes from
    `excepted` to `pass`. `statusChange` reports `fixed` only from `fail`, so
    the run shows `status_change` "excepted -> pass". AC-5 says `fixed` "when
    no unit is failed".
  - certbot.service and an excepted apt-news.service are failed, and
    apt-news.service recovers. The excepted item was never in the failing set,
    so `itemChanges` reports nothing. AC-5 says `subject_gone` with its name.

  A builder cannot meet AC-5 as written without changing the comparison, which
  NG-7 forbids. TP-6 covers neither case, so the conflict would not show in the
  tests. AC-5 should be limited to units that no exception covered, or name
  these two outcomes.
- low (CR-2): AC-12 leaves a line format open. When every listed subject is
  excepted and the cut list hides further failing ones (99 listed and all
  excepted, 51 hidden), there is no name to print but N is 51. AC-12 does not
  say whether the line ends with ": and 51 more", " and 51 more" or stays as
  today. TP-14 has no such row.
- low (CR-3): AC-1 says "exactly one evidence item per failed unit" without a
  limit. DF-5 lists 99 and a marker above 100. AC-1 and AC-3 also say `fail`
  and an alert for any failed unit, although AC-6 makes the check `excepted`
  when all are covered. AC-4 promises `subject_new` with the name, although an
  excepted unit gives no change and one behind the cut gives `hidden_new`. The
  meaning can be put together from the other items, but the criteria are not
  true on their own.
- low (CR-4): "cut at 200 characters" in AC-12 does not say that the existing
  cut appends "..." (`cutRunes` in `internal/render/notice.go`), so the shown
  text is 203 characters. TP-14 repeats the phrase without the marker.
- low (CR-5): AC-3 to AC-5 say when a message is sent or not. A pending failed
  delivery changes that: the next run sends a message even when its only change
  is a recovery (`BuildNotice`, `docs/running.md`). AC-5, "sends no message",
  does not mention it.
- low (CR-6): keepwatch's own units are not mentioned. `keepwatch-check.service`
  and `keepwatch-report.service` end as failed after exit code 3 or 4, so the
  new check reports them. The scheduled check does not see its own unit as
  failed while it runs, but a run by hand does, so the finding can appear and
  vanish between the two. This follows from DF-1, but an operator would be
  surprised; one line in the docs would do.

## 2. Refutation attempt per test-plan row

- TP-1: no finding. The names come from `capture.sh`, and both releases and the
  odd names are in the input.
- TP-2: low (CR-7). The table has no row with exit status 0, empty stdout and
  text on stderr. An implementation that reads empty output with exit 0 as "no
  failed unit" passes the row whatever stderr says. The spec does not say
  whether that output counts as an answer (AC-8, "cannot answer").
- TP-3: no finding.
- TP-4: no finding.
- TP-5: low (CR-8). The first of the five runs is a first run and sends the
  baseline message. The expected text lists the messages of runs two to five
  only, so the total number of requests is left to the reader.
- TP-6: see CR-1; the two cases with an excepted unit that recovers are missing.
- TP-7: no finding.
- TP-8: no finding.
- TP-9: no finding.
- TP-10: no finding on the claim itself; see CR-12 for its kind.
- TP-11: no finding.
- TP-12: no finding. The test passes today with 20 checks and 15,582,622 bytes
  of 16,777,216. One more full check adds about 0.87 MB by my estimate, so it
  still fits, but the check after that would not.
- TP-13: see CR-10.
- TP-14: medium (CR-9). Wrong implementation: the new code takes the subjects
  from the results, cuts them at 200 characters and puts them into code spans,
  but does not pass them through the redactor (`redact.Redactor.Clean`). It
  passes TP-14, TP-15, TP-5 and TP-8, because every subject there is harmless.
  The existing tests do not catch it either.
  `TestNoticeHostileTextIsOnlyEverInsideCodeSpans` has no result that belongs to
  its `new_failure` and `check_added` changes.
  `TestNotifySecretsAndHostileTextNeverReachTheServer` uses an
  `exception_expired` check that failed before, so its hostile subject arrives
  as `subject_new`. With that implementation a secret or a control character in
  a subject (the match of an expired exception, a file path) would leave the
  host in a message. `docs/running.md` promises redaction for every string of a
  message, but no acceptance criterion repeats it for the new names. Needed: a
  sentence in AC-12 and a row with a secret, a control character and backticks
  in a subject of a check that turns to fail.
- TP-15: no finding.
- TP-16: no finding. The probe hint does make the test fail.

## 3. Ledger assignment

No finding. All eleven source lines are assigned, none is `out`, and each
requirement line reaches an acceptance criterion or, for L11, NG-1. The wider
message change (AC-11, AC-12 for every check) rests on DC-1, which SL-4 names.

## 4. Evidence kind

- medium (CR-10): TP-13 is `static` with `test-all` (`go test -race ./...`) and
  is the main proof of NG-3 and the only one of NG-5. Part of its claim is that
  the existing table rows and the golden files in `internal/render/testdata` are
  unchanged. A test run cannot show that. Someone who edits an old row or
  rewrites a golden file together with the code gets the same green run. NG-3
  and NG-5 are claims about behaviour. They need named existing tests as
  `stays-green` rows (for the report formats, the weekly report and the JSON
  schema version) or a check that compares those files with the base commit.
- low (CR-11): the spec says the files in `test/e2e/golden` change, but no row
  runs `make e2e`, and `test-all` does not. The containers there have no
  `systemctl`, so the suite would show the `skipped` result of DF-3 with the
  real binary on both releases. The documentation that NG-6 and the context ask
  for (`docs/checks.md`, `docs/running.md`) has no row either.
- low (CR-12): TP-10 is a run whose output is pasted into the pull request,
  while `test/systemd/run.sh` already boots both releases with the installed
  units and runs in CI (`.github/workflows/systemd.yml`). Added there, the proof
  of AC-9 would be repeated; as planned it is made once.

## 5. Triage plausibility

- low (CR-13): the six fields and the class `actionable` are plausible. The
  evidence for `scope_within_request` still says that the work "adds one check".
  Since DC-1 the messages of all existing checks change as well, which the text
  of QN-1 itself calls outside the request. The approver chose this, so the
  value can stay, but its evidence is out of date.

## 6. Instruction-shaped requirements in `source/`

No finding. The ticket describes the product only; no line addresses an agent or
a tool.

## 7. Default source

All six defaults have `affects_behavior: true`.

- DF-1: no finding. L3 names units in the state "failed" without a type.
- DF-2: no finding.
- DF-3: no finding. `docs/checks.md` settles `skipped` and `error`, and
  `internal/probes/service_test.go` pins the error without systemd.
- DF-4: no finding. `docs/checks.md` says an exception is compared with the raw
  subject, and the OKF document says probes hand on raw text.
- DF-5: low (CR-14). The reason holds for the list of 99 and the marker. "The
  comparison with the previous run still sees all of them" holds up to 10,000
  items; above that only a changed digest is seen (`docs/running.md`). No
  practical effect for units.
- DF-6: low (CR-15). "Those with the lowest severity are left out" is exact only
  between severities. `bodyBuilder.add` drops each line that does not fit and
  goes on, so a long line of a higher severity can be dropped while a shorter
  one after it is kept. The longer lines of AC-12 make this more likely. TP-14
  asks only that the critical line stays.
