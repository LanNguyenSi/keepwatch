---
digest: sha256:014720764ec701545ff5c245139114c1c15e37d86019092a2cd2fb453d2264a9
independent: true
round: 2
open:
  high: 0
  medium: 0
---

Read: full, round 2

Read: spec.md, testplan.yaml, bindings.yaml, questions.json, triage.json,
source/, and the code, tests and docs of the repository they name. Not
opened: discovery.md, drafts/, review/. acks.yaml was seen in a directory
listing and not read. No test was run; statements about tests come from
reading them.

## 1. Builder check

The goal can be built from the directory and the repository. The message line,
the count N, the severity, the id and the rule for stderr are all decided. The
systemctl command is left to the builder on purpose, and the output has to be
captured first; the spec says so.

- low, L-1 (AC-1, AC-6): both say that the check is `excepted` when exceptions
  cover all failed units. This does not hold above 100 units with exceptions
  that use `match`: exceptions are applied to listed items only, and the marker
  "(N more not shown)" is never covered, so the check stays `fail`
  (`applyExceptions` in internal/engine/engine.go, `limitEvidence` in
  internal/probes/evidence.go). AC-12 and DF-7 assume this behaviour, but AC-1
  refers to DF-5 only for what is listed. One clause in AC-6 would settle it.
- low, L-2 (AC-5): the sentence for an excepted unit says "excepted -> pass"
  when no unit is failed any more. If an uncovered unit was failed in the
  previous run too, the check was `fail`, so the change is `fixed` and not
  "excepted -> pass". The sentence holds only when the previous status was
  `excepted`. NG-7 forbids a change of the comparison, so a builder is not
  misled in code, only when writing a test.
- low, L-3 (DF-5, AC-8): "counts exactly up to 10,000" depends on the listing
  being read completely. The runner cuts output at 1 MiB by default
  (`DefaultMaxOutput` in internal/execx/execx.go), and cut output is `error`.
  At 10,000 units that leaves about 104 bytes per line for name, states and
  description, so a build with the default limit can report `error` well before
  10,000 units. The spec does not say whether the limit must be raised. The
  result is never a wrong pass, and the number is far from practice.
- low, L-4 (AC-12): it does not say what happens when the same subject is listed
  twice. This could arise with two expired exceptions for the same check and
  `match`, whose results share the id `exception_expired`; I did not check
  whether the configuration refuses that. The state removes duplicates
  (`addItem`), `findingLine` does not. Named twice or once, and counted twice or
  once, is open.

## 2. Refutation attempt per test-plan row

- TP-1: low, L-5. A parser that accepts only names starting with a letter or a
  digit, like `unitPattern` in internal/probes/service.go, passes the row and
  turns a failed `-.mount` into `error`, although DF-1 counts mounts. The input
  has a `\x2d` name but no name that starts with "-".
- TP-2: low, L-6. "A line cut in the middle" does not say where. A cut inside
  the description can look like a complete line; only a cut inside the name or
  the states, or a missing last line end, can be recognised. The row should
  name the cut. The binding also lists no fixture, although the row needs the
  "System has not been booted" answer captured for the new command (the existing
  capture is for `is-active`).
- TP-3: no finding. The lists are written by the test's author, but the rules on
  the verb and on --user, --global and --machine stand on their own.
- TP-4: no finding beyond L-3 (150 units do not come near the output limit).
- TP-5: low, L-7. The second sentence of AC-4 (a unit behind the cut is counted
  in a `hidden_new` alert) has no row for the new check. A probe that returns
  the cut list is compared by existing code, and TP-4 proves the key set, so
  the risk is small.
- TP-6, TP-7, TP-8, TP-9: no finding.
- TP-10: no finding. The place named in test/systemd/measure.sh and the "ok" and
  "FAIL" lines exist as described, and the workflow runs on every pull request
  and weekly.
- TP-11: no finding.
- TP-12: low, L-8. NG-4 also says that the state file keeps its schema version.
  The bound test uses the constant `SchemaVersion`, so a build that raises the
  version passes this row, and no other row claims it.
- TP-13: see L-11.
- TP-14: low, L-9. The table has no check that is new (`check_added`) and is in
  `warn` or `error`. Wrong implementation: name the subjects for every
  `check_added` with the selection of `findingLine`, which leaves out `error`
  but not `warn`. It passes every row, and a new authorized_keys check in
  `warn` then names subjects, against AC-13. `hidden_new` and `set_changed`
  lines are not in the table either.
- TP-15, TP-16, TP-17: no finding. The edit in the probe hint of TP-16 would
  break the string that the test looks for.
- TP-18, TP-19, TP-21, TP-22, TP-23: no finding for what each claims. Low, L-10:
  NG-5 also covers the Markdown report. Its change lines are compared only by
  TestGolden, which has no row; TP-13 runs it, but a golden file rewritten with
  the change would pass. TP-15 and TP-23 look at the text report, TP-15 and
  TP-18 at JSON.
- TP-20: no finding for its claim. The parameters of the other eight existing
  checks (for example the limits of disk.usage) are compared by no row, since
  TP-8 compares id, kind and severity. Counted with L-11.
- TP-24: no finding. The containers have no systemctl; the golden files show the
  two existing service checks as skipped for that reason.
- TP-25: low, L-12. The Context names more places that must change: the container
  table in docs/development.md, the size of the largest state in docs/running.md
  and internal/state/state.go, README.md, and the line about the manual run in
  docs/checks.md. Neither an acceptance criterion nor this row asks for them, so
  they can be forgotten with every row green.

## 3. Ledger assignment

No finding. All eleven source lines are assigned, none is `out`, and each
requirement line reaches the criterion it belongs to (L5 to AC-5, L6 to AC-6,
L7 to AC-7, L8 to AC-8, L9 to AC-9, L10 to AC-10, L11 to NG-1).

## 4. Evidence kind

- low, L-11 (TP-13): a `static` row stands for the behaviour claim NG-3. Its note
  admits that a green suite does not show that old rows and golden files were
  left alone, and refers to other rows. Those rows cover ids, kinds, severities
  and twelve identifying parameters, not all parameters of the 20 checks.
- TP-10 and TP-24 as `runtime`, with a negative control and a comparison with
  the base: no finding. TP-25 as `manual`: no finding, it is about prose.

## 5. Triage plausibility

- low, L-13: `single_goal` and `scope_within_request` are `yes` with evidence
  from the request only. DC-1 adds a change of the message for every check, and
  the Context says that this goes beyond the ticket. GOAL does not mention it
  either. The operator decided it (QN-1), so it is a gap in the record and not an
  open decision. The evidence of `core_is_decision` points to discovery.md,
  which a reader of the normative layer does not have.
- The other fields and the class `actionable`: no finding. The count of 14 kinds
  is right.

## 6. Instruction-shaped requirements in source/

No finding. No line of the request addresses an agent or a tool. "keepwatch only
reads: it does not restart or reset units." and "The watch daemon does not
change." are limits of the product.

## 7. Default source

No finding. DF-1 and DF-2 cite a request line that leaves no unit out. DF-3
cites the rule in docs/checks.md, a test and L8. DF-4 and DF-5 cite documents
that state the rule (the practical limit of DF-5 is L-3). DF-6 matches
`bodyBuilder.add` and `changeNotice`. DF-7 cites two functions that do exactly
this; `openLine` in internal/render/digest.go does it for a cut list whose
listed items are all excepted.

## Delta against round 1

Written by the main agent, not by the blind reader, from the archived round 1
(`review/history/coldread.r1.md`) and a mechanical diff of `spec.md` and
`testplan.yaml`.

- Fixed, medium: CR-1 (AC-5 and TP-6 hold both outcomes for an excepted unit),
  CR-9 (AC-15 and TP-17), CR-10 (TP-13 claims the suite only; TP-18 to TP-23
  bind existing tests; TP-8 and TP-15 are wider).
- Fixed, low: CR-2 (DF-7), CR-3, CR-4, CR-5, CR-6, CR-7 (QN-7, DC-7, AC-8 and
  TP-2), CR-8, CR-11 (TP-24 and TP-25), CR-12 (TP-10 is a step of the systemd
  harness), CR-14, CR-15.
- Open, low: CR-13, the evidence text of `scope_within_request` in
  `triage.json` is older than DC-1. L-13 of this round is the same point.

Open after this round: no high, no medium, 13 low (L-1 to L-13). The lows L-1
to L-12 go into the briefing of the implementation.
