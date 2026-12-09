---
type: invariant
title: The audit chain is hashed over bytes nobody can re-spell, and says nothing about its end
description: Why the audit log has a hand-written canonical encoding, what text may enter a record (cleaned summaries, raw-derived fingerprints), and the one thing the chain cannot show, a cut-off tail, with where that limit is stated and what would close it.
tags: [audit, hash-chain, redaction, invariants, limits]
timestamp: 2026-12-09T12:50:31Z
sources:
  - internal/audit/record.go
  - internal/audit/format.go
  - internal/audit/verify.go
  - internal/audit/writer.go
  - internal/watch/record.go
  - internal/event/event.go
  - internal/cli/audit.go
  - docs/running.md
---

The audit log is `audit.jsonl` in `state_dir`: one record per line, each with
the SHA-256 of its own bytes and the hash of the record before it. Four
properties together make that worth reading back, and each one rests on a
decision that is easy to undo by accident.

**The bytes are canonical, and the reader insists on it.** The encoder is
written by hand, because the hash needs a form that no library version may
change (`internal/audit/record.go:10#"The encoder is written by hand"`): the
fields in one fixed order, no spaces, the time in UTC with nine digits and a
literal `Z`, and strings escaped only as `\"`, `\\` and `\u00xx` for the bytes
below 0x20 and 0x7f, so the encoding is reversible and injective
(`internal/audit/format.go:105#"func encodeBody"`). The hash is over the line up to and
including the `prev` field, which makes it cover the link to the record
before (`internal/audit/format.go:126#"func hashOf"`). The reader does not
parse leniently and then hash what it understood: it decodes a line, encodes
the record again and compares byte for byte, so every byte of an accepted line
is significant and a re-spelled but equivalent line is a break
(`internal/audit/format.go:187#"decoded, encoded again and compared byte for byte"`).
A change that "only" switches the encoder to `encoding/json` or adds a field
therefore invalidates every log that exists.

**Only cleaned text enters a summary.** A record's `Summary` is cleaned text,
never raw journal or probe text (`internal/audit/record.go:64#"Summary is CLEANED"`).
The cleaning is not done here: the daemon passes every string that began as
host text through its one `Clean` call before it reaches a record, a request
note, an error that quotes input and the cause of a refused cursor alike
(`internal/watch/line.go:16#"func (d *Daemon) safe"`), and cuts a summary to
512 bytes at a character boundary afterwards, never before
(`internal/watch/record.go:30#"cutBytes(summary, maxRecordSummary)"`). The cut
comes last for the same reason as everywhere else in the bundle: a cut in front of the
redactor splits a secret so that no pattern matches it
(`invariant-single-transformation.md`). The log itself cannot clean, but it
refuses what could not have been stored: a string that is not valid UTF-8, a
field over its limit, an empty kind, a year outside 1 to 9999
(`internal/audit/writer.go:327#"if err := validate(r); err != nil {"`), and the
reader applies the same rules, so what the writer could not store is not read
as a record either. A refused record is counted and audited as `input_error`;
it never stops the log.

**Fingerprints are raw on purpose.** The `fingerprint` of a record is the
incident's fingerprint, a lowercase hex SHA-256 over the raw values of the
rule id and what it is about, and it is derived from raw text so that a change
of the redaction patterns can never merge or split incidents
(`internal/event/event.go:113#"never derived from cleaned text"`). The consequence
for the log is that the one field a reader joins records on is stable across
versions of the redactor, and that it carries no host text itself: a hash of a
secret-bearing subject can be compared, not read. The incident id is a short
generated value. Neither of the two is cleaned or cut, and neither needs to be.

**The end is not protected.** A log without its last records is again a valid
chain, so cutting the tail at a record boundary passes every check, and the
hashes are unkeyed, so whoever can write the file can rewrite all of it with a
consistent chain (`internal/audit/verify.go:69#"Truncation at the end"`,
`internal/audit/verify.go:73#"Authenticity"`). The limit is stated three times
on purpose: on `Verify` for the reader of the code, in the output of
`keepwatch audit verify` for the operator, which prints it on every run
(`internal/cli/audit.go:25#"truncation at the end of the log is not detected"`), and in
`docs/running.md`. What would close it is a copy of the record count and of
`Result.LastHash` kept off the host and compared with a fresh run; keepwatch
does not make or keep that copy yet (the roadmap puts it in a later stage), so
today the check detects a change inside the chain and a shortened log only for
an operator who kept the two values.

The chain still does work that is cheap to forget. Torn bytes after a crash are
accounted for by one `audit_recovered` record that names their offset, length
and hash, and only the log's own open can write it (`Append` refuses that kind),
so a recovery is visible and the daemon itself cannot write one to explain a gap. A
recovery record whose torn region was cut out of the log is itself a break.
The daemon treats every recovery as security relevant and sends a notice, since
the bytes in the torn region may hold a record that was erased and whose
sequence number is then reused.
