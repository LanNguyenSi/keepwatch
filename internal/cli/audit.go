package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/audit"
	"github.com/LanNguyenSi/keepwatch/internal/config"
	"github.com/LanNguyenSi/keepwatch/internal/redact"
	"github.com/LanNguyenSi/keepwatch/internal/render"
	"github.com/LanNguyenSi/keepwatch/internal/securefile"
)

// truncationNotice is what `audit verify` says about the one thing the
// chain cannot show: a log whose end was cut off at a record boundary is
// again a valid chain.
const truncationNotice = "note: truncation at the end of the log is not detected; compare the count and the last hash with a copy kept off this host\n"

const auditHelp = `
Subcommands:
  verify                 check the hash chain of state_dir/audit.jsonl
  show [--kind K] [--incident ID] [--since T] [--format F]
                         print the records of the audit log

Both only read the log; they never repair or append to it. They read a
snapshot of the file as it is when they start, up to the last complete line:
bytes after the last newline (a record the running keepwatch watch is
writing, or a torn end that its next start accounts for) are not read and
are not a broken chain. Records the daemon appends meanwhile are not part of
the snapshot.

Exit codes:
  0  verified, or shown
  1  the chain is broken (the first broken seq and the reason are printed;
     show has printed the records before it)
  2  usage error
  3  the configuration, state_dir or the audit log cannot be used or read
`

// auditSchemaVersion is the schema_version of the JSON that `audit show`
// prints on each line.
const auditSchemaVersion = 1

var auditSubs = map[string]bool{"verify": true, "show": true}

// runAudit dispatches `keepwatch audit <verify|show>`.
func runAudit(e env, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "-help" || args[0] == "--help") {
			fmt.Fprintln(stdout, "Usage: keepwatch audit <verify|show>")
			fmt.Fprint(stdout, auditHelp)
			return ExitOK
		}
		fmt.Fprintln(stderr, "keepwatch audit: missing subcommand (show, verify)")
		return ExitUsage
	}
	if !auditSubs[args[0]] {
		subs := make([]string, 0, len(auditSubs))
		for s := range auditSubs {
			subs = append(subs, s)
		}
		sort.Strings(subs)
		fmt.Fprintf(stderr, "keepwatch audit: unknown subcommand %s (have: %s)\n", quote(args[0]), strings.Join(subs, ", "))
		return ExitUsage
	}
	if args[0] == "verify" {
		return runAuditVerify(e, args[1:], stdout, stderr)
	}
	return runAuditShow(e, args[1:], stdout, stderr)
}

// snapshot is the part of the audit log that verify and show read.
type snapshot struct {
	data []byte
	// unread is the number of bytes after the last newline that were left
	// out.
	unread int
}

// readAuditLog loads the configuration and reads the audit log through
// securefile (the trust checks of the daemon apply). It never opens the log
// for writing and never uses audit.Open, which recovers a torn end. The file
// is read once, to its current end, and cut after the last newline: the
// writer puts a record down in one write that ends with the newline, so a
// complete line is a complete record and a partial last line is a record in
// the making, never a break. ok false means the error is printed and the
// caller exits ExitInternal.
func readAuditLog(e env, name, cfgPath string, stderr io.Writer) (snap snapshot, ok bool) {
	fail := func(format string, a ...any) {
		fmt.Fprintf(stderr, "keepwatch %s: %s\n", name, redact.Escape(fmt.Sprintf(format, a...)))
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		var errs config.Errors
		if errors.As(err, &errs) {
			for _, ce := range errs {
				fmt.Fprintln(stderr, redact.Escape(ce.Error()))
			}
		} else {
			fail("%v", err)
		}
		return snapshot{}, false
	}
	var owner securefile.OwnerOf
	if e.ownerOf != nil {
		owner = securefile.OwnerOf(e.ownerOf)
	}
	dir, err := securefile.OpenDir(cfg.StateDir, false, owner)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			fail("state_dir %s does not exist: keepwatch watch has not run here", cfg.StateDir)
		} else {
			fail("state_dir cannot be used: %v", err)
		}
		return snapshot{}, false
	}
	defer dir.Close()
	b, err := dir.ReadCapped(audit.FileName, audit.DefaultMaxSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			fail("there is no audit log in %s: keepwatch watch has not written one", cfg.StateDir)
		} else {
			fail("cannot read the audit log: %v", err)
		}
		return snapshot{}, false
	}
	cut := bytes.LastIndexByte(b, '\n') + 1
	return snapshot{data: b[:cut], unread: len(b) - cut}, true
}

// breakMessage is the one line that names a broken chain.
func breakMessage(name string, be *audit.BreakError) string {
	return fmt.Sprintf("keepwatch %s: audit log broken at seq %d (line %d, offset %d): %s: %s\n",
		name, be.Seq, be.Line, be.Offset, redact.Escape(string(be.Reason)), redact.Escape(be.Detail))
}

func unreadNotice(n int) string {
	return fmt.Sprintf("note: %d byte(s) after the last newline were not read (a record being written, or a torn end that the next start of keepwatch watch accounts for)\n", n)
}

func runAuditVerify(e env, args []string, stdout, stderr io.Writer) int {
	var cfgPath string
	if _, code, done := parseArgs("audit verify", "keepwatch audit verify [--config FILE]", 0, args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&cfgPath, "config", "", "main configuration file (default "+config.DefaultPath+")")
	}); done {
		return code
	}
	snap, ok := readAuditLog(e, "audit verify", cfgPath, stderr)
	if !ok {
		return ExitInternal
	}
	res, err := audit.Verify(bytes.NewReader(snap.data))
	var be *audit.BreakError
	if errors.As(err, &be) {
		fmt.Fprint(stderr, breakMessage("audit verify", be))
		return ExitError
	}
	if err != nil {
		fmt.Fprintf(stderr, "keepwatch audit verify: cannot read the audit log: %s\n", redact.Escape(err.Error()))
		return ExitInternal
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "audit log ok: %d records, last hash %s\n", res.Count, redact.Escape(res.LastHash))
	if res.TornLines > 0 {
		fmt.Fprintf(&sb, "torn regions accounted for by an audit_recovered record: %d\n", res.TornLines)
	}
	if snap.unread > 0 {
		sb.WriteString(unreadNotice(snap.unread))
	}
	sb.WriteString(truncationNotice)
	return writeOut(stdout, stderr, "audit verify", sb.String())
}

// recordView is the JSON form of one audit record, one object per line.
type recordView struct {
	SchemaVersion int    `json:"schema_version"`
	Seq           uint64 `json:"seq"`
	Time          string `json:"time"`
	Kind          string `json:"kind"`
	IncidentID    string `json:"incident_id,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	Summary       string `json:"summary"`
	Prev          string `json:"prev"`
	Hash          string `json:"hash"`
}

func runAuditShow(e env, args []string, stdout, stderr io.Writer) int {
	var cfgPath, kind, incidentID, sinceS, formatS string
	if _, code, done := parseArgs("audit show", "keepwatch audit show [--kind K] [--incident ID] [--since T] [--format F]", 0, args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&cfgPath, "config", "", "main configuration file (default "+config.DefaultPath+")")
		fs.StringVar(&kind, "kind", "", "only records of this kind, for example incident_ack")
		fs.StringVar(&incidentID, "incident", "", "only records of this incident id")
		fs.StringVar(&sinceS, "since", "", "only records at or after this time (RFC 3339, for example 2026-03-04T05:06:07Z)")
		fs.StringVar(&formatS, "format", string(render.Text), "output format: text, or json (one object per line)")
	}); done {
		return code
	}
	format, ok := textOrJSON("audit show", formatS, stderr)
	if !ok {
		return ExitUsage
	}
	var filter audit.Filter
	if kind != "" {
		filter.Kinds = []audit.Kind{audit.Kind(kind)}
	}
	filter.IncidentID = incidentID
	if sinceS != "" {
		t, err := time.Parse(time.RFC3339, sinceS)
		if err != nil {
			fmt.Fprintf(stderr, "keepwatch audit show: --since: %s is not an RFC 3339 time\n", quote(sinceS))
			return ExitUsage
		}
		filter.Since = t
	}
	snap, ok := readAuditLog(e, "audit show", cfgPath, stderr)
	if !ok {
		return ExitInternal
	}
	var writeErr error
	err := audit.Show(bytes.NewReader(snap.data), filter, func(r audit.Record) error {
		var line string
		if format == render.JSON {
			b, err := json.Marshal(recordView{SchemaVersion: auditSchemaVersion, Seq: r.Seq, Time: stamp(r.Time),
				Kind: string(r.Kind), IncidentID: r.IncidentID, Fingerprint: r.Fingerprint, Summary: r.Summary, Prev: r.Prev, Hash: r.Hash})
			if err != nil {
				return err
			}
			line = string(b) + "\n"
		} else {
			line = textRecord(r)
		}
		if _, err := io.WriteString(stdout, line); err != nil {
			writeErr = err
			return err
		}
		return nil
	})
	var be *audit.BreakError
	switch {
	case err == nil:
		return ExitOK
	case errors.As(err, &be):
		fmt.Fprint(stderr, breakMessage("audit show", be))
		return ExitError
	case writeErr != nil:
		fmt.Fprintf(stderr, "keepwatch audit show: cannot write the output: %s\n", redact.Escape(writeErr.Error()))
		return ExitInternal
	}
	fmt.Fprintf(stderr, "keepwatch audit show: %s\n", redact.Escape(err.Error()))
	return ExitInternal
}

// textRecord is one record as a line of text; every string of the record is
// escaped for the terminal.
func textRecord(r audit.Record) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d  %s  %s", r.Seq, stamp(r.Time), redact.Escape(string(r.Kind)))
	if r.IncidentID != "" {
		sb.WriteString("  incident=" + redact.Escape(r.IncidentID))
	}
	if r.Fingerprint != "" {
		sb.WriteString("  fingerprint=" + redact.Escape(r.Fingerprint))
	}
	if r.Summary != "" {
		sb.WriteString("  " + redact.Escape(r.Summary))
	}
	sb.WriteString("\n")
	return sb.String()
}
