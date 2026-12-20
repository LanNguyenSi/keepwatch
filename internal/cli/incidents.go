package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/config"
	"github.com/LanNguyenSi/keepwatch/internal/incident"
	"github.com/LanNguyenSi/keepwatch/internal/redact"
	"github.com/LanNguyenSi/keepwatch/internal/render"
	"github.com/LanNguyenSi/keepwatch/internal/requests"
	"github.com/LanNguyenSi/keepwatch/internal/securefile"
)

// incidentsSchemaVersion is the schema_version of the JSON that
// `incidents` and `incident show` print.
const incidentsSchemaVersion = 1

// applyDelay is what the output says about when the daemon applies a
// request: it works through the spool once per housekeeping pass.
const applyDelay = "about 30 seconds"

const incidentsHelp = `
Lists the incidents of the watch daemon from state_dir/incidents.json. The
file is only read, never written. --state filters by state (default: all).

Exit codes:
  0  listed
  2  usage error
  3  the configuration, state_dir or the incident file cannot be used
`

const incidentHelp = `
Subcommands:
  show <id>              print one incident
  ack <id> [--note TEXT]   ask the daemon to acknowledge an incident
  close <id> [--note TEXT] ask the daemon to close an incident

ack and close only drop a request into state_dir/requests: the running
keepwatch watch applies it (within ` + applyDelay + `) and records it in the
audit log. The incident file is never modified by these commands.

Exit codes:
  0  done (the request was handed over)
  1  no incident has that id, or its state does not allow the change
  2  usage error
  3  the configuration, state_dir, the incident file or the requests
     directory cannot be used
`

// incidentView is the JSON form of an incident.
type incidentView struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	State       string `json:"state"`
	Title       string `json:"title"`
	Summary     string `json:"summary"`
	Count       int    `json:"count"`
	FirstSeen   string `json:"first_seen"`
	LastSeen    string `json:"last_seen"`
	Notify      bool   `json:"notify"`
	ReopenCount int    `json:"reopen_count"`
	NotifiedAt  string `json:"notified_at,omitempty"`
	// ClosedBy says how a closed incident was closed: request (by hand),
	// idle (after the idle-close period), fixed (a run showed the problem is
	// gone) or unknown (closed before keepwatch stored the reason). It is
	// left out for an open or acked incident.
	ClosedBy string `json:"closed_by,omitempty"`
}

func toView(in incident.Incident) incidentView {
	v := incidentView{
		ID: in.ID, Fingerprint: string(in.Fingerprint), RuleID: in.RuleID,
		Severity: string(in.Severity), State: string(in.State),
		Title: in.Title, Summary: in.Summary, Count: in.Count,
		FirstSeen: stamp(in.FirstSeen), LastSeen: stamp(in.LastSeen),
		Notify: in.Notify, ReopenCount: in.ReopenCount,
	}
	if !in.NotifiedAt.IsZero() {
		v.NotifiedAt = stamp(in.NotifiedAt)
	}
	if in.State == incident.StateClosed {
		v.ClosedBy = string(in.Closed)
		if v.ClosedBy == "" {
			v.ClosedBy = "unknown"
		}
	}
	return v
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// loadIncidents loads the configuration and opens the incident file for
// reading only (incident.Open reads and never writes). Every failure is
// ExitInternal, and the code is the one to return when ok is false.
func loadIncidents(e env, name, cfgPath string, stderr io.Writer) (cfg *config.Config, st *incident.Store, ok bool) {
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
		return nil, nil, false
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
		return nil, nil, false
	}
	defer dir.Close()
	st, err = incident.Open(dir)
	if err != nil {
		fail("%v", err)
		return nil, nil, false
	}
	return cfg, st, true
}

// parseArgs parses flags and the positional arguments of a subcommand: want
// of them (0 or 1), which may come before, between or after the flags (the
// flag package stops at the first one). After a "--" everything is
// positional. A wrong number is a usage error.
func parseArgs(name, usageLine string, want int, args []string, stdout, stderr io.Writer, define func(*flag.FlagSet)) (pos []string, code int, done bool) {
	// One flag set for all rounds: defining the flags again would reset
	// the ones already parsed.
	fs := flag.NewFlagSet("keepwatch "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	define(fs)
	for {
		if err := fs.Parse(args); err != nil {
			if err == flag.ErrHelp {
				fmt.Fprintf(stdout, "Usage: %s\n", usageLine)
				fs.SetOutput(stdout)
				fs.PrintDefaults()
				return nil, ExitOK, true
			}
			return nil, ExitUsage, true
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		if len(args) > len(rest) && args[len(args)-len(rest)-1] == "--" {
			pos = append(pos, rest...)
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	if len(pos) > want {
		fmt.Fprintf(stderr, "keepwatch %s: unexpected argument %s\n", name, quote(pos[want]))
		return nil, ExitUsage, true
	}
	if len(pos) < want {
		fmt.Fprintf(stderr, "keepwatch %s: missing incident id\nUsage: %s\n", name, usageLine)
		return nil, ExitUsage, true
	}
	return pos, 0, false
}

func quote(s string) string { return `"` + redact.Escape(s) + `"` }

// runIncidents implements `keepwatch incidents`.
func runIncidents(e env, args []string, stdout, stderr io.Writer) int {
	var cfgPath, stateS, formatS string
	if _, code, done := parseArgs("incidents", "keepwatch incidents [--state S] [--format F]", 0, args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&cfgPath, "config", "", "main configuration file (default "+config.DefaultPath+")")
		fs.StringVar(&stateS, "state", "all", "show incidents in this state: open, acked, closed or all")
		fs.StringVar(&formatS, "format", string(render.Text), "output format: text or json")
	}); done {
		if code == ExitOK {
			fmt.Fprint(stdout, incidentsHelp)
		}
		return code
	}
	switch stateS {
	case "open", "acked", "closed", "all":
	default:
		fmt.Fprintf(stderr, "keepwatch incidents: --state: %s is not one of open, acked, closed, all\n", quote(stateS))
		return ExitUsage
	}
	format, ok := textOrJSON("incidents", formatS, stderr)
	if !ok {
		return ExitUsage
	}
	_, st, ok := loadIncidents(e, "incidents", cfgPath, stderr)
	if !ok {
		return ExitInternal
	}
	var list []incident.Incident
	for _, in := range st.List() {
		if stateS == "all" || string(in.State) == stateS {
			list = append(list, in)
		}
	}
	if format == render.JSON {
		views := make([]incidentView, 0, len(list))
		for _, in := range list {
			views = append(views, toView(in))
		}
		return writeJSON(stdout, stderr, "incidents", struct {
			SchemaVersion int            `json:"schema_version"`
			Incidents     []incidentView `json:"incidents"`
		}{incidentsSchemaVersion, views})
	}
	var sb strings.Builder
	if len(list) == 0 {
		sb.WriteString("no incidents")
		if stateS != "all" {
			sb.WriteString(" in state " + redact.Escape(stateS))
		}
		sb.WriteString("\n")
	}
	for _, in := range list {
		fmt.Fprintf(&sb, "%s  %-6s  %-8s  x%d  last %s  %s  %s\n",
			redact.Escape(in.ID), redact.Escape(string(in.State)), redact.Escape(string(in.Severity)),
			in.Count, stamp(in.LastSeen), redact.Escape(in.RuleID), redact.Escape(in.Title))
	}
	return writeOut(stdout, stderr, "incidents", sb.String())
}

func textOrJSON(name, s string, stderr io.Writer) (render.Format, bool) {
	f, err := render.ParseFormat(s)
	if err != nil || f == render.Markdown {
		fmt.Fprintf(stderr, "keepwatch %s: --format: %s is not one of text, json\n", name, quote(s))
		return "", false
	}
	return f, true
}

func writeOut(stdout, stderr io.Writer, name, s string) int {
	if _, err := io.WriteString(stdout, s); err != nil {
		fmt.Fprintf(stderr, "keepwatch %s: cannot write the output: %s\n", name, redact.Escape(err.Error()))
		return ExitInternal
	}
	return ExitOK
}

func writeJSON(stdout, stderr io.Writer, name string, v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "keepwatch %s: %s\n", name, redact.Escape(err.Error()))
		return ExitInternal
	}
	return writeOut(stdout, stderr, name, string(b)+"\n")
}

var incidentSubs = map[string]bool{"show": true, "ack": true, "close": true}

// runIncident dispatches `keepwatch incident <show|ack|close>`.
func runIncident(e env, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "-help" || args[0] == "--help") {
			fmt.Fprintln(stdout, "Usage: keepwatch incident <show|ack|close> <id>")
			fmt.Fprint(stdout, incidentHelp)
			return ExitOK
		}
		fmt.Fprintln(stderr, "keepwatch incident: missing subcommand (ack, close, show)")
		return ExitUsage
	}
	if !incidentSubs[args[0]] {
		subs := make([]string, 0, len(incidentSubs))
		for s := range incidentSubs {
			subs = append(subs, s)
		}
		sort.Strings(subs)
		fmt.Fprintf(stderr, "keepwatch incident: unknown subcommand %s (have: %s)\n", quote(args[0]), strings.Join(subs, ", "))
		return ExitUsage
	}
	if args[0] == "show" {
		return runIncidentShow(e, args[1:], stdout, stderr)
	}
	return runIncidentRequest(e, requests.Action(args[0]), args[1:], stdout, stderr)
}

func runIncidentShow(e env, args []string, stdout, stderr io.Writer) int {
	var cfgPath, formatS string
	pos, code, done := parseArgs("incident show", "keepwatch incident show <id> [--format F]", 1, args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&cfgPath, "config", "", "main configuration file (default "+config.DefaultPath+")")
		fs.StringVar(&formatS, "format", string(render.Text), "output format: text or json")
	})
	if done {
		return code
	}
	format, ok := textOrJSON("incident show", formatS, stderr)
	if !ok {
		return ExitUsage
	}
	_, st, ok := loadIncidents(e, "incident show", cfgPath, stderr)
	if !ok {
		return ExitInternal
	}
	in, found := st.Get(pos[0])
	if !found {
		fmt.Fprintf(stderr, "keepwatch incident show: no incident %s\n", quote(pos[0]))
		return ExitError
	}
	if format == render.JSON {
		return writeJSON(stdout, stderr, "incident show", toView(in))
	}
	v := toView(in)
	var sb strings.Builder
	line := func(k, val string) { fmt.Fprintf(&sb, "%-12s %s\n", k+":", redact.Escape(val)) }
	line("id", v.ID)
	line("state", v.State)
	if v.ClosedBy != "" {
		line("closed by", v.ClosedBy)
	}
	line("severity", v.Severity)
	line("rule", v.RuleID)
	line("title", v.Title)
	line("summary", v.Summary)
	line("count", fmt.Sprint(v.Count))
	line("first seen", v.FirstSeen)
	line("last seen", v.LastSeen)
	line("reopened", fmt.Sprint(v.ReopenCount))
	line("notify", fmt.Sprint(v.Notify))
	if v.NotifiedAt != "" {
		line("notified", v.NotifiedAt)
	}
	line("fingerprint", v.Fingerprint)
	return writeOut(stdout, stderr, "incident show", sb.String())
}

// runIncidentRequest implements `incident ack` and `incident close`: it
// checks the id against the incident file as it is now (read only), then
// hands the request to the daemon through the spool. It never changes the
// incident file; the daemon is its only writer. The state check is advice
// from the file as read: the daemon decides again when it applies the
// request.
func runIncidentRequest(e env, action requests.Action, args []string, stdout, stderr io.Writer) int {
	name := "incident " + string(action)
	var cfgPath, note string
	pos, code, done := parseArgs(name, "keepwatch "+name+" <id> [--note TEXT]", 1, args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&cfgPath, "config", "", "main configuration file (default "+config.DefaultPath+")")
		fs.StringVar(&note, "note", "", "a note for the audit log (at most 1024 bytes)")
	})
	if done {
		return code
	}
	cfg, st, ok := loadIncidents(e, name, cfgPath, stderr)
	if !ok {
		return ExitInternal
	}
	in, found := st.Get(pos[0])
	if !found {
		fmt.Fprintf(stderr, "keepwatch %s: no incident %s\n", name, quote(pos[0]))
		return ExitError
	}
	to := incident.StateAcked
	if action == requests.ActionClose {
		to = incident.StateClosed
	}
	if !incident.CanTransition(in.State, to) {
		fmt.Fprintf(stderr, "keepwatch %s: incident %s is %s and cannot become %s\n", name, quote(in.ID), redact.Escape(string(in.State)), to)
		return ExitError
	}
	_, err := requests.Submit(cfg.StateDir, requests.Request{Action: action, IncidentID: in.ID, Note: note, RequestedAt: e.withDefaults().now()})
	if errors.Is(err, requests.ErrInvalidRequest) {
		fmt.Fprintf(stderr, "keepwatch %s: %s\n", name, redact.Escape(err.Error()))
		return ExitUsage
	}
	if err != nil {
		fmt.Fprintf(stderr, "keepwatch %s: cannot hand over the request: %s\n", name, redact.Escape(err.Error()))
		return ExitInternal
	}
	verb := map[requests.Action]string{requests.ActionAck: "acknowledge", requests.ActionClose: "close"}[action]
	return writeOut(stdout, stderr, name, fmt.Sprintf("requested: %s incident %s\nkeepwatch watch will apply it within %s; nothing has changed yet\n", verb, redact.Escape(in.ID), applyDelay))
}
