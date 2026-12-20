package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/event"
	"github.com/LanNguyenSi/keepwatch/internal/incident"
	"github.com/LanNguyenSi/keepwatch/internal/requests"
	"github.com/LanNguyenSi/keepwatch/internal/result"
	"github.com/LanNguyenSi/keepwatch/internal/securefile"
)

type incFix struct {
	t        *testing.T
	stateDir string
	cfgPath  string
}

func newIncFix(t *testing.T) *incFix {
	t.Helper()
	dir := t.TempDir()
	f := &incFix{t: t, stateDir: filepath.Join(dir, "state"), cfgPath: filepath.Join(dir, "keepwatch.yaml")}
	if err := os.Mkdir(f.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := "state_dir: " + strconv.Quote(f.stateDir) + "\n"
	if err := os.WriteFile(f.cfgPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

var incT0 = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

// add stores an incident through the incident package, as the daemon would,
// and returns its id. The text is stored as given (the store never cleans).
func (f *incFix) add(n int, sev result.Severity, title, summary string) string {
	f.t.Helper()
	d, err := securefile.OpenDir(f.stateDir, false, securefile.DefaultOwnerOf)
	if err != nil {
		f.t.Fatal(err)
	}
	defer d.Close()
	st, err := incident.Open(d)
	if err != nil {
		f.t.Fatal(err)
	}
	fp := event.Fingerprint(strings.Repeat(strconv.Itoa(n), 64))
	if _, err := st.Apply(event.Signal{RuleID: "ssh.bruteforce", Fingerprint: fp, Severity: sev, Time: incT0}, incident.Display{Title: title, Summary: summary}); err != nil {
		f.t.Fatal(err)
	}
	for _, in := range st.List() {
		if in.Fingerprint == fp {
			return in.ID
		}
	}
	f.t.Fatal("incident not stored")
	return ""
}

func (f *incFix) setState(id string, to incident.State) {
	f.t.Helper()
	d, err := securefile.OpenDir(f.stateDir, false, securefile.DefaultOwnerOf)
	if err != nil {
		f.t.Fatal(err)
	}
	defer d.Close()
	st, err := incident.Open(d)
	if err != nil {
		f.t.Fatal(err)
	}
	switch to {
	case incident.StateAcked:
		_, err = st.Ack(id)
	case incident.StateClosed:
		_, err = st.Close(id)
	}
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *incFix) file() []byte {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.stateDir, incident.FileName))
	if err != nil && !os.IsNotExist(err) {
		f.t.Fatal(err)
	}
	return b
}

func (f *incFix) run(args ...string) (int, string, string) {
	f.t.Helper()
	var out, errb bytes.Buffer
	a := append([]string{args[0]}, "--config", f.cfgPath)
	code := dispatch(env{}, append(a, args[1:]...), &out, &errb)
	return code, out.String(), errb.String()
}

// runSub runs `incident <sub> ...` with the configuration flag after the
// subcommand.
func (f *incFix) runSub(sub string, args ...string) (int, string, string) {
	f.t.Helper()
	var out, errb bytes.Buffer
	a := append([]string{"incident", sub, "--config", f.cfgPath}, args...)
	code := dispatch(env{}, a, &out, &errb)
	return code, out.String(), errb.String()
}

func (f *incFix) pending() []requests.Item {
	f.t.Helper()
	b, err := requests.Pending(f.stateDir)
	if err != nil {
		f.t.Fatal(err)
	}
	return b.Items
}

func TestIncidentsListFiltersByState(t *testing.T) {
	f := newIncFix(t)
	a := f.add(1, result.High, "open one", "s")
	b := f.add(2, result.Low, "acked one", "s")
	c := f.add(3, result.Low, "closed one", "s")
	f.setState(b, incident.StateAcked)
	f.setState(c, incident.StateClosed)
	for _, tc := range []struct {
		args []string
		want []string
		not  []string
	}{
		{nil, []string{a, b, c}, nil},
		{[]string{"--state", "all"}, []string{a, b, c}, nil},
		{[]string{"--state", "open"}, []string{a}, []string{b, c}},
		{[]string{"--state", "acked"}, []string{b}, []string{a, c}},
		{[]string{"--state", "closed"}, []string{c}, []string{a, b}},
	} {
		code, out, errs := f.run(append([]string{"incidents"}, tc.args...)...)
		if code != ExitOK || errs != "" {
			t.Fatalf("%v: exit %d stderr %q", tc.args, code, errs)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: output lacks %s:\n%s", tc.args, w, out)
			}
		}
		for _, n := range tc.not {
			if strings.Contains(out, n) {
				t.Errorf("%v: output has %s:\n%s", tc.args, n, out)
			}
		}
	}
}

func TestIncidentsEmpty(t *testing.T) {
	f := newIncFix(t)
	code, out, _ := f.run("incidents")
	if code != ExitOK || out != "no incidents\n" {
		t.Errorf("exit %d out %q", code, out)
	}
	code, out, _ = f.run("incidents", "--state", "open")
	if code != ExitOK || out != "no incidents in state open\n" {
		t.Errorf("exit %d out %q", code, out)
	}
	code, out, _ = f.run("incidents", "--format", "json")
	var doc struct {
		SchemaVersion int               `json:"schema_version"`
		Incidents     []json.RawMessage `json:"incidents"`
	}
	if err := json.Unmarshal([]byte(out), &doc); code != ExitOK || err != nil || doc.Incidents == nil || len(doc.Incidents) != 0 || doc.SchemaVersion != 1 {
		t.Errorf("exit %d out %q err %v", code, out, err)
	}
}

func TestIncidentsJSONAndShow(t *testing.T) {
	f := newIncFix(t)
	id := f.add(1, result.High, "the title", "the summary")
	code, out, _ := f.run("incidents", "--format", "json")
	var doc struct {
		Incidents []incidentView `json:"incidents"`
	}
	if err := json.Unmarshal([]byte(out), &doc); code != ExitOK || err != nil || len(doc.Incidents) != 1 {
		t.Fatalf("exit %d out %q err %v", code, out, err)
	}
	v := doc.Incidents[0]
	if v.ID != id || v.State != "open" || v.Severity != "high" || v.Title != "the title" || v.Count != 1 || v.LastSeen != "2026-03-04T05:06:07Z" {
		t.Errorf("view %+v", v)
	}
	code, out, _ = f.runSub("show", id)
	for _, w := range []string{"id:          " + id, "state:       open", "title:       the title", "summary:     the summary", "last seen:   2026-03-04T05:06:07Z"} {
		if code != ExitOK || !strings.Contains(out, w) {
			t.Errorf("show lacks %q (exit %d):\n%s", w, code, out)
		}
	}
	code, out, _ = f.runSub("show", id, "--format", "json")
	var one incidentView
	if err := json.Unmarshal([]byte(out), &one); code != ExitOK || err != nil || one != v {
		t.Errorf("show json %q err %v", out, err)
	}
}

// Stored text is printed escaped: a terminal escape sequence, a C1 control
// and a bidi override in a title or summary must not reach the terminal.
func TestTextOutputEscapesStoredStrings(t *testing.T) {
	f := newIncFix(t)
	hostile := "\x1b[31mRED\u009b2J\u202eX\x07"
	id := f.add(1, result.High, "T"+hostile, "S"+hostile)
	for name, run := range map[string]func() (int, string, string){
		"incidents": func() (int, string, string) { return f.run("incidents") },
		"show":      func() (int, string, string) { return f.runSub("show", id) },
	} {
		code, out, errs := run()
		if code != ExitOK || errs != "" {
			t.Fatalf("%s: exit %d stderr %q", name, code, errs)
		}
		for _, bad := range []string{"\x1b", "\u009b", "\u202e", "\x07"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: output holds %q:\n%q", name, bad, out)
			}
		}
		if !strings.Contains(out, `\x1b[31mRED`) || !strings.Contains(out, `\u009b`) || !strings.Contains(out, `\u202e`) {
			t.Errorf("%s: escapes are missing:\n%s", name, out)
		}
	}
	// The unknown-id message escapes the argument too.
	code, _, errs := f.runSub("show", "a\x1b[31mb")
	if code != ExitError || strings.Contains(errs, "\x1b") {
		t.Errorf("exit %d stderr %q", code, errs)
	}
}

func TestIncidentsUsageErrors(t *testing.T) {
	f := newIncFix(t)
	for _, args := range [][]string{
		{"incidents", "--state", "bogus"},
		{"incidents", "--state", "OPEN"},
		{"incidents", "--format", "markdown"},
		{"incidents", "--format", "xml"},
		{"incidents", "extra"},
		{"incidents", "--nope"},
		{"incident"},
		{"incident", "bogus"},
		{"incident", "-x"},
		{"incident", "show"},
		{"incident", "ack"},
		{"incident", "close"},
		{"incident", "show", "a", "b"},
		{"incident", "show", "a", "--format", "markdown"},
		{"incident", "ack", "a", "b"},
	} {
		var out, errb bytes.Buffer
		a := args
		if len(args) >= 2 && args[0] == "incident" && incidentSubs[args[1]] {
			a = append([]string{"incident", args[1], "--config", f.cfgPath}, args[2:]...)
		} else if args[0] == "incidents" {
			a = append([]string{"incidents", "--config", f.cfgPath}, args[1:]...)
		}
		if code := dispatch(env{}, a, &out, &errb); code != ExitUsage || errb.Len() == 0 {
			t.Errorf("%v: exit %d stderr %q, want 2 with a message", args, code, errb.String())
		}
	}
}

func TestIncidentHelp(t *testing.T) {
	for _, args := range [][]string{{"incidents", "-h"}, {"incident", "-h"}, {"incident", "show", "-h"}, {"incident", "ack", "-h"}, {"incident", "close", "-h"}} {
		code, out, errs := run(args...)
		if code != ExitOK || errs != "" || !strings.Contains(out, "Usage: keepwatch") {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, out, errs)
		}
	}
}

func TestIncidentsUnreadableStoreExits3(t *testing.T) {
	f := newIncFix(t)
	id := f.add(1, result.Low, "t", "s")
	good := f.file()
	missingDir := filepath.Join(t.TempDir(), "nope")
	badCfg := filepath.Join(t.TempDir(), "k.yaml")
	if err := os.WriteFile(badCfg, []byte("state_dir: "+strconv.Quote(missingDir)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"incidents":     {"incidents", "--config", badCfg},
		"show":          {"incident", "show", id, "--config", badCfg},
		"ack":           {"incident", "ack", id, "--config", badCfg},
		"close":         {"incident", "close", id, "--config", badCfg},
		"no config":     {"incidents", "--config", filepath.Join(t.TempDir(), "absent.yaml")},
		"ack no config": {"incident", "ack", id, "--config", filepath.Join(t.TempDir(), "absent.yaml")},
	} {
		var out, errb bytes.Buffer
		if code := dispatch(env{}, args, &out, &errb); code != ExitInternal || out.Len() != 0 || errb.Len() == 0 {
			t.Errorf("%s: exit %d stdout %q stderr %q, want 3", name, code, out.String(), errb.String())
		}
	}
	// A corrupt incident file is refused and left alone.
	bad := []byte(`{"schema_version": 2, "incidents": [`)
	if err := os.WriteFile(filepath.Join(f.stateDir, incident.FileName), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"incidents"}, {"incident", "show", id}} {
		var out, errb bytes.Buffer
		a := append([]string{args[0]}, "--config", f.cfgPath)
		if len(args) > 1 {
			a = []string{"incident", "show", "--config", f.cfgPath, id}
		}
		if code := dispatch(env{}, a, &out, &errb); code != ExitInternal || errb.Len() == 0 {
			t.Errorf("%v corrupt: exit %d stderr %q, want 3", args, code, errb.String())
		}
	}
	if code, _, _ := f.runSub("ack", id); code != ExitInternal {
		t.Errorf("ack on a corrupt file: exit %d, want 3", code)
	}
	if got := f.file(); !bytes.Equal(got, bad) {
		t.Errorf("the corrupt file was changed")
	}
	if len(f.pending()) != 0 {
		t.Errorf("a request was written for an unreadable store")
	}
	_ = good
}

// ack and close hand a request to the spool and never touch the incident
// file: its bytes are the same afterwards.
func TestAckAndCloseSubmitAndLeaveTheStoreAlone(t *testing.T) {
	for _, tc := range []struct {
		sub    string
		action requests.Action
		from   incident.State
	}{
		{"ack", requests.ActionAck, incident.StateOpen},
		{"close", requests.ActionClose, incident.StateOpen},
		{"close", requests.ActionClose, incident.StateAcked},
	} {
		f := newIncFix(t)
		id := f.add(1, result.High, "t", "s")
		f.setState(id, tc.from)
		before := f.file()
		code, out, errs := f.runSub(tc.sub, id, "--note", "seen by me")
		if code != ExitOK || errs != "" {
			t.Fatalf("%s from %s: exit %d stderr %q", tc.sub, tc.from, code, errs)
		}
		if !strings.Contains(out, "about 30 seconds") || !strings.Contains(out, "nothing has changed yet") || !strings.Contains(out, id) {
			t.Errorf("output does not say the daemon applies it:\n%s", out)
		}
		if after := f.file(); !bytes.Equal(before, after) {
			t.Errorf("%s from %s: incidents.json changed", tc.sub, tc.from)
		}
		items := f.pending()
		if len(items) != 1 || !items[0].Accepted() {
			t.Fatalf("pending = %+v, want one accepted request", items)
		}
		r := items[0].Request
		if r.Action != tc.action || r.IncidentID != id || r.Note != "seen by me" || r.RequestedAt.IsZero() {
			t.Errorf("request %+v", r)
		}
	}
}

// The note and the id are taken wherever they stand among the flags.
func TestAckArgumentOrder(t *testing.T) {
	for name, args := range map[string]func(id string, cfg string) []string{
		"id first":      func(id, cfg string) []string { return []string{"incident", "ack", id, "--config", cfg, "--note", "n"} },
		"flags first":   func(id, cfg string) []string { return []string{"incident", "ack", "--config", cfg, "--note", "n", id} },
		"id in between": func(id, cfg string) []string { return []string{"incident", "ack", "--config", cfg, id, "--note", "n"} },
		"after terminal": func(id, cfg string) []string {
			return []string{"incident", "ack", "--config", cfg, "--note", "n", "--", id}
		},
	} {
		f := newIncFix(t)
		id := f.add(1, result.High, "t", "s")
		var out, errb bytes.Buffer
		if code := dispatch(env{}, args(id, f.cfgPath), &out, &errb); code != ExitOK {
			t.Errorf("%s: exit %d stderr %q", name, code, errb.String())
			continue
		}
		items := f.pending()
		if len(items) != 1 || items[0].Request.Note != "n" || items[0].Request.IncidentID != id {
			t.Errorf("%s: pending %+v", name, items)
		}
	}
}

func TestAckWithoutNote(t *testing.T) {
	f := newIncFix(t)
	id := f.add(1, result.High, "t", "s")
	if code, _, errs := f.runSub("ack", id); code != ExitOK {
		t.Fatalf("exit %d %q", code, errs)
	}
	if items := f.pending(); len(items) != 1 || items[0].Request.Note != "" {
		t.Errorf("pending %+v", items)
	}
}

func TestUnknownIncidentExits1WithoutRequest(t *testing.T) {
	f := newIncFix(t)
	f.add(1, result.High, "t", "s")
	before := f.file()
	for _, sub := range []string{"ack", "close", "show"} {
		for _, id := range []string{"deadbeef", "BAD ID", strings.Repeat("a", 200)} {
			if code, _, errs := f.runSub(sub, id); code != ExitError || !strings.Contains(errs, "no incident") {
				t.Errorf("%s %q: exit %d stderr %q, want 1", sub, id, code, errs)
			}
		}
	}
	if len(f.pending()) != 0 {
		t.Errorf("a request was written for an unknown id")
	}
	if !bytes.Equal(before, f.file()) {
		t.Errorf("incidents.json changed")
	}
}

// A change the state does not allow is refused before a request is written.
func TestStateDoesNotAllowTheChange(t *testing.T) {
	for _, tc := range []struct {
		sub  string
		from incident.State
	}{
		{"ack", incident.StateAcked},
		{"ack", incident.StateClosed},
		{"close", incident.StateClosed},
	} {
		f := newIncFix(t)
		id := f.add(1, result.High, "t", "s")
		f.setState(id, tc.from)
		code, _, errs := f.runSub(tc.sub, id)
		if code != ExitError || !strings.Contains(errs, "cannot become") {
			t.Errorf("%s from %s: exit %d stderr %q, want 1", tc.sub, tc.from, code, errs)
		}
		if len(f.pending()) != 0 {
			t.Errorf("%s from %s: a request was written", tc.sub, tc.from)
		}
	}
}

func TestNoteLimitsAreUsageErrors(t *testing.T) {
	f := newIncFix(t)
	id := f.add(1, result.High, "t", "s")
	for name, note := range map[string]string{
		"too long":      strings.Repeat("x", requests.MaxNoteBytes+1),
		"invalid utf-8": "bad\xff",
	} {
		if code, _, errs := f.runSub("ack", id, "--note", note); code != ExitUsage || errs == "" {
			t.Errorf("%s: exit %d stderr %q, want 2", name, code, errs)
		}
	}
	if code, _, _ := f.runSub("ack", id, "--note", strings.Repeat("x", requests.MaxNoteBytes)); code != ExitOK {
		t.Errorf("a note of exactly the limit: exit %d", code)
	}
}

// A spool that cannot be written is an unusable state directory: exit 3.
func TestSubmitFailureExits3(t *testing.T) {
	f := newIncFix(t)
	id := f.add(1, result.High, "t", "s")
	// A regular file where the requests directory belongs.
	if err := os.WriteFile(filepath.Join(f.stateDir, requests.DirName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := f.runSub("ack", id)
	if code != ExitInternal || out != "" || !strings.Contains(errs, "cannot hand over") {
		t.Errorf("exit %d stdout %q stderr %q, want 3", code, out, errs)
	}
}

// notified_at is printed only for an incident whose notification was taken
// over.
func TestNotifiedAtShownOnlyWhenSet(t *testing.T) {
	f := newIncFix(t)
	plain := f.add(1, result.Low, "t", "s")
	marked := f.add(2, result.Low, "t", "s")
	d, err := securefile.OpenDir(f.stateDir, false, securefile.DefaultOwnerOf)
	if err != nil {
		t.Fatal(err)
	}
	st, err := incident.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.MarkNotified(marked, 0, incT0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	d.Close()
	for id, want := range map[string]string{plain: "", marked: "2026-03-04T05:07:07Z"} {
		_, out, _ := f.runSub("show", id)
		if got := strings.Contains(out, "notified:    "+want); (want != "") != got || (want == "" && strings.Contains(out, "notified:")) {
			t.Errorf("%s: show:\n%s", id, out)
		}
		_, out, _ = f.runSub("show", id, "--format", "json")
		if got := strings.Contains(out, `"notified_at": "`+want+`"`); (want != "") != got || (want == "" && strings.Contains(out, "notified_at")) {
			t.Errorf("%s: json:\n%s", id, out)
		}
	}
}

// After "--" every argument is positional, so a flag-looking word after the
// id is an extra argument, not a flag.
func TestArgumentsAfterTerminatorArePositional(t *testing.T) {
	f := newIncFix(t)
	id := f.add(1, result.High, "t", "s")
	var out, errb bytes.Buffer
	code := dispatch(env{}, []string{"incident", "ack", "--config", f.cfgPath, "--", id, "--note", "n"}, &out, &errb)
	if code != ExitUsage || len(f.pending()) != 0 {
		t.Errorf("exit %d stderr %q pending %d, want 2 and none", code, errb.String(), len(f.pending()))
	}
}

// incident show says how a closed incident was closed, in text and JSON; an
// incident closed before the reason was stored says unknown, an open one
// says nothing.
func TestIncidentShowClosedBy(t *testing.T) {
	withStore := func(f *incFix, do func(st *incident.Store) error) {
		f.t.Helper()
		d, err := securefile.OpenDir(f.stateDir, false, securefile.DefaultOwnerOf)
		if err != nil {
			f.t.Fatal(err)
		}
		defer d.Close()
		st, err := incident.Open(d)
		if err != nil {
			f.t.Fatal(err)
		}
		if err := do(st); err != nil {
			f.t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name  string
		close func(f *incFix, id string)
		want  string // empty: no closed-by line or field
	}{
		{"open", func(f *incFix, id string) {}, ""},
		{"by request", func(f *incFix, id string) { f.setState(id, incident.StateClosed) }, "request"},
		{"idle", func(f *incFix, id string) {
			withStore(f, func(st *incident.Store) error {
				_, err := st.Sweep(incT0.Add(incident.DefaultIdleClose + time.Hour))
				return err
			})
		}, "idle"},
		{"fixed", func(f *incFix, id string) {
			withStore(f, func(st *incident.Store) error {
				_, err := st.CloseFixed("ssh.bruteforce", []string{id})
				return err
			})
		}, "fixed"},
		{"closed before the reason was stored", func(f *incFix, id string) {
			f.setState(id, incident.StateClosed)
			var doc map[string]any
			if err := json.Unmarshal(f.file(), &doc); err != nil {
				f.t.Fatal(err)
			}
			for _, in := range doc["incidents"].([]any) {
				delete(in.(map[string]any), "close_reason")
			}
			b, err := json.Marshal(doc)
			if err != nil {
				f.t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.stateDir, incident.FileName), b, 0o600); err != nil {
				f.t.Fatal(err)
			}
		}, "unknown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newIncFix(t)
			id := f.add(1, result.High, "the title", "the summary")
			c.close(f, id)
			code, out, _ := f.runSub("show", id)
			has := strings.Contains(out, "closed by:")
			if code != ExitOK || has != (c.want != "") || (c.want != "" && !strings.Contains(out, "closed by:   "+c.want+"\n")) {
				t.Errorf("text (exit %d):\n%s", code, out)
			}
			code, out, _ = f.runSub("show", id, "--format", "json")
			var doc map[string]any
			if err := json.Unmarshal([]byte(out), &doc); code != ExitOK || err != nil {
				t.Fatalf("json %q err %v", out, err)
			}
			got, present := doc["closed_by"]
			if present != (c.want != "") || (c.want != "" && got != c.want) {
				t.Errorf("closed_by = %v (present %v), want %q", got, present, c.want)
			}
		})
	}
}
