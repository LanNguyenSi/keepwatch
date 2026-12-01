package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/audit"
	"github.com/LanNguyenSi/keepwatch/internal/securefile"
)

var auditT0 = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

type auditFix struct {
	t        *testing.T
	stateDir string
	cfgPath  string
	w        *audit.Writer
	dir      *securefile.Dir
}

func newAuditFix(t *testing.T) *auditFix {
	t.Helper()
	root := t.TempDir()
	f := &auditFix{t: t, stateDir: filepath.Join(root, "state"), cfgPath: filepath.Join(root, "keepwatch.yaml")}
	if err := os.Mkdir(f.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfgPath, []byte("state_dir: "+strconv.Quote(f.stateDir)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := securefile.OpenDir(f.stateDir, false, securefile.DefaultOwnerOf)
	if err != nil {
		t.Fatal(err)
	}
	f.dir = d
	w, _, err := audit.Open(d, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	f.w = w
	t.Cleanup(func() { w.Close(); d.Close() })
	return f
}

func (f *auditFix) append(n int, kind audit.Kind, incident, summary string) {
	f.t.Helper()
	if _, err := f.w.Append(audit.Record{Time: auditT0.Add(time.Duration(n) * time.Minute), Kind: kind, IncidentID: incident, Summary: summary}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *auditFix) path() string { return filepath.Join(f.stateDir, audit.FileName) }

func (f *auditFix) read() []byte {
	f.t.Helper()
	b, err := os.ReadFile(f.path())
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func (f *auditFix) write(b []byte) {
	f.t.Helper()
	if err := os.WriteFile(f.path(), b, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *auditFix) run(args ...string) (int, string, string) {
	return run(append(args, "--config", f.cfgPath)...)
}

func TestAuditVerifyOK(t *testing.T) {
	f := newAuditFix(t)
	f.append(1, audit.DaemonStart, "", "started")
	f.append(2, audit.IncidentOpen, "inc-1", "opened")
	f.append(3, audit.IncidentAck, "inc-1", "acked")
	res, err := audit.Verify(bytes.NewReader(f.read()))
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := f.run("audit", "verify")
	if code != 0 || stderr != "" {
		t.Fatalf("exit = %d stderr = %q", code, stderr)
	}
	if !strings.Contains(stdout, "3 records") || !strings.Contains(stdout, "last hash "+res.LastHash) {
		t.Errorf("stdout lacks count and last hash:\n%s", stdout)
	}
	if !strings.Contains(stdout, "truncation at the end of the log is not detected") {
		t.Errorf("stdout lacks the truncation notice:\n%s", stdout)
	}
	if strings.Contains(stdout, "were not read") {
		t.Errorf("a log that ends in a newline reports unread bytes:\n%s", stdout)
	}
}

func TestAuditVerifyEmptyLog(t *testing.T) {
	f := newAuditFix(t)
	code, stdout, _ := f.run("audit", "verify")
	if code != 0 || !strings.Contains(stdout, "0 records") || !strings.Contains(stdout, audit.Genesis) {
		t.Fatalf("exit = %d stdout = %q", code, stdout)
	}
}

func TestAuditVerifyTamperedLogExits1AtTheFirstBrokenSeq(t *testing.T) {
	f := newAuditFix(t)
	for i, s := range []string{"one", "two", "three", "four"} {
		f.append(i+1, audit.IncidentUpdate, "inc-1", s)
	}
	b := f.read()
	f.write(bytes.Replace(b, []byte("three"), []byte("THREE"), 1))
	code, stdout, stderr := f.run("audit", "verify")
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stdout %q stderr %q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "broken at seq 3") {
		t.Errorf("stderr does not name seq 3: %q", stderr)
	}
	if strings.Contains(stdout, "audit log ok") {
		t.Errorf("a broken log printed the success line: %q", stdout)
	}
}

func TestAuditVerifyRemovedRecordIsABreak(t *testing.T) {
	f := newAuditFix(t)
	for i := 1; i <= 4; i++ {
		f.append(i, audit.IncidentUpdate, "inc-1", "u"+strconv.Itoa(i))
	}
	lines := bytes.SplitAfter(f.read(), []byte("\n"))
	f.write(bytes.Join([][]byte{lines[0], lines[2], lines[3]}, nil))
	code, _, stderr := f.run("audit", "verify")
	if code != 1 || !strings.Contains(stderr, "broken at seq 2") {
		t.Fatalf("exit = %d stderr = %q, want 1 at seq 2", code, stderr)
	}
}

func TestAuditVerifyUnreadableExits3(t *testing.T) {
	f := newAuditFix(t)
	if err := os.Remove(f.path()); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := f.run("audit", "verify")
	if code != 3 || !strings.Contains(stderr, "no audit log") {
		t.Errorf("missing log: exit = %d stderr = %q", code, stderr)
	}
	f.write([]byte{})
	if err := os.Chmod(f.path(), 0o666); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = f.run("audit", "verify")
	if code != 3 || !strings.Contains(stderr, "cannot read the audit log") {
		t.Errorf("writable-by-others log: exit = %d stderr = %q", code, stderr)
	}
	code, _, stderr = run("audit", "verify", "--config", filepath.Join(t.TempDir(), "absent.yaml"))
	if code != 3 || stderr == "" {
		t.Errorf("missing config: exit = %d stderr = %q", code, stderr)
	}
	if err := os.RemoveAll(f.stateDir); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = f.run("audit", "verify")
	if code != 3 || !strings.Contains(stderr, "does not exist") {
		t.Errorf("missing state_dir: exit = %d stderr = %q", code, stderr)
	}
}

// A partial last line is a record the daemon is writing: not a break, not
// read, and said so.
func TestAuditVerifyIgnoresAPartialLastLine(t *testing.T) {
	f := newAuditFix(t)
	f.append(1, audit.DaemonStart, "", "started")
	f.append(2, audit.IncidentOpen, "inc-1", "opened")
	whole := f.read()
	f.append(3, audit.IncidentAck, "inc-1", "acked")
	full := f.read()
	next := full[len(whole):]
	for _, cut := range []int{1, len(next) / 2, len(next) - 1} {
		f.write(append(append([]byte(nil), whole...), next[:cut]...))
		code, stdout, stderr := f.run("audit", "verify")
		if code != 0 || stderr != "" {
			t.Fatalf("cut %d: exit = %d stderr = %q, a record being written is not a break", cut, code, stderr)
		}
		if !strings.Contains(stdout, "2 records") || !strings.Contains(stdout, strconv.Itoa(cut)+" byte(s) after the last newline were not read") {
			t.Errorf("cut %d: stdout = %q", cut, stdout)
		}
	}
	f.write(full)
	if code, stdout, _ := f.run("audit", "verify"); code != 0 || !strings.Contains(stdout, "3 records") {
		t.Errorf("complete log: exit = %d stdout = %q", code, stdout)
	}
}

// Only the bytes after the last newline are left out: a broken line before
// them is still a break.
func TestAuditVerifyStillBreaksBeforeAPartialTail(t *testing.T) {
	f := newAuditFix(t)
	f.append(1, audit.DaemonStart, "", "started")
	f.append(2, audit.IncidentOpen, "inc-1", "opened")
	b := bytes.Replace(f.read(), []byte("opened"), []byte("OPENED"), 1)
	f.write(append(b, []byte(`{"seq":3`)...))
	code, _, stderr := f.run("audit", "verify")
	if code != 1 || !strings.Contains(stderr, "broken at seq 2") {
		t.Fatalf("exit = %d stderr = %q", code, stderr)
	}
}

func TestAuditCommandsNeverChangeTheLog(t *testing.T) {
	f := newAuditFix(t)
	f.append(1, audit.DaemonStart, "", "started")
	b := append(f.read(), []byte("torn bytes without newline")...)
	f.write(b)
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(f.path(), old, old); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"audit", "verify"}, {"audit", "show"}, {"audit", "show", "--format", "json"}} {
		if code, _, stderr := f.run(args...); code != 0 {
			t.Fatalf("%v: exit = %d stderr = %q", args, code, stderr)
		}
		got := f.read()
		fi, err := os.Stat(f.path())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, b) || !fi.ModTime().Equal(old) {
			t.Fatalf("%v changed the log: size %d -> %d, mtime %v", args, len(b), len(got), fi.ModTime())
		}
	}
}

// verify against a daemon that appends all the time: every run sees a
// consistent prefix and never reports a break.
func TestAuditVerifyWhileAWriterAppends(t *testing.T) {
	f := newAuditFix(t)
	const n = 300
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			if _, err := f.w.Append(audit.Record{Time: auditT0.Add(time.Duration(i) * time.Second), Kind: audit.IncidentUpdate, IncidentID: "inc-1", Summary: strings.Repeat("x", 200+i%50)}); err != nil {
				t.Errorf("append %d: %v", i, err)
				return
			}
		}
	}()
	last := 0
	for runs := 0; ; runs++ {
		code, stdout, stderr := f.run("audit", "verify")
		if code != 0 {
			t.Fatalf("run %d: exit = %d stdout %q stderr %q, a growing log is not a broken chain", runs, code, stdout, stderr)
		}
		var count int
		if _, err := verifyCount(stdout, &count); err != nil {
			t.Fatalf("run %d: no count in %q", runs, stdout)
		}
		if count < last {
			t.Fatalf("run %d: count went from %d to %d", runs, last, count)
		}
		last = count
		if last == n {
			break
		}
		if runs > 20000 {
			t.Fatal("the writer did not finish")
		}
	}
	wg.Wait()
}

// verifyCount reads the record count from "audit log ok: N records, ...".
func verifyCount(s string, n *int) (int, error) {
	rest := strings.TrimPrefix(s, "audit log ok: ")
	i := strings.IndexByte(rest, ' ')
	if i < 0 {
		i = len(rest)
	}
	v, err := strconv.Atoi(rest[:i])
	*n = v
	return v, err
}

func (f *auditFix) seed() {
	f.append(1, audit.DaemonStart, "", "started")
	f.append(2, audit.IncidentOpen, "inc-1", "opened one")
	f.append(3, audit.IncidentOpen, "inc-2", "opened two")
	f.append(4, audit.IncidentAck, "inc-1", "acked one")
	f.append(5, audit.IncidentClose, "inc-2", "closed two")
}

func TestAuditShowFilters(t *testing.T) {
	f := newAuditFix(t)
	f.seed()
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"all", nil, []string{"1", "2", "3", "4", "5"}},
		{"kind", []string{"--kind", "incident_open"}, []string{"2", "3"}},
		{"incident", []string{"--incident", "inc-1"}, []string{"2", "4"}},
		{"since", []string{"--since", auditT0.Add(4 * time.Minute).Format(time.RFC3339)}, []string{"4", "5"}},
		{"kind and incident", []string{"--kind", "incident_open", "--incident", "inc-2"}, []string{"3"}},
		{"all three", []string{"--kind", "incident_open", "--incident", "inc-1", "--since", auditT0.Add(3 * time.Minute).Format(time.RFC3339)}, nil},
		{"unknown kind", []string{"--kind", "nope"}, nil},
	}
	for _, c := range cases {
		code, stdout, stderr := f.run(append([]string{"audit", "show"}, c.args...)...)
		if code != 0 || stderr != "" {
			t.Fatalf("%s: exit = %d stderr = %q", c.name, code, stderr)
		}
		var got []string
		for _, l := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
			if l != "" {
				got = append(got, strings.Fields(l)[0])
			}
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: seqs %v, want %v\n%s", c.name, got, c.want, stdout)
		}
	}
}

func TestAuditShowText(t *testing.T) {
	f := newAuditFix(t)
	f.seed()
	_, stdout, _ := f.run("audit", "show", "--incident", "inc-1", "--kind", "incident_ack")
	want := "4  2026-03-04T05:10:07Z  incident_ack  incident=inc-1  acked one\n"
	if stdout != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
}

func TestAuditShowJSONOneObjectPerLine(t *testing.T) {
	f := newAuditFix(t)
	f.seed()
	code, stdout, _ := f.run("audit", "show", "--format", "json", "--kind", "incident_open")
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines: %q", len(lines), stdout)
	}
	var v struct {
		SchemaVersion int    `json:"schema_version"`
		Seq           uint64 `json:"seq"`
		Time          string `json:"time"`
		Kind          string `json:"kind"`
		IncidentID    string `json:"incident_id"`
		Summary       string `json:"summary"`
		Prev, Hash    string
	}
	if err := json.Unmarshal([]byte(lines[1]), &v); err != nil {
		t.Fatal(err)
	}
	if v.SchemaVersion != 1 || v.Seq != 3 || v.Kind != "incident_open" || v.IncidentID != "inc-2" || v.Summary != "opened two" ||
		v.Time != "2026-03-04T05:09:07Z" || len(v.Hash) != 64 || len(v.Prev) != 64 {
		t.Errorf("record = %+v", v)
	}
}

func TestAuditShowEscapesTheTerminalInText(t *testing.T) {
	f := newAuditFix(t)
	hostile := "\x1b[31mRED\u009b2J\u202eX\x07"
	f.append(1, audit.Kind("k"+hostile), "i"+hostile, "S"+hostile)
	_, stdout, _ := f.run("audit", "show")
	for _, bad := range []string{"\x1b", "\u009b", "\u202e", "\x07"} {
		if strings.Contains(stdout, bad) {
			t.Errorf("text output carries %q: %q", bad, stdout)
		}
	}
	if strings.Count(stdout, "\n") != 1 || !strings.Contains(stdout, `\x1b[31mRED`) {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestAuditShowStopsAtABreakAfterTheGoodRecords(t *testing.T) {
	f := newAuditFix(t)
	f.seed()
	f.write(bytes.Replace(f.read(), []byte("opened two"), []byte("OPENED two"), 1))
	code, stdout, stderr := f.run("audit", "show")
	if code != 1 || !strings.Contains(stderr, "broken at seq 3") {
		t.Fatalf("exit = %d stderr = %q", code, stderr)
	}
	if strings.Count(stdout, "\n") != 2 || strings.Contains(stdout, "OPENED") {
		t.Errorf("stdout must hold exactly the two records before the break: %q", stdout)
	}
}

func TestAuditShowIgnoresAPartialLastLine(t *testing.T) {
	f := newAuditFix(t)
	f.seed()
	f.write(append(f.read(), []byte(`{"seq":6,"time":"2026`)...))
	code, stdout, stderr := f.run("audit", "show")
	if code != 0 || stderr != "" || strings.Count(stdout, "\n") != 5 {
		t.Fatalf("exit = %d stderr = %q stdout = %q", code, stderr, stdout)
	}
}

func TestAuditUsageErrors(t *testing.T) {
	f := newAuditFix(t)
	for _, args := range [][]string{
		{"audit"}, {"audit", "bogus"}, {"audit", "--nope"},
		{"audit", "verify", "--nope"}, {"audit", "verify", "extra"},
		{"audit", "show", "--nope"}, {"audit", "show", "extra"},
		{"audit", "show", "--format", "markdown"}, {"audit", "show", "--format", "xml"},
		{"audit", "show", "--since", "yesterday"}, {"audit", "show", "--since", "2026-03-04"},
	} {
		if code, _, stderr := f.run(args...); code != 2 || stderr == "" {
			t.Errorf("%v: exit = %d stderr = %q, want 2 with a message", args, code, stderr)
		}
	}
}

func TestAuditHelp(t *testing.T) {
	for _, args := range [][]string{{"audit", "--help"}, {"audit", "-h"}} {
		code, stdout, stderr := run(args...)
		if code != 0 || stderr != "" || !strings.Contains(stdout, "never repair or append") || !strings.Contains(stdout, "verify") {
			t.Errorf("%v: exit = %d stdout = %q stderr = %q", args, code, stdout, stderr)
		}
	}
	for _, sub := range []string{"verify", "show"} {
		code, stdout, _ := run("audit", sub, "-h")
		if code != 0 || !strings.Contains(stdout, "Usage: keepwatch audit "+sub) {
			t.Errorf("audit %s -h: exit = %d stdout = %q", sub, code, stdout)
		}
	}
}

func TestAuditVerifyCountsTornRegions(t *testing.T) {
	f := newAuditFix(t)
	f.append(1, audit.DaemonStart, "", "started")
	f.w.Close()
	f.write(append(f.read(), []byte("garbage of a crash")...))
	w, rec, err := audit.Open(f.dir, audit.Options{Now: func() time.Time { return auditT0 }})
	if err != nil || rec == nil {
		t.Fatalf("recovery: %v %v", rec, err)
	}
	f.w = w
	code, stdout, stderr := f.run("audit", "verify")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "2 records") || !strings.Contains(stdout, "audit_recovered record: 1") {
		t.Fatalf("exit = %d stdout = %q stderr = %q", code, stdout, stderr)
	}
}

func TestAuditShowTextHasTheFingerprint(t *testing.T) {
	f := newAuditFix(t)
	fp := strings.Repeat("ab", 32)
	if _, err := f.w.Append(audit.Record{Time: auditT0, Kind: audit.IncidentOpen, IncidentID: "inc-1", Fingerprint: fp, Summary: "s"}); err != nil {
		t.Fatal(err)
	}
	_, stdout, _ := f.run("audit", "show")
	if !strings.Contains(stdout, "  incident=inc-1  fingerprint="+fp+"  s\n") {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestAuditBadConfigExits3(t *testing.T) {
	f := newAuditFix(t)
	if err := os.WriteFile(f.cfgPath, []byte("state_dir: "+strconv.Quote(f.stateDir)+"\nno_such_key: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"verify", "show"} {
		code, _, stderr := f.run("audit", sub)
		if code != 3 || !strings.Contains(stderr, "no_such_key") || strings.Contains(stderr, "keepwatch audit") {
			t.Errorf("%s: exit = %d stderr = %q", sub, code, stderr)
		}
	}
}

func TestAuditShowWriteFailureExits3(t *testing.T) {
	f := newAuditFix(t)
	f.seed()
	var errb bytes.Buffer
	code := dispatch(env{}, []string{"audit", "show", "--config", f.cfgPath}, failingWriter{}, &errb)
	if code != 3 || !strings.Contains(errb.String(), "cannot write the output") {
		t.Errorf("exit = %d stderr = %q", code, errb.String())
	}
	errb.Reset()
	if code := dispatch(env{}, []string{"audit", "verify", "--config", f.cfgPath}, failingWriter{}, &errb); code != 3 {
		t.Errorf("verify: exit = %d stderr = %q", code, errb.String())
	}
}

// The reason of a break can quote bytes of the log: it is escaped too.
func TestAuditBreakMessageIsEscaped(t *testing.T) {
	f := newAuditFix(t)
	f.append(1, audit.DaemonStart, "", "started")
	bad := `{"seq":2,"time":"` + "\\u202e\\u001b[31m" + `bad","kind":"x"}` + "\n"
	f.write(append(f.read(), []byte(bad)...))
	for _, sub := range []string{"verify", "show"} {
		code, _, stderr := f.run("audit", sub)
		if code != 1 || !strings.Contains(stderr, "broken at seq 2") {
			t.Fatalf("%s: exit = %d stderr = %q", sub, code, stderr)
		}
		for _, raw := range []string{"\u202e", "\x1b"} {
			if strings.Contains(stderr, raw) {
				t.Errorf("%s: stderr carries %q: %q", sub, raw, stderr)
			}
		}
		if strings.Count(stderr, "\n") != 1 {
			t.Errorf("%s: the message is not one line: %q", sub, stderr)
		}
	}
}
