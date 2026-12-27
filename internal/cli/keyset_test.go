package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/catalog"
	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/probes"
	"github.com/LanNguyenSi/keepwatch/internal/probes/probestest"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// listenerHost is a host with n listening sockets on the ports from base up,
// none of them allowed.
func listenerHost(base, n int) (tcp, tcpP string) {
	var a, b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&a, "LISTEN 0 5 0.0.0.0:%d 0.0.0.0:*\n", base+i)
		fmt.Fprintf(&b, "LISTEN 0 5 0.0.0.0:%d 0.0.0.0:* users:((\"p\",pid=1,fd=3))\n", base+i)
	}
	return a.String(), b.String()
}

func hostWithListeners(tcp, tcpP string) *fake.FakeRunner {
	return goodHost().AddResult(ssTCP, res(tcp, 0)).AddResult(ssTCPp, res(tcpP, 0))
}

type changeJSON struct {
	Kind       string `json:"kind"`
	CheckID    string `json:"check_id"`
	Subject    string `json:"subject"`
	HiddenNew  int    `json:"hidden_new"`
	HiddenGone int    `json:"hidden_gone"`
	Alert      bool   `json:"alert"`
}

func changesOf(t *testing.T, out string) []changeJSON {
	t.Helper()
	var v struct {
		Changes []changeJSON `json:"changes"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("report: %v\n%s", err, out)
	}
	var out2 []changeJSON
	for _, c := range v.Changes {
		if c.CheckID == "t.listeners" {
			out2 = append(out2, c)
		}
	}
	return out2
}

// The whole chain, probe to report, for a flood of listeners: a listener below
// the cut stops and a new one starts above it.
func TestCheckSeesASwapAcrossTheCutOfAFloodOfListeners(t *testing.T) {
	f := newFixture(t, hostWithListeners(listenerHost(10000, 150)), "")
	f.check("--format", "json")
	if c := f.loadState().Find("t.listeners"); c == nil || !c.Capped() || c.Total != 150 || len(c.Keys) != 150 || len(c.Items) != 99 {
		t.Fatalf("saved check %+v", c)
	}

	// tcp/0.0.0.0:10005 (listed) stops; tcp/0.0.0.0:20000 (sorted after all the
	// others, so hidden) starts.
	tcp, tcpP := listenerHost(10000, 150)
	tcp = strings.Replace(tcp, "0.0.0.0:10005", "0.0.0.0:20000", 1)
	tcpP = strings.Replace(tcpP, "0.0.0.0:10005", "0.0.0.0:20000", 1)
	f.env.runner = hostWithListeners(tcp, tcpP)
	f.clock = f.clock.Add(time.Hour)
	_, out, _ := f.check("--format", "json")
	got := changesOf(t, out)
	want := []changeJSON{
		{Kind: "subject_gone", CheckID: "t.listeners", Subject: "tcp/0.0.0.0:10005"},
		{Kind: "hidden_new", CheckID: "t.listeners", HiddenNew: 1, Alert: true},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("changes:\n got %+v\nwant %+v", got, want)
	}
}

// An exception for a listed listener goes through the engine and the state:
// the excepted listener is not in the failing set, and the sets still compare.
func TestCheckKeepsTheSetsThroughExceptions(t *testing.T) {
	cfg := "exceptions:\n  - check: t.listeners\n    match: tcp/0.0.0.0:10003\n    reason: ok\n    expires: 2099-12-31\n"
	f := newFixture(t, hostWithListeners(listenerHost(10000, 150)), cfg)
	f.check("--format", "json")
	c := f.loadState().Find("t.listeners")
	if c == nil || c.Status != "fail" || c.Total != 150 || len(c.Keys) != 150 {
		t.Fatalf("saved check %+v", c)
	}
	excepted := 0
	for _, it := range c.Items {
		if it.Excepted {
			excepted++
		}
	}
	if excepted != 1 {
		t.Fatalf("%d excepted items", excepted)
	}

	// One more listener at the end: new, hidden, and the excepted one adds
	// nothing.
	f.env.runner = hostWithListeners(listenerHost(10000, 151))
	f.clock = f.clock.Add(time.Hour)
	_, out, _ := f.check("--format", "json")
	got := changesOf(t, out)
	if len(got) != 1 || got[0].Kind != "hidden_new" || got[0].HiddenNew != 1 || !got[0].Alert {
		t.Errorf("changes %+v", got)
	}
}

// The warnings next to a failure become the evidence when exceptions cover
// every failing item. They are capped on their own, and their set must reach
// the state through the engine's swap.
func TestCheckKeepsTheSetOfTheWarningsWhenExceptionsTurnAFailIntoAWarn(t *testing.T) {
	const disk = `
checks:
  - id: t.disk
    title: Disk
    kind: disk_usage
    params: {warn_percent: 80, fail_percent: 90}
    severity: medium
    rationale: r
    fix_hint: f
`
	cat, err := catalog.Parse([]byte(disk))
	if err != nil {
		t.Fatal(err)
	}
	var mounts strings.Builder
	st := map[string]probes.Statfs{}
	use := func(pct uint64) probes.Statfs {
		return probes.Statfs{BlockSize: 4096, Blocks: 1000, Bfree: 1000 - pct*10, Bavail: 1000 - pct*10, Files: 1000, Ffree: 1000 - pct*10}
	}
	add := func(point string, pct uint64) {
		// one device per mount: disk.usage judges each device once
		fmt.Fprintf(&mounts, "%d 1 8:%d / %s rw - ext4 /dev/x rw\n", len(st)+1, len(st)+1, point)
		st[point] = use(pct)
	}
	add("/full", 95)
	for i := 0; i < 130; i++ {
		add(fmt.Sprintf("/w%03d", i), 85)
	}
	f := newFixture(t, fake.New(nil), "exceptions:\n  - check: t.disk\n    match: /full\n    reason: ok\n    expires: 2099-12-31\n")
	f.env.catalog = cat
	f.env.fs = probestest.MemFS{"/proc/self/mountinfo": mounts.String()}
	f.env.statfs = func(p string) (probes.Statfs, error) { return st[p], nil }
	f.check("--format", "json")
	c := f.loadState().Find("t.disk")
	if c == nil || c.Status != "warn" || !c.Capped() || c.Total != 130 || len(c.Keys) != 130 || len(c.Items) != 99 {
		t.Fatalf("saved check %+v", c)
	}
}

// When the warnings replace the evidence, their set replaces the set of the
// failing list. Here the failing list is cut and the warnings are not: the
// check must be stored as the plain warn list it is, without the set of the
// failing items (which would not describe the list in the state).
func TestCheckDropsTheSetOfTheFailingListWhenUncutWarningsReplaceIt(t *testing.T) {
	const disk = `
checks:
  - id: t.disk
    title: Disk
    kind: disk_usage
    params: {warn_percent: 80, fail_percent: 90}
    severity: medium
    rationale: r
    fix_hint: f
`
	cat, err := catalog.Parse([]byte(disk))
	if err != nil {
		t.Fatal(err)
	}
	var mounts strings.Builder
	st := map[string]probes.Statfs{}
	add := func(point string, pct uint64) {
		// one device per mount: disk.usage judges each device once
		fmt.Fprintf(&mounts, "%d 1 8:%d / %s rw - ext4 /dev/x rw\n", len(st)+1, len(st)+1, point)
		st[point] = probes.Statfs{BlockSize: 4096, Blocks: 1000, Bfree: 1000 - pct*10, Bavail: 1000 - pct*10, Files: 1000, Ffree: 1000 - pct*10}
	}
	for i := 0; i < 130; i++ {
		add(fmt.Sprintf("/f%03d", i), 95)
	}
	add("/w1", 85)
	add("/w2", 85)
	// An exception for the whole check covers every failing item.
	f := newFixture(t, fake.New(nil), "exceptions:\n  - check: t.disk\n    reason: ok\n    expires: 2099-12-31\n")
	f.env.catalog = cat
	f.env.fs = probestest.MemFS{"/proc/self/mountinfo": mounts.String()}
	f.env.statfs = func(p string) (probes.Statfs, error) { return st[p], nil }
	f.check("--format", "json")
	c := f.loadState().Find("t.disk")
	if c == nil || c.Status != "warn" || c.Capped() || len(c.Items) != 2 || c.Total != 0 || c.Keys != nil {
		t.Fatalf("saved check %+v", c)
	}
}

// A probe that itself reports warn with a cut list (no failing item, no
// exception): the set of that list goes to the state as it is.
func TestCheckKeepsTheSetOfACutWarnList(t *testing.T) {
	const disk = `
checks:
  - id: t.disk
    title: Disk
    kind: disk_usage
    params: {warn_percent: 80, fail_percent: 90}
    severity: medium
    rationale: r
    fix_hint: f
`
	cat, err := catalog.Parse([]byte(disk))
	if err != nil {
		t.Fatal(err)
	}
	var mounts strings.Builder
	st := map[string]probes.Statfs{}
	for i := 0; i < 130; i++ {
		p := fmt.Sprintf("/w%03d", i)
		// one device per mount: disk.usage judges each device once
		fmt.Fprintf(&mounts, "%d 1 8:%d / %s rw - ext4 /dev/x rw\n", i+1, i+1, p)
		st[p] = probes.Statfs{BlockSize: 4096, Blocks: 1000, Bfree: 150, Bavail: 150, Files: 1000, Ffree: 150}
	}
	f := newFixture(t, fake.New(nil), "")
	f.env.catalog = cat
	f.env.fs = probestest.MemFS{"/proc/self/mountinfo": mounts.String()}
	f.env.statfs = func(p string) (probes.Statfs, error) { return st[p], nil }
	f.check("--format", "json")
	c := f.loadState().Find("t.disk")
	if c == nil || c.Status != "warn" || c.Total != 130 || len(c.Keys) != 130 || len(c.Items) != 99 {
		t.Fatalf("saved check %+v", c)
	}
}

// keysHost is a host with the authorized_keys check: alice holds an expected
// key, an unexpected one (the failing item) and as many lines that are not
// keys (the warn items, one per line number from 3 on) as a step asks for.
type keysHost struct {
	*fixture
	files           map[string]string
	bad, good       string // the fingerprints of the unexpected and the expected key
	badLine, okLine string
}

func newKeysHost(t *testing.T, exceptUnexpected bool) *keysHost {
	t.Helper()
	cat, err := catalog.Parse([]byte(`
checks:
  - id: t.keys
    title: Keys
    kind: authorized_keys
    severity: high
    rationale: r
    fix_hint: f
`))
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		b, err := os.ReadFile("../probes/testdata/ubuntu2404/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	h := &keysHost{
		okLine:  read("sshkey_rsa.pub"),
		badLine: read("sshkey_ed25519.pub"),
		good:    strings.Fields(read("sshkey_rsa_fp.stdout"))[1],
		bad:     strings.Fields(read("sshkey_ed25519_fp.stdout"))[1],
	}
	cfg := "authorized_keys:\n  expected:\n    alice: [\"" + h.good + "\"]\n"
	if exceptUnexpected {
		cfg += "exceptions:\n  - check: t.keys\n    match: alice:" + h.bad + "\n    reason: ok\n    expires: 2099-12-31\n"
	}
	h.fixture = newFixture(t, fake.New(nil), cfg)
	h.files = map[string]string{}
	h.env.catalog = cat
	h.env.fs = probestest.FakeFS{
		Files: map[string]string{"/etc/passwd": "alice:x:1000:1000::/home/alice:/bin/bash\n"},
		Homes: h.files,
	}
	return h
}

// run checks the host with n warn lines; with sshd false "sshd -T" fails and
// the check is in a partial error.
func (h *keysHost) run(n int, sshd bool) (int, []string) {
	h.t.Helper()
	content := h.okLine + "\n" + h.badLine + "\n"
	for i := 0; i < n; i++ {
		content += "junk\n"
	}
	h.files[probestest.HomeKey("/home/alice", ".ssh/authorized_keys")] = content
	out := res("authorizedkeysfile .ssh/authorized_keys\nauthorizedkeyscommand none\ntrustedusercakeys none\n", 0)
	if !sshd {
		out = res("", 255)
	}
	h.env.runner = fake.New(nil).AddResult(sshdArgv, out)
	h.clock = h.clock.Add(time.Hour)
	code, stdout, _ := h.check("--format", "json")
	var v struct {
		Changes []changeJSON `json:"changes"`
	}
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		h.t.Fatalf("report: %v\n%s", err, stdout)
	}
	var got []string
	for _, c := range v.Changes {
		s := c.Kind
		if c.Subject != "" {
			s += " " + c.Subject
		}
		if c.Alert {
			s += " ALERT"
		}
		got = append(got, s)
	}
	return code, got
}

const (
	warnLine3 = "alice:.ssh/authorized_keys:3"
	warnLine4 = "alice:.ssh/authorized_keys:4"
)

// A new warn item of the authorized_keys check is a change of its own while
// the check keeps failing, or keeps being in a partial error.
func TestCheckReportsANewWarningOfAuthorizedKeys(t *testing.T) {
	type step struct {
		name    string
		warns   int
		sshd    bool
		status  result.Status
		exit    int
		changes []string
	}
	newOne := []string{"subject_new " + warnLine4 + " ALERT"}
	for _, sc := range []struct {
		name     string
		excepted bool
		steps    []step
	}{
		{name: "fail and partial error", steps: []step{
			{"baseline", 1, true, result.Fail, 1, nil},
			{"the same warnings", 1, true, result.Fail, 1, nil},
			{"a warning more", 2, true, result.Fail, 1, newOne},
			{"the warning stays", 2, true, result.Fail, 1, nil},
			{"the warning goes", 1, true, result.Fail, 1, []string{"subject_gone " + warnLine4}},
			{"sshd -T fails", 1, false, result.Error, 1, []string{"status_change ALERT"}},
			{"a warning more in error", 2, false, result.Error, 1, newOne},
			{"it stays in error", 2, false, result.Error, 1, nil},
			{"a partial picture shows nothing gone", 1, false, result.Error, 1, nil},
		}},
		// The warn list is cut: the marker is no item, and all are compared.
		{name: "more warnings than are listed", steps: []step{
			{"baseline", 130, true, result.Fail, 1, nil},
			{"a warning more", 131, true, result.Fail, 1, []string{"subject_new alice:.ssh/authorized_keys:133 ALERT"}},
		}},
		// The warnings are the evidence then, and are compared once.
		{name: "every failing item excepted", excepted: true, steps: []step{
			{"baseline", 1, true, result.Warn, 1, nil},
			{"a warning more", 2, true, result.Warn, 1, newOne},
		}},
	} {
		t.Run(sc.name, func(t *testing.T) {
			h := newKeysHost(t, sc.excepted)
			for _, s := range sc.steps {
				exit, changes := h.run(s.warns, s.sshd)
				if got := h.loadState().Find("t.keys").Status; got != s.status || exit != s.exit {
					t.Fatalf("%s: status %s, exit %d, want %s, %d", s.name, got, exit, s.status, s.exit)
				}
				if fmt.Sprint(changes) != fmt.Sprint(s.changes) {
					t.Fatalf("%s: changes %v, want %v", s.name, changes, s.changes)
				}
			}
		})
	}
}

// A state file of the version before the warn items of a failing check were
// stored is read as it is: the first run compares no warn items, the next ones
// do.
func TestCheckReadsAStateFileWithoutStoredWarnings(t *testing.T) {
	h := newKeysHost(t, false)
	// The second item is no longer there: its subject_gone shows that the
	// stored file was compared with and not dropped for a new baseline.
	key, goneKey := result.SubjectKey("alice:"+h.bad), result.SubjectKey("alice:old")
	stored := `{
 "schema_version": 4,
 "run_at": "2026-11-10T11:00:00Z",
 "checks": [
  {"id": "t.keys", "kind": "authorized_keys", "status": "fail", "severity": "high",
   "items": [{"key": "` + key + `", "subject": "alice:` + h.bad + `"}, {"key": "` + goneKey + `", "subject": "alice:old"}]}
 ]
}
`
	if err := os.Mkdir(h.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.statePath(), []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	_, changes := h.run(1, true)
	if fmt.Sprint(changes) != "[subject_gone alice:old]" || h.loadState().Find("t.keys").Warnings == nil {
		t.Fatalf("first run after the update: %v, state %+v", changes, h.loadState().Find("t.keys"))
	}
	if _, changes := h.run(2, true); fmt.Sprint(changes) != fmt.Sprint([]string{"subject_new " + warnLine4 + " ALERT"}) {
		t.Fatalf("second run: %v", changes)
	}
}
