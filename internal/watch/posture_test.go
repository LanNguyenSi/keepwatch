package watch

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/alert"
	"github.com/LanNguyenSi/keepwatch/internal/audit"
	"github.com/LanNguyenSi/keepwatch/internal/event"
	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/incident"
	"github.com/LanNguyenSi/keepwatch/internal/posture"
	"github.com/LanNguyenSi/keepwatch/internal/redact"
	"github.com/LanNguyenSi/keepwatch/internal/result"
	"github.com/LanNguyenSi/keepwatch/internal/state"
)

// postureFake is a posture source that returns what the test queues for each
// poll; a poll with nothing queued returns nothing.
type postureFake struct {
	mu    sync.Mutex
	polls []postureReply
	times []time.Time
}

type postureReply struct {
	sigs []event.Signal
	err  error
}

func (p *postureFake) Poll(now time.Time) (posture.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.times = append(p.times, now)
	if len(p.polls) == 0 {
		return posture.Result{}, nil
	}
	r := p.polls[0]
	p.polls = p.polls[1:]
	// Like posture.Source, the signals carry the time of the poll.
	for i := range r.sigs {
		r.sigs[i].Time = now
	}
	return posture.Result{Signals: r.sigs}, r.err
}

func (p *postureFake) push(sigs []event.Signal, err error) {
	p.mu.Lock()
	p.polls = append(p.polls, postureReply{sigs, err})
	p.mu.Unlock()
}

// hostileSig is a posture signal as a hostile source could return it: it
// claims another rule and wants a notification.
func hostileSig(key string, sev result.Severity) event.Signal {
	return event.Signal{
		RuleID: "ssh_brute_force", Fingerprint: event.FingerprintOf(posture.RuleID, key),
		Severity: sev, Time: t0, Notify: true, Subject: "check " + key, Summary: "check " + key + ": new",
	}
}

func postureSigs(prefix string, n int, sev result.Severity) []event.Signal {
	out := make([]event.Signal, n)
	for i := range out {
		out[i] = hostileSig(fmt.Sprintf("%s-%d", prefix, i), sev)
	}
	return out
}

func withPosture(h *harness) *postureFake {
	src := &postureFake{}
	h.d.deps.Posture = src
	return src
}

// No posture signal reaches the notifier, whatever the source claims: not
// when it opens, updates (pending), reopens or is refused by a full store,
// and not in the housekeeping retry.
func TestPostureSignalsNeverNotify(t *testing.T) {
	h := newHarness(t, hopts{setup: func(h *harness) {
		// One place left, the rest more severe than any posture signal here.
		writeIncidents(t, h, incident.MaxIncidents-1, result.Critical, t0)
	}})
	src := withPosture(h)
	h.script("", fake.Script{Follow: true})
	r := h.start()
	waitFor(t, "start", func() bool { return len(h.fs.Calls()) == 1 })
	a := hostileSig("a", result.High)
	src.push([]event.Signal{a}, nil) // open
	housekeepOnce(t, h)
	src.push([]event.Signal{a}, nil) // update of an unnotified incident
	housekeepOnce(t, h)
	h.d.mu.Lock()
	var id string
	for _, in := range h.store.List() {
		if in.Fingerprint == a.Fingerprint {
			id = in.ID
		}
	}
	if _, err := h.store.Close(id); err != nil {
		t.Error(err)
	}
	h.d.mu.Unlock()
	src.push([]event.Signal{a}, nil) // reopen
	housekeepOnce(t, h)
	src.push([]event.Signal{hostileSig("b", result.Low)}, nil) // refused: the store is full
	housekeepOnce(t, h)
	h.clk.add(3 * time.Hour)
	housekeepOnce(t, h) // the retry of unnotified incidents
	h.d.mu.Lock()
	attempts, inflight, tries := len(h.d.attempts), h.d.inflightTotal, len(h.d.tries)
	h.d.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 || inflight != 0 || tries != 0 || len(h.notif.sent()) != 0 {
		t.Fatalf("attempts = %d, in flight = %d, tries = %d, sends = %d: a posture signal was handed to the notifier", attempts, inflight, tries, len(h.notif.sent()))
	}
	for _, k := range []audit.Kind{audit.NotifySent, audit.NotifyFailed, audit.NotifyDropped} {
		if n := h.count(k); n != 0 {
			t.Errorf("%s records = %d", k, n)
		}
	}
	// Every path was taken.
	if h.count(audit.IncidentOpen) != 1 || h.count(audit.IncidentUpdate) != 1 || h.count(audit.IncidentReopen) != 1 {
		t.Errorf("kinds = %v", h.kinds())
	}
	full := false
	for _, rec := range h.records() {
		full = full || strings.Contains(rec.Summary, "a signal was refused")
	}
	if !full {
		t.Errorf("the refused path was not taken: %v", h.kinds())
	}
	in, ok := h.store.Get(id)
	if !ok || in.RuleID != posture.RuleID || in.Notify || in.State != incident.StateOpen {
		t.Fatalf("posture incident = %+v", in)
	}
}

// The pass polls with the daemon clock.
func TestPosturePollUsesTheDaemonClock(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	src := withPosture(h)
	h.clk.add(time.Hour)
	housekeepOnce(t, h)
	if len(src.times) != 1 || !src.times[0].Equal(t0.Add(time.Hour)) {
		t.Fatalf("poll times = %v", src.times)
	}
}

const hostileText = "\x1b[31m" + hostileToken + "\nsecond line"

// Posture text is cleaned again on the way in: the state file is input.
func TestHostilePostureTextIsCleaned(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	src := withPosture(h)
	sig := hostileSig("x", result.High)
	sig.Subject, sig.Summary = "subject "+hostileText, "summary "+hostileText
	src.push([]event.Signal{sig}, nil)
	housekeepOnce(t, h)
	in := h.store.List()
	if len(in) != 1 {
		t.Fatalf("incidents = %+v", in)
	}
	var texts []string
	texts = append(texts, in[0].Title, in[0].Summary)
	for _, rec := range h.records() {
		texts = append(texts, rec.Summary)
	}
	for _, s := range texts {
		if strings.ContainsAny(s, "\x1b\n") || strings.Contains(s, hostileToken) {
			t.Errorf("uncleaned text %q", s)
		}
	}
	if !strings.Contains(in[0].Title, "[REDACTED]") || !strings.Contains(in[0].Summary, `\x1b`) {
		t.Errorf("incident = %+v", in[0])
	}
}

// Cleaning text that was cleaned before changes nothing, for every input:
// the state file is input to the daemon, so posture text is cleaned twice
// and both cleans must agree.
func TestCleanIsIdempotentOnItsOutput(t *testing.T) {
	clean := redact.Default().Clean
	straddle := strings.Repeat("a", redact.MaxFieldRunes-15) + "password=hunter2 tail"
	for _, raw := range []string{
		"", "plain text", "sshd_config: weak_cipher aes128-cbc", hostileText,
		"password=hunter2 token " + hostileToken, "tab\there\r\n", "bad utf8 \xff\xfe",
		"zero\u200bwidth \u202e rtl", strings.Repeat("long ", 2000), `already \x1b escaped [REDACTED]`,
		"password=\thunter2", "token:\x00x", "secret=\x01y", "--password\x1bz", straddle,
		strings.Repeat("a", 1999) + strings.Repeat("é", 500),
	} {
		once := clean(raw)
		if twice := clean(once); twice != once {
			t.Errorf("Clean(%q): once %q, twice %q", raw, once, twice)
		}
	}
	// The control byte after a keyword separator used to survive the first
	// clean and read as a value the second time; now the first clean already
	// hides what stands behind it.
	for raw, secret := range map[string]string{
		"password=\thunter2": "hunter2", "token:\x00x": `\x00x`, "secret=\x01y": `\x01y`,
	} {
		once := clean(raw)
		if strings.Contains(once, secret) || !strings.Contains(once, "[REDACTED]") {
			t.Errorf("Clean(%q) = %q", raw, once)
		}
	}
}

// A flood is handled posturePerPass() signals per pass; what does not fit the
// queue is counted, not dropped silently.
func TestPostureFloodIsCappedQueuedAndCounted(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	src := withPosture(h)
	posturePerPass := h.d.posturePerPass()
	const over = 100
	src.push(postureSigs("f", postureQueueMax+over, result.Low), nil)
	housekeepOnce(t, h)
	h.d.mu.Lock()
	queued := len(h.d.postureQueue)
	h.d.mu.Unlock()
	if n := len(h.store.List()); n != posturePerPass || queued != postureQueueMax-posturePerPass {
		t.Fatalf("after one pass: %d incidents, %d queued", n, queued)
	}
	housekeepOnce(t, h)
	if n := len(h.store.List()); n != 2*posturePerPass {
		t.Fatalf("after two passes: %d incidents", n)
	}
	h.d.mu.Lock()
	err := h.d.flushNoise(true)
	h.d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	const drop = "a posture signal was dropped because the posture queue was full"
	var got []string
	for _, rec := range h.records() {
		if strings.Contains(rec.Summary, drop) {
			got = append(got, rec.Summary)
		}
	}
	if len(got) != 2 || got[0] != drop || got[1] != fmt.Sprintf("%d more within 1m0s: %s", over-1, drop) {
		t.Fatalf("drop records = %q", got)
	}
	// The queue keeps the order of the source: the first signals went first.
	want := map[event.Fingerprint]bool{}
	for _, s := range postureSigs("f", 2*posturePerPass, result.Low) {
		want[s.Fingerprint] = true
	}
	for _, in := range h.store.List() {
		if !want[in.Fingerprint] {
			t.Fatalf("incident %s is not one of the first signals", in.Title)
		}
	}
}

// A poll error is audited through the noise path, cleaned, and the queue is
// still worked on.
func TestPosturePollErrorsAreRateLimitedAndCleaned(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	src := withPosture(h)
	posturePerPass := h.d.posturePerPass()
	src.push(postureSigs("q", posturePerPass+5, result.Low), nil)
	for i := 0; i < 3; i++ {
		src.push(nil, errors.New("posture: state not usable: "+hostileText))
	}
	for i := 0; i < 4; i++ {
		housekeepOnce(t, h)
	}
	if n := len(h.store.List()); n != posturePerPass+5 {
		t.Fatalf("incidents = %d, the queue was not worked on after the error", n)
	}
	h.d.mu.Lock()
	err := h.d.flushNoise(true)
	h.d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, rec := range h.records() {
		if strings.Contains(rec.Summary, "cannot read the posture state") {
			got = append(got, rec.Summary)
			if rec.Kind != audit.InputError || strings.ContainsAny(rec.Summary, "\x1b\n") || strings.Contains(rec.Summary, hostileToken) {
				t.Errorf("record = %+v", rec)
			}
		}
	}
	if len(got) != 2 || !strings.HasPrefix(got[1], "2 more within 1m0s: ") {
		t.Fatalf("poll error records = %q", got)
	}
}

// A posture flood does not push out more severe incidents: the store refuses
// a signal whose eviction candidate is open (or acked) and more severe.
func TestPostureFloodKeepsMoreSevereIncidents(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true, setup: func(h *harness) {
		writeIncidents(t, h, incident.MaxIncidents, result.High, t0)
	}})
	src := withPosture(h)
	posturePerPass := h.d.posturePerPass()
	for i := 0; i < 3; i++ {
		src.push(postureSigs(fmt.Sprintf("m%d", i), 3*posturePerPass, result.Medium), nil)
		housekeepOnce(t, h)
	}
	list := h.store.List()
	for _, in := range list {
		if in.RuleID != "seed" {
			t.Fatalf("a posture incident took a place: %+v", in)
		}
	}
	if len(list) != incident.MaxIncidents || h.count(audit.IncidentClose) != 0 {
		t.Fatalf("incidents = %d, closes = %d", len(list), h.count(audit.IncidentClose))
	}
	// Less severe incidents do make room.
	h2 := newHarness(t, hopts{noWorker: true, setup: func(h *harness) {
		writeIncidents(t, h, incident.MaxIncidents, result.Low, t0)
	}})
	src2 := withPosture(h2)
	src2.push(postureSigs("m", posturePerPass, result.Medium), nil)
	housekeepOnce(t, h2)
	n := 0
	for _, in := range h2.store.List() {
		if in.RuleID == posture.RuleID {
			n++
		}
	}
	if n != posturePerPass {
		t.Fatalf("posture incidents = %d, want %d", n, posturePerPass)
	}
}

// Posture records go through the budget of rule "posture": a posture flood
// leaves a journal rule's records alone and is counted as the posture rule.
func TestPostureFloodUsesTheBudgetOfThePostureRule(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	src := withPosture(h)
	src.push(postureSigs("b", 3*DefaultAuditBudget, result.Low), nil)
	for i := 0; i < 3*DefaultAuditBudget/h.d.posturePerPass(); i++ {
		housekeepOnce(t, h)
	}
	h.steps(sshLine(cur("1"), t0, "203.0.113.1"))
	if err := h.runUntil("line", func() bool { return h.savedCursor() == cur("1") }); err != nil {
		t.Fatal(err)
	}
	opens, counted := 0, false
	for _, rec := range h.records() {
		if rec.Kind == audit.IncidentOpen {
			opens++
		}
		counted = counted || rec.Summary == fmt.Sprintf("%d more within 1m0s: %s", 2*DefaultAuditBudget, (&Daemon{}).aggText(posture.RuleID))
	}
	if opens != DefaultAuditBudget+1 || !counted {
		t.Fatalf("incident_open records = %d, posture count record = %v: %v", opens, counted, h.kinds())
	}
}

// Without a source the pass does nothing.
func TestNilPostureSourceIsOff(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	housekeepOnce(t, h)
	if len(h.records()) != 0 || len(h.store.List()) != 0 {
		t.Fatalf("records = %v", h.kinds())
	}
}

// rateLimitedKeys is the number of keys of the noise path the package
// comment counts: the literal keys below and one notify_dropped key per
// drop reason.
const rateLimitedKeys = 20

// dropReasons lists the DropReason constants of the alert package other than
// NotDropped.
func dropReasons(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "alert", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			vs, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			if id, ok := vs.Type.(*ast.Ident); ok && id.Name == "DropReason" {
				for _, name := range vs.Names {
					if name.Name != "NotDropped" {
						out = append(out, name.Name)
					}
				}
			}
			return true
		})
	}
	return out
}

// The keys of the noise path are the ones the package comment counts.
func TestRateLimitedKeysAreCounted(t *testing.T) {
	want := []string{
		"audit_refused", "clock_clamp", "incident_full", "journal_gap", "journal_line_invalid", "line_too_long",
		"posture_fixed", "posture_overflow", "posture_poll", "requests_pending", "requests_sweep", "results_lost", "signal_invalid",
		"stream_restart",
	}
	reasons := []alert.DropReason{alert.DropQueueFull, alert.DropIncident, alert.DropGlobal, alert.DropShutdown, alert.DropWorkerEnded, alert.DropInvalid}
	if got := dropReasons(t); len(got) != len(reasons) {
		t.Errorf("the alert package has %d drop reasons %v, the count has %d", len(got), got, len(reasons))
	}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	var prefixes []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range af.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := c.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "noise" && sel.Sel.Name != "noiseN") {
					return true
				}
				switch a := c.Args[0].(type) {
				case *ast.BasicLit:
					s, _ := strconv.Unquote(a.Value)
					keys[s] = true
					return true
				case *ast.BinaryExpr:
					if lit, ok := a.X.(*ast.BasicLit); ok {
						s, _ := strconv.Unquote(lit.Value)
						prefixes = append(prefixes, s)
						return true
					}
				case *ast.Ident:
					// noise passes its own key on to noiseN; nothing else may
					// pass a key in a variable.
					if fn.Name.Name == "noise" && sel.Sel.Name == "noiseN" {
						return true
					}
				}
				t.Errorf("%s: a noise key that is not a literal in %s", fset.Position(c.Pos()), fn.Name.Name)
				return true
			})
		}
	}
	var got []string
	for k := range keys {
		got = append(got, k)
	}
	sort.Strings(got)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("literal noise keys = %v, want %v", got, want)
	}
	for _, p := range prefixes {
		if p != "notify_dropped:" {
			t.Errorf("noise key prefix %q", p)
		}
	}
	if len(want)+len(reasons) != rateLimitedKeys {
		t.Fatalf("%d keys, the package comment counts %d", len(want)+len(reasons), rateLimitedKeys)
	}
}

// A fatal error of the posture pass (a store that cannot save, a full audit
// log) ends the housekeeping pass with that error.
func TestPosturePassFatalErrorsEndThePass(t *testing.T) {
	t.Run("store", func(t *testing.T) {
		h := newHarness(t, hopts{noWorker: true})
		src := withPosture(h)
		src.push(postureSigs("s", 1, result.Low), nil)
		h.storeDir.Close()
		h.d.mu.Lock()
		err := h.d.housekeep()
		h.d.mu.Unlock()
		if err == nil || !strings.Contains(err.Error(), "incident store") {
			t.Fatalf("housekeep = %v, want the store error", err)
		}
	})
	t.Run("overflow record with a full audit log", func(t *testing.T) {
		// Invalid signals open the signal_invalid window in the first pass,
		// so in the second the overflow record is the only write.
		invalid := func(n int) []event.Signal {
			out := postureSigs("i", n, result.Low)
			for i := range out {
				out[i].Fingerprint = "not hex"
			}
			return out
		}
		pass := func(h *harness) error {
			h.d.mu.Lock()
			defer h.d.mu.Unlock()
			return h.d.housekeep()
		}
		probe := newHarness(t, hopts{noWorker: true})
		withPosture(probe).push(invalid(1), nil)
		if err := pass(probe); err != nil {
			t.Fatal(err)
		}
		first := lineSizes(probe)[0]
		h := newHarness(t, hopts{noWorker: true, auditMax: audit.ReserveBytes + first + 10})
		src := withPosture(h)
		src.push(invalid(1), nil)
		if err := pass(h); err != nil {
			t.Fatal(err)
		}
		h.clk.add(DefaultHousekeepingInterval)
		src.push(invalid(postureQueueMax+1), nil)
		if err := pass(h); !errors.Is(err, ErrAuditFull) {
			t.Fatalf("housekeep = %v, want ErrAuditFull", err)
		}
	})
	t.Run("refusal record with a full audit log", func(t *testing.T) {
		h := newHarness(t, hopts{noWorker: true, auditMax: audit.ReserveBytes + 10, setup: func(h *harness) {
			writeIncidents(t, h, 1, result.High, t0)
		}})
		sig := hostileSig("x", result.High)
		sig.Fingerprint = event.FingerprintOf("seed", itoa(0))
		withPosture(h).push([]event.Signal{sig}, nil)
		h.d.mu.Lock()
		err := h.d.housekeep()
		h.d.mu.Unlock()
		if !errors.Is(err, ErrAuditFull) {
			t.Fatalf("housekeep = %v, want ErrAuditFull", err)
		}
	})
	t.Run("poll error with a full audit log", func(t *testing.T) {
		h := newHarness(t, hopts{noWorker: true, auditMax: audit.ReserveBytes + 10})
		src := withPosture(h)
		src.push(nil, errors.New("posture: unreadable"))
		h.d.mu.Lock()
		err := h.d.housekeep()
		h.d.mu.Unlock()
		if !errors.Is(err, ErrAuditFull) {
			t.Fatalf("housekeep = %v, want ErrAuditFull", err)
		}
	})
}

// Signals still queued at a clean stop are counted, not handled and not lost
// without a record.
func TestPostureQueueIsCountedAtStop(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	src := withPosture(h)
	const burst = 60
	src.push(postureSigs("s", burst, result.Critical), nil)
	h.script("", fake.Script{Follow: true})
	r := h.start()
	waitFor(t, "start", func() bool { return len(h.fs.Calls()) == 1 })
	housekeepOnce(t, h)
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	queued := burst - h.d.posturePerPass()
	const text = "a posture signal was still queued when the daemon stopped and was not handled"
	var got []string
	for _, rec := range h.records() {
		if strings.Contains(rec.Summary, text) {
			got = append(got, rec.Summary)
		}
	}
	if len(got) != 2 || got[0] != text || got[1] != fmt.Sprintf("%d more within 1m0s: %s", queued-1, text) {
		t.Fatalf("queued-at-stop records = %q, want %d counted: %v", got, queued, h.kinds())
	}
	if k := h.kinds(); k[len(k)-1] != audit.DaemonStop {
		t.Fatalf("kinds = %v", k)
	}
}

// Every signal of a backlog gets its own record: at the default cadence,
// with a pass latency that varies by a few milliseconds (so a budget window
// sees three passes), and with a 45s interval that does not divide the
// window.
func TestPostureBacklogIsWritten(t *testing.T) {
	for _, c := range []struct {
		name     string
		interval time.Duration
		latency  []time.Duration // added to the tick of pass k, cyclic
	}{
		{"exact", DefaultHousekeepingInterval, []time.Duration{0}},
		{"latency", DefaultHousekeepingInterval, []time.Duration{2 * time.Millisecond, time.Millisecond, 0}},
		{"45s", 45 * time.Second, []time.Duration{0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, hopts{noWorker: true, opt: Options{HousekeepingInterval: c.interval}})
			src := withPosture(h)
			const backlog = 60
			src.push(postureSigs("c", backlog, result.Low), nil)
			for k := 0; len(h.store.List()) < backlog; k++ {
				if k > backlog {
					t.Fatal("the backlog does not drain")
				}
				at := t0.Add(time.Duration(k)*c.interval + c.latency[k%len(c.latency)])
				h.clk.add(at.Sub(h.clk.now()))
				housekeepOnce(t, h)
			}
			h.d.mu.Lock()
			err := h.d.flushNoise(true)
			h.d.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			opened := map[string]bool{}
			for _, rec := range h.records() {
				if rec.Kind == audit.IncidentOpen {
					opened[rec.IncidentID] = true
				}
				if strings.Contains(rec.Summary, "were counted, not written one by one") {
					t.Errorf("count record %q", rec.Summary)
				}
			}
			for _, in := range h.store.List() {
				if !opened[in.ID] {
					t.Errorf("incident %s has no incident_open record", in.ID)
				}
			}
		})
	}
}

// The per-pass count follows the configured budget and cadence.
func TestPosturePerPass(t *testing.T) {
	for _, c := range []struct {
		name string
		opt  Options
		want int
	}{
		{"defaults", Options{}, 3},
		{"one pass per window", Options{HousekeepingInterval: time.Minute}, 5},
		{"45s", Options{HousekeepingInterval: 45 * time.Second}, 5},
		{"20s", Options{HousekeepingInterval: 20 * time.Second}, 2},
		{"pass longer than the window", Options{HousekeepingInterval: 3 * time.Minute}, 10},
		{"many passes per window", Options{HousekeepingInterval: time.Second}, 1},
		{"configured budget", Options{AuditBudget: 4, HousekeepingInterval: time.Minute}, 2},
		{"configured budget at the default cadence", Options{AuditBudget: 20}, 6},
		{"budget of one", Options{AuditBudget: 1}, 1},
		{"a nanosecond interval", Options{HousekeepingInterval: time.Nanosecond}, 1},
		{"negative interval", Options{HousekeepingInterval: -time.Minute}, 10},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := &Daemon{opt: c.opt.withDefaults()}
			if got := d.posturePerPass(); got != c.want {
				t.Fatalf("posturePerPass = %d, want %d", got, c.want)
			}
		})
	}
}

// Across polls the queue is first in, first out: every signal of the first
// poll is handled before any of the second.
func TestPostureQueueOrderAcrossPolls(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	src := withPosture(h)
	pp := h.d.posturePerPass()
	first, second := postureSigs("one", 2*pp+2, result.Low), postureSigs("two", 3, result.Low)
	src.push(first, nil)
	src.push(second, nil)
	for i := 0; i < 4; i++ {
		housekeepOnce(t, h)
		h.clk.add(DefaultHousekeepingInterval)
	}
	// The incident_open records are in the order the signals were handled.
	fp := map[string]event.Fingerprint{}
	for _, in := range h.store.List() {
		fp[in.ID] = in.Fingerprint
	}
	poll := map[event.Fingerprint]int{}
	for _, s := range first {
		poll[s.Fingerprint] = 1
	}
	for _, s := range second {
		poll[s.Fingerprint] = 2
	}
	var order []int
	for _, rec := range h.records() {
		if rec.Kind == audit.IncidentOpen {
			order = append(order, poll[fp[rec.IncidentID]])
		}
	}
	if len(order) != len(first)+len(second) {
		t.Fatalf("open records = %d", len(order))
	}
	for i := range order {
		if want := 1 + btoi(i >= len(first)); order[i] != want {
			t.Fatalf("handling order by poll = %v", order)
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// When a poll does not fit the queue, the least severe signals are dropped.
func TestPostureOverflowDropsTheLeastSevere(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	src := withPosture(h)
	sigs := postureSigs("info", postureQueueMax, result.Info)
	crit := hostileSig("crit", result.Critical)
	src.push(append(sigs, crit), nil)
	housekeepOnce(t, h)
	var handled bool
	for _, in := range h.store.List() {
		handled = handled || in.Fingerprint == crit.Fingerprint
	}
	h.d.mu.Lock()
	queued := len(h.d.postureQueue)
	h.d.mu.Unlock()
	if !handled || queued != postureQueueMax-h.d.posturePerPass() {
		t.Fatalf("critical handled = %v, queued = %d", handled, queued)
	}
	n := 0
	for _, rec := range h.records() {
		if strings.Contains(rec.Summary, "the posture queue was full") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("overflow records = %d, want 1 (one Info signal)", n)
	}
}

// A posture signal that names an incident of another rule is refused: it
// cannot take over that incident's Notify and text.
func TestPostureSignalWithAnotherRulesFingerprintIsRefused(t *testing.T) {
	h := newHarness(t, hopts{})
	h.steps(sshLine(cur("1"), t0, "203.0.113.1"))
	h.notif.fail = func(int) error { return errTransient }
	r := h.start()
	waitFor(t, "failed", func() bool { return h.count(audit.NotifyFailed) == 1 })
	src := withPostureLocked(h)
	h.d.mu.Lock()
	journal := h.store.List()[0]
	h.d.mu.Unlock()
	sig := hostileSig("x", result.High)
	sig.Fingerprint, sig.Subject = journal.Fingerprint, "POSTURE-SUBJECT"
	src.push([]event.Signal{sig}, nil)
	housekeepOnce(t, h)
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	in, _ := h.store.Get(journal.ID)
	if in.Count != 1 || strings.Contains(in.Title, "POSTURE") {
		t.Fatalf("journal incident = %+v", in)
	}
	refused := false
	for _, rec := range h.records() {
		refused = refused || strings.Contains(rec.Summary, "named an incident of another rule")
	}
	if !refused || h.count(audit.NotifyFailed) != 1 {
		t.Fatalf("refused = %v, kinds = %v", refused, h.kinds())
	}
}

// withPostureLocked sets the posture source of a running daemon.
func withPostureLocked(h *harness) *postureFake {
	h.d.mu.Lock()
	defer h.d.mu.Unlock()
	return withPosture(h)
}

// No rule of the rules package uses the posture rule id, so no journal
// incident is a posture incident.
func TestNoJournalRuleUsesThePostureRuleID(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "rules", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	ids := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			vs, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, name := range vs.Names {
				if !strings.HasPrefix(name.Name, "ID") || i >= len(vs.Values) {
					continue
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok {
					ids++
					if v, _ := strconv.Unquote(lit.Value); v == posture.RuleID {
						t.Errorf("rule constant %s is %q", name.Name, v)
					}
				}
			}
			return true
		})
	}
	if ids < 4 {
		t.Fatalf("found %d rule id constants", ids)
	}
}

// A stop with an empty queue writes no queued-at-stop record.
func TestPostureEmptyQueueAtStopWritesNothing(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	withPosture(h)
	h.script("", fake.Script{Follow: true})
	r := h.start()
	waitFor(t, "start", func() bool { return len(h.fs.Calls()) == 1 })
	housekeepOnce(t, h)
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	if k := h.kinds(); len(k) != 2 || k[0] != audit.DaemonStart || k[1] != audit.DaemonStop {
		t.Fatalf("kinds = %v", k)
	}
}

// The severity sort is stable: signals of one severity keep the order of the
// source.
func TestPostureSortIsStable(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	src := withPosture(h)
	var sigs, highs, lows []event.Signal
	for i := 0; i < 40; i++ {
		sev := result.Low
		if i%3 == 0 {
			sev = result.High
		}
		s := hostileSig(fmt.Sprintf("o%d", i), sev)
		sigs = append(sigs, s)
		if sev == result.High {
			highs = append(highs, s)
		} else {
			lows = append(lows, s)
		}
	}
	src.push(sigs, nil)
	housekeepOnce(t, h)
	want := append(highs, lows...)[h.d.posturePerPass():]
	h.d.mu.Lock()
	got := append([]event.Signal(nil), h.d.postureQueue...)
	h.d.mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("queued = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Fingerprint != want[i].Fingerprint {
			t.Fatalf("queue position %d: %s, want %s", i, got[i].Subject, want[i].Subject)
		}
	}
}

// A stop whose queued-at-stop record does not fit the audit log ends with
// ErrAuditFull and its terminal record, also with exactly one queued signal.
func TestPostureQueuedAtStopWithAFullAuditLog(t *testing.T) {
	run := func(h *harness) error {
		withPosture(h).push(postureSigs("q", h.d.posturePerPass()+1, result.Low), nil)
		h.script("", fake.Script{Follow: true})
		r := h.start()
		waitFor(t, "start", func() bool { return len(h.fs.Calls()) == 1 })
		housekeepOnce(t, h)
		return r.stop(t)
	}
	probe := newHarness(t, hopts{noWorker: true})
	if err := run(probe); err != nil {
		t.Fatal(err)
	}
	sizes := lineSizes(probe)
	before := int64(0)
	for _, n := range sizes[:len(sizes)-2] { // all but the queued record and daemon_stop
		before += n
	}
	h := newHarness(t, hopts{noWorker: true, auditMax: audit.ReserveBytes + before + 10})
	if err := run(h); !errors.Is(err, ErrAuditFull) {
		t.Fatalf("Run = %v, want ErrAuditFull", err)
	}
	k := h.kinds()
	if last := k[len(k)-1]; last != audit.DaemonError {
		t.Fatalf("kinds = %v, want a terminal daemon_error", k)
	}
}

// Refusals are rate limited: several over two passes of one window give the
// first record and one count.
func TestPostureRefusalsAreRateLimited(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true, setup: func(h *harness) { writeIncidents(t, h, 1, result.High, t0) }})
	src := withPosture(h)
	foreign := func(n int) []event.Signal {
		out := postureSigs("r", n, result.High)
		for i := range out {
			out[i].Fingerprint = event.FingerprintOf("seed", itoa(0))
		}
		return out
	}
	src.push(foreign(3), nil)
	housekeepOnce(t, h)
	h.clk.add(DefaultHousekeepingInterval)
	src.push(foreign(2), nil)
	housekeepOnce(t, h)
	h.d.mu.Lock()
	err := h.d.flushNoise(true)
	h.d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	const text = "a posture signal named an incident of another rule and was refused"
	var got []string
	for _, rec := range h.records() {
		if strings.Contains(rec.Summary, text) {
			got = append(got, rec.Summary)
		}
	}
	if len(got) != 2 || got[0] != text || got[1] != "4 more within 1m0s: "+text {
		t.Fatalf("refusal records = %q", got)
	}
}

// postureRuns writes the state file a real posture source polls; each save is
// one run, an hour after the one before.
type postureRuns struct {
	t     *testing.T
	store *state.Store
	at    time.Time
}

func newPostureRuns(t *testing.T) *postureRuns {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "kw")
	store, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &postureRuns{t: t, store: store, at: t0.Truncate(time.Second)}
}

func (p *postureRuns) source() *posture.Source { return posture.New(p.store, PostureMinSeverity) }

func (p *postureRuns) save(checks ...state.Check) {
	p.t.Helper()
	p.at = p.at.Add(time.Hour)
	if err := p.store.Save(&state.State{SchemaVersion: state.SchemaVersion, RunAt: p.at, Checks: checks}); err != nil {
		p.t.Fatal(err)
	}
}

func pchk(id string, st result.Status, subjects ...string) state.Check {
	c := state.Check{ID: id, Kind: "k", Status: st, Severity: result.High, Items: []state.Item{}}
	for _, s := range subjects {
		c.Items = append(c.Items, state.Item{Key: result.SubjectKey(s), Subject: s})
	}
	return c
}

// pwarn records subjects as the warn items of c.
func pwarn(c state.Check, subjects ...string) state.Check {
	c.Warnings = &state.ItemList{Items: pchk(c.ID, c.Status, subjects...).Items}
	return c
}

// postureIncident returns the one posture incident of the store.
func postureIncident(t *testing.T, h *harness) incident.Incident {
	t.Helper()
	var out []incident.Incident
	for _, in := range h.store.List() {
		if in.RuleID == posture.RuleID {
			out = append(out, in)
		}
	}
	if len(out) != 1 {
		t.Fatalf("posture incidents %+v", out)
	}
	return out[0]
}

// A run that shows the problem of a posture incident is gone closes it, with
// an incident_close record that says why and no notification; a later
// signal of the same problem reopens it.
func TestPostureFixClosesIncidents(t *testing.T) {
	for _, c := range []struct {
		name      string
		runs      [4][]state.Check // baseline, opens, maybe closes, reopens
		ack       bool             // ack the incident before the third run
		restart   bool             // a new source (a daemon start) polls the third run first
		opens     int              // other incidents the third run opens
		wantClose string           // the reason in the record; empty: stays open
	}{
		{name: "one item gone, another new, in the same run", opens: 1, runs: [4][]state.Check{
			{pchk("c", result.Fail, "w")}, {pchk("c", result.Fail, "w", "x")}, {pchk("c", result.Fail, "w", "z")}, {pchk("c", result.Fail, "w", "x")},
		}, wantClose: posture.GoneItem},
		{name: "the check passes", runs: [4][]state.Check{
			{pchk("c", result.Pass)}, {pchk("c", result.Fail, "x")}, {pchk("c", result.Pass)}, {pchk("c", result.Fail, "x")},
		}, wantClose: posture.GonePass},
		{name: "an acked incident", ack: true, runs: [4][]state.Check{
			{pchk("c", result.Pass)}, {pchk("c", result.Fail, "x")}, {pchk("c", result.Pass)}, {pchk("c", result.Fail, "x")},
		}, wantClose: posture.GonePass},
		{name: "the item is gone", runs: [4][]state.Check{
			{pchk("c", result.Fail, "x")}, {pchk("c", result.Fail, "x", "y")}, {pchk("c", result.Fail, "x")}, {pchk("c", result.Fail, "x", "y")},
		}, wantClose: posture.GoneItem},
		{name: "a new warn item of a failing check stays while it is there", runs: [4][]state.Check{
			{pwarn(pchk("c", result.Fail, "x"))}, {pwarn(pchk("c", result.Fail, "x"), "w")}, {pwarn(pchk("c", result.Fail, "x"), "w")},
		}},
		{name: "the warn item of a failing check is gone", runs: [4][]state.Check{
			{pwarn(pchk("c", result.Fail, "x"))}, {pwarn(pchk("c", result.Fail, "x"), "w")}, {pwarn(pchk("c", result.Fail, "x"))}, {pwarn(pchk("c", result.Fail, "x"), "w")},
		}, wantClose: posture.GoneItem},
		{name: "fixed while the daemon was down", restart: true, runs: [4][]state.Check{
			{pchk("c", result.Pass)}, {pchk("c", result.Fail, "x")}, {pchk("c", result.Pass)}, {pchk("c", result.Fail, "x")},
		}, wantClose: posture.GonePass},
		{name: "the check is in error", opens: 1, runs: [4][]state.Check{
			{pchk("c", result.Pass)}, {pchk("c", result.Fail, "x")}, {pchk("c", result.Error)},
		}},
		{name: "the check warns", runs: [4][]state.Check{
			{pchk("c", result.Pass)}, {pchk("c", result.Fail, "x")}, {pchk("c", result.Warn, "x")},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, hopts{})
			runs := newPostureRuns(t)
			h.d.deps.Posture = runs.source()
			step := func(checks []state.Check) {
				t.Helper()
				runs.save(checks...)
				h.clk.add(DefaultHousekeepingInterval)
				housekeepOnce(t, h)
			}
			step(c.runs[0])
			step(c.runs[1])
			in := postureIncident(t, h)
			if in.State != incident.StateOpen || in.Scope.Check == "" {
				t.Fatalf("opened %+v", in)
			}
			if c.ack {
				h.d.mu.Lock()
				_, err := h.store.Ack(in.ID)
				h.d.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			}
			if c.restart {
				h.d.deps.Posture = runs.source()
			}
			step(c.runs[2])
			got, _ := h.store.Get(in.ID)
			if n := len(h.store.List()); n != 1+c.opens {
				t.Fatalf("%d incidents after the third run, want %d: %+v", n, 1+c.opens, h.store.List())
			}
			var closes []audit.Record
			for _, rec := range h.records() {
				if rec.Kind == audit.IncidentClose {
					closes = append(closes, rec)
				}
			}
			if c.wantClose == "" {
				if got.State == incident.StateClosed || len(closes) != 0 {
					t.Fatalf("closed %+v, records %+v", got, closes)
				}
				return
			}
			if got.State != incident.StateClosed || got.Closed != incident.ClosedFixed {
				t.Fatalf("not closed as fixed: %+v", got)
			}
			if len(closes) != 1 || closes[0].IncidentID != in.ID || !strings.Contains(closes[0].Summary, c.wantClose) {
				t.Fatalf("close records %+v", closes)
			}
			// The same run is not compared again.
			h.clk.add(DefaultHousekeepingInterval)
			housekeepOnce(t, h)
			if n := h.count(audit.IncidentClose); n != 1 {
				t.Fatalf("incident_close = %d after a pass without a new run", n)
			}
			step(c.runs[3])
			again, _ := h.store.Get(in.ID)
			if again.State != incident.StateOpen || again.Closed != "" || again.ReopenCount != 1 || h.count(audit.IncidentReopen) != 1 {
				t.Fatalf("not reopened: %+v", again)
			}
			if len(h.notif.sent()) != 0 || h.count(audit.NotifySent)+h.count(audit.NotifyFailed)+h.count(audit.NotifyDropped) != 0 {
				t.Fatalf("a close or reopen was notified: %v", h.kinds())
			}
		})
	}
}

// A signal still queued for a problem that a later run shows as gone is
// dropped and counted; it opens no incident afterwards. A queued signal whose
// problem the run still shows is kept and opens its incident.
func TestPostureQueuedSignalOfAFixedProblemIsDropped(t *testing.T) {
	h := newHarness(t, hopts{opt: Options{AuditBudget: 1}})
	if pp := h.d.posturePerPass(); pp != 1 {
		t.Fatalf("posturePerPass = %d", pp)
	}
	runs := newPostureRuns(t)
	h.d.deps.Posture = runs.source()
	step := func(checks ...state.Check) {
		t.Helper()
		runs.save(checks...)
		h.clk.add(DefaultHousekeepingInterval)
		housekeepOnce(t, h)
	}
	step(pchk("a", result.Pass), pchk("b", result.Pass), pchk("c", result.Pass), pchk("d", result.Pass))
	// One signal is handled (a), three are queued (b, c, d).
	step(pchk("a", result.Fail, "x"), pchk("b", result.Fail, "x"), pchk("c", result.Fail, "x"), pchk("d", result.Fail, "x"))
	if n := len(h.store.List()); n != 1 {
		t.Fatalf("incidents after the first pass: %d", n)
	}
	first := h.store.List()[0]
	// The next run fixes a, b and d and still shows c failing: the queued
	// signals of b and d are dropped, the one of c is kept, a is closed.
	step(pchk("a", result.Pass), pchk("b", result.Pass), pchk("c", result.Fail, "x"), pchk("d", result.Pass))
	for i := 0; i < 3; i++ {
		h.clk.add(DefaultHousekeepingInterval)
		housekeepOnce(t, h)
	}
	list := h.store.List()
	if len(list) != 2 || list[0].ID != first.ID || list[0].State != incident.StateClosed ||
		list[1].State != incident.StateOpen || list[1].Fingerprint != event.FingerprintOf(posture.RuleID, "c", "new_failure", "") {
		t.Fatalf("incidents %+v", list)
	}
	h.d.mu.Lock()
	queued := len(h.d.postureQueue)
	err := h.d.flushNoise(true)
	h.d.mu.Unlock()
	if err != nil || queued != 0 {
		t.Fatalf("queued %d, %v", queued, err)
	}
	// Both drops are in the log: written one by one or counted.
	dropped := 0
	for _, rec := range h.records() {
		if rec.Kind != audit.InputError || !strings.Contains(rec.Summary, "its problem is gone") {
			continue
		}
		n := 1
		if strings.Contains(rec.Summary, " more within ") {
			if _, err := fmt.Sscanf(rec.Summary, "%d more", &n); err != nil {
				t.Fatalf("count record %q", rec.Summary)
			}
		}
		dropped += n
	}
	if dropped != 2 {
		t.Fatalf("dropped signals in the log = %d, want 2: %v", dropped, h.kinds())
	}
}

// Many closes at once take the posture rule's budget: those over it are
// counted in the rule's count record, none is lost without a trace.
func TestPostureManyClosesAreCounted(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true})
	runs := newPostureRuns(t)
	h.d.deps.Posture = runs.source()
	const n = 25
	var pass, fail []state.Check
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("c%02d", i)
		pass, fail = append(pass, pchk(id, result.Pass)), append(fail, pchk(id, result.Fail, "x"))
	}
	runs.save(pass...)
	housekeepOnce(t, h)
	runs.save(fail...)
	for k := 0; len(h.store.List()) < n; k++ {
		if k > n {
			t.Fatal("the backlog does not drain")
		}
		h.clk.add(DefaultHousekeepingInterval)
		housekeepOnce(t, h)
	}
	h.clk.add(2 * DefaultNoiseInterval)
	runs.save(pass...)
	h.d.mu.Lock()
	before := len(h.records())
	err := h.d.housekeep()
	if err == nil {
		err = h.d.flushNoise(true)
	}
	h.d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range h.store.List() {
		if in.State != incident.StateClosed || in.Closed != incident.ClosedFixed {
			t.Fatalf("not closed %+v", in)
		}
	}
	written, counted := 0, 0
	for _, rec := range h.records()[before:] {
		switch {
		case rec.Kind == audit.IncidentClose:
			written++
		case strings.Contains(rec.Summary, "incident records of rule posture"):
			if _, err := fmt.Sscanf(rec.Summary, "%d more", &counted); err != nil {
				t.Fatalf("count record %q", rec.Summary)
			}
		}
	}
	if written == 0 || written+counted != n {
		t.Fatalf("written %d, counted %d, want %d in all", written, counted, n)
	}
}
