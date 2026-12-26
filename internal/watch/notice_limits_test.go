package watch

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/alert"
	"github.com/LanNguyenSi/keepwatch/internal/audit"
	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/incident"
	"github.com/LanNguyenSi/keepwatch/internal/notify"
	"github.com/LanNguyenSi/keepwatch/internal/result"
	"github.com/LanNguyenSi/keepwatch/internal/rules"
)

// Pending daemon notices that keep failing do not use up the limit of the
// incident notifications. During a notifier outage and after it, with
// notices that never get through, every incident is sent once the notifier
// is back, and none is marked notified without a message.
func TestFailingNoticesLeaveTheIncidentLimit(t *testing.T) {
	for _, g := range []int{1, 2, 6} {
		for notices := 1; notices <= 4; notices++ {
			t.Run(fmt.Sprintf("G=%d notices=%d", g, notices), func(t *testing.T) {
				failingNotices(t, g, notices)
			})
		}
	}
}

func failingNotices(t *testing.T, g, notices int) {
	// Retries are paced at 10m, so the last incident is due 14m30s after the
	// start; 24 passes after the outage reach 17m.
	const incidents, outage, passes = 5, 5 * time.Minute, 24
	opt := Options{GlobalPerMinute: g, PerIncidentInterval: 40 * time.Minute}
	h := newHarness(t, hopts{params: opt.AlertParams(16, 0), opt: opt})
	var mu sync.Mutex
	down := true
	h.worker.Notifier = notifierFunc(func(_ context.Context, m notify.Message) error {
		mu.Lock()
		defer mu.Unlock()
		if down || strings.HasPrefix(m.Title, "notice") {
			return errTransient
		}
		return nil
	})
	idle := func() {
		waitFor(t, "idle", func() bool {
			h.d.mu.Lock()
			defer h.d.mu.Unlock()
			return h.d.inflightTotal == 0 && len(h.d.results) == 0
		})
	}
	pass := func() {
		idle()
		h.clk.add(30 * time.Second)
		housekeepOnce(t, h)
		idle()
	}
	items := []any{func() {
		h.d.mu.Lock()
		for i := 0; i < notices; i++ {
			h.d.alertEvent(fmt.Sprintf("k%d", i), fmt.Sprintf("notice %d", i), "body")
		}
		h.d.mu.Unlock()
		idle()
	}}
	// The outage: one new incident per minute, a pass every 30 s.
	for k := 1; k <= incidents; k++ {
		items = append(items, sshLine(cur(itoa(int64(k))), t0, ipN("203.0.113", k)), pass, pass)
	}
	// The notifier is back for incidents; the notices keep failing.
	items = append(items, func() {
		mu.Lock()
		down = false
		mu.Unlock()
		for i := 0; i < passes; i++ {
			pass()
		}
	})
	h.steps(items...)
	r := h.start()
	waitForWithin(t, time.Minute, "the end", func() bool { return h.clk.now().Equal(t0.Add(outage + passes*30*time.Second)) })
	idle()
	h.d.mu.Lock()
	kept, pending := len(h.d.attempts), len(h.d.notices)
	h.d.mu.Unlock()
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	sent := map[string]bool{}
	for _, rec := range h.records() {
		if rec.Kind == audit.NotifySent && rec.IncidentID != "" {
			sent[rec.IncidentID] = true
		}
	}
	list := h.store.List()
	if len(list) != incidents {
		t.Fatalf("incidents = %d, want %d", len(list), incidents)
	}
	for _, in := range list {
		switch {
		case sent[in.ID]:
		case !in.NotifiedAt.IsZero():
			t.Errorf("incident %s was marked notified without a message", in.Title)
		default:
			t.Errorf("incident %s was not sent after the notifier came back", in.Title)
		}
	}
	// The notices were attempted to the end and are not in the count.
	if pending != notices {
		t.Fatalf("pending notices = %d, want %d: the notices did not keep failing", pending, notices)
	}
	if kept > g {
		t.Fatalf("counted attempts = %d, want at most GlobalPerMinute = %d", kept, g)
	}
}

// The attempt count does not grow while only notices are attempted.
func TestNoticeAttemptsAreNotCounted(t *testing.T) {
	h := newHarness(t, hopts{})
	h.notif.fail = func(int) error { return errTransient }
	h.steps(func() {
		h.d.mu.Lock()
		h.d.alertEvent("k", "notice", "body")
		h.d.mu.Unlock()
		for i := 0; i < 10; i++ {
			waitFor(t, "idle", func() bool { h.d.mu.Lock(); defer h.d.mu.Unlock(); return h.d.inflightTotal == 0 })
			housekeepOnce(t, h)
		}
	})
	if err := h.runUntil("attempts", func() bool { return len(h.notif.sent()) == 11 }); err != nil {
		t.Fatal(err)
	}
	if n := len(h.d.attempts); n != 0 {
		t.Fatalf("counted attempts = %d after 11 notice attempts, want 0", n)
	}
}

// stopAtLimit builds a daemon whose audit log is full at the third incident,
// after two incident notifications were sent in the same minute with
// GlobalPerMinute = 2. params builds the worker's parameters.
func stopAtLimit(t *testing.T, opt Options, params alert.Params) *harness {
	t.Helper()
	mk := func(max int64) *harness {
		h := newHarness(t, hopts{auditMax: max, params: params, opt: opt})
		h.steps(sshLine(cur("1"), t0, "203.0.113.1"), sshLine(cur("2"), t0, "203.0.113.2"), func() {
			waitFor(t, "two sent", func() bool { return h.count(audit.NotifySent) == 2 })
		}, sshLine(cur("3"), t0, "203.0.113.3"))
		return h
	}
	probe := mk(0)
	if err := probe.runUntil("lines", func() bool { return probe.savedCursor() == cur("3") }); err != nil {
		t.Fatal(err)
	}
	// The start record, two opens and two results come before the third line.
	var upto int64
	for _, sz := range lineSizes(probe)[:5] {
		upto += sz
	}
	return mk(audit.ReserveBytes + upto + 10)
}

// drops collects the reasons of the jobs the worker dropped.
type drops struct {
	mu      sync.Mutex
	reasons []alert.DropReason
}

func (d *drops) watch(h *harness) {
	inner := h.worker.OnResult
	h.worker.OnResult = func(r alert.Result) {
		if r.Status == alert.Dropped {
			d.mu.Lock()
			d.reasons = append(d.reasons, r.Reason)
			d.mu.Unlock()
		}
		inner(r)
	}
}

func (d *drops) count(reason alert.DropReason) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, r := range d.reasons {
		if r == reason {
			n++
		}
	}
	return n
}

// A stop because the audit log is full, in a minute in which incident
// notifications used up GlobalPerMinute.
func TestStopNoticeWhenIncidentsUsedTheGlobalLimit(t *testing.T) {
	const g = 2
	opt := Options{GlobalPerMinute: g, PerIncidentInterval: 40 * time.Minute, DrainTimeout: 3 * time.Second}
	bare := alert.Params{QueueSize: 16, PerIncidentInterval: 40 * time.Minute, GlobalPerMinute: g}
	pendingStop := func(h *harness) func() bool {
		return func() bool { h.d.mu.Lock(); defer h.d.mu.Unlock(); return len(h.d.notices) == 1 }
	}

	// With the worker parameters of AlertParams the notice has room in the
	// worker's limit. It is accepted at once and not handed on a second time
	// while its send runs.
	t.Run("the worker's limit has room for the notice", func(t *testing.T) {
		h := stopAtLimit(t, opt, opt.AlertParams(16, 0))
		var d drops
		d.watch(h)
		h.worker.Notifier = slowStopNotice(h)
		if err := h.start().wait(t); !errors.Is(err, ErrAuditFull) {
			t.Fatalf("Run = %v, kinds = %v", err, h.kinds())
		}
		if n := h.countTitle("audit log is full"); n != 1 {
			t.Fatalf("stop notices = %d (titles %v)", n, h.titles())
		}
		if len(d.reasons) != 0 {
			t.Fatalf("drops = %v, want none: the accepted notice was handed on again", d.reasons)
		}
	})

	// A worker whose limit is used up drops the notice. It is handed on again
	// and goes out as soon as the limit has room.
	t.Run("handed on again when the worker dropped it", func(t *testing.T) {
		h := stopAtLimit(t, opt, bare)
		var d drops
		d.watch(h)
		h.worker.Notifier = slowStopNotice(h)
		r := h.start()
		waitFor(t, "the stop notice is pending", pendingStop(h))
		if n := h.countTitle("audit log is full"); n != 0 {
			t.Fatalf("the worker's limit did not drop the notice (titles %v)", h.titles())
		}
		h.clk.add(time.Minute)
		if err := r.wait(t); !errors.Is(err, ErrAuditFull) {
			t.Fatalf("Run = %v", err)
		}
		if n := h.countTitle("audit log is full"); n != 1 {
			t.Fatalf("stop notices = %d (titles %v)", n, h.titles())
		}
		// Once the worker accepted it inside the loop, the notice is not handed
		// on again while its send runs: every drop is one of the global limit.
		if all, global := len(d.reasons), d.count(alert.DropGlobal); global == 0 || all != global {
			t.Fatalf("drops = %v, want only drops by the global limit", d.reasons)
		}
	})

	// A notice the worker never accepts ends the wait at DrainTimeout.
	t.Run("gives up after DrainTimeout", func(t *testing.T) {
		short := opt
		short.DrainTimeout = 300 * time.Millisecond
		h := stopAtLimit(t, short, bare)
		var d drops
		d.watch(h)
		began := time.Now()
		if err := h.start().wait(t); !errors.Is(err, ErrAuditFull) {
			t.Fatalf("Run = %v", err)
		}
		if took := time.Since(began); took < short.DrainTimeout {
			t.Fatalf("Run returned after %s, before DrainTimeout", took)
		}
		if n := d.count(alert.DropGlobal); n < 2 {
			t.Fatalf("the notice was handed on %d times, want more than once", n)
		}
		if n := h.countTitle("audit log is full"); n != 0 {
			t.Fatalf("stop notices = %d", n)
		}
		if k := h.kinds(); k[len(k)-1] != audit.DaemonError {
			t.Fatalf("kinds = %v", k)
		}
	})
}

// A stop because the audit log is full while the worker's queue is full: the
// notice is handed on again until the queue has room.
func TestStopNoticeWhenTheQueueIsFull(t *testing.T) {
	opt := Options{PerIncidentInterval: 40 * time.Minute, GlobalPerMinute: 6, DrainTimeout: 5 * time.Second}
	lines := []any{sshLine(cur("1"), t0, "203.0.113.1"), sshLine(cur("2"), t0, "203.0.113.2"), sshLine(cur("3"), t0, "203.0.113.3")}
	probe := newHarness(t, hopts{noWorker: true, opt: opt})
	probe.steps(lines...)
	if err := probe.runUntil("lines", func() bool { return probe.savedCursor() == cur("3") }); err != nil {
		t.Fatal(err)
	}
	sz := lineSizes(probe)
	// Full at the open record of the third incident.
	h := newHarness(t, hopts{auditMax: audit.ReserveBytes + sz[0] + sz[1] + sz[2] + 10, params: opt.AlertParams(1, 0), opt: opt})
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.worker.Notifier = notifierFunc(func(ctx context.Context, m notify.Message) error {
		once.Do(func() { close(entered); blockUntil(ctx, release) })
		return h.notif.Send(ctx, m)
	})
	var d drops
	d.watch(h)
	// The first notification is being sent and the second fills the queue.
	h.steps(lines[0], func() { recv(t, entered, "the first send") }, lines[1], lines[2])
	r := h.start()
	waitFor(t, "the notice was dropped", func() bool { return d.count(alert.DropQueueFull) >= 1 })
	close(release)
	if err := r.wait(t); !errors.Is(err, ErrAuditFull) {
		t.Fatalf("Run = %v, kinds = %v", err, h.kinds())
	}
	ts := h.titles()
	if len(ts) != 3 || !strings.Contains(ts[2], "audit log is full") {
		t.Fatalf("titles = %v, want two incidents and then the stop notice", ts)
	}
	if n := d.count(alert.DropIncident); n != 0 {
		t.Fatalf("the accepted notice was handed on again (%d drops by the per-incident limit)", n)
	}
}

// A clean stop in which the record of a result fills the audit log while the
// daemon waits for the queue: the stop is one because the log is full, and
// its notice goes out.
func TestStopNoticeWhenAResultFillsTheLogDuringTheDrain(t *testing.T) {
	line := sshLine(cur("1"), t0, "203.0.113.9")
	probe := newHarness(t, hopts{noWorker: true})
	probe.steps(line)
	if err := probe.runUntil("line", func() bool { return probe.savedCursor() == cur("1") }); err != nil {
		t.Fatal(err)
	}
	sz := lineSizes(probe)
	// The start and the open record fit; the record of the result does not.
	h := newHarness(t, hopts{auditMax: audit.ReserveBytes + sz[0] + sz[1] + 10})
	entered, release, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.worker.Notifier = notifierFunc(func(ctx context.Context, m notify.Message) error {
		once.Do(func() { close(entered); blockUntil(ctx, release) })
		return h.notif.Send(ctx, m)
	})
	h.d.deps.Streamer = streamFunc(func(ctx context.Context, _ []string, _ execx.StreamOpts, on func([]byte) error) (execx.StreamResult, error) {
		if err := on([]byte(line)); err != nil {
			return execx.StreamResult{}, err
		}
		<-ctx.Done()
		close(ended)
		return execx.StreamResult{}, ctx.Err()
	})
	r := h.start()
	recv(t, entered, "the send")
	r.cancel()
	recv(t, ended, "the end of the stream")
	// The stream has ended without an error; give Run the time to reach the
	// wait for the queue before the send returns.
	time.Sleep(100 * time.Millisecond)
	close(release)
	if err := r.wait(t); !errors.Is(err, ErrAuditFull) {
		t.Fatalf("Run = %v, kinds = %v", err, h.kinds())
	}
	if n := h.countTitle("audit log is full"); n != 1 {
		t.Fatalf("stop notices = %d (titles %v)", n, h.titles())
	}
	if k := h.kinds(); k[len(k)-1] != audit.DaemonError || h.count(audit.NotifySent) != 0 {
		t.Fatalf("kinds = %v", k)
	}
	if in := h.store.List(); len(in) != 1 || in[0].State != incident.StateOpen {
		t.Fatalf("store = %+v", in)
	}
}

// slowStopNotice is a notifier whose send of the stop notice takes a while
// and ends with the worker, so the daemon's wait loop runs while it is in
// flight.
func slowStopNotice(h *harness) notify.Notifier {
	return notifierFunc(func(ctx context.Context, m notify.Message) error {
		if strings.Contains(m.Title, "audit log is full") {
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return h.notif.Send(ctx, m)
	})
}

// blockUntil waits for release or the end of the send's context.
func blockUntil(ctx context.Context, release <-chan struct{}) {
	select {
	case <-release:
	case <-ctx.Done():
	}
}

// recv waits for ch, at most as long as waitFor waits.
func recv(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// An incident notification the worker refuses (its queue is full) is no
// attempt: it does not count against GlobalPerMinute, so a later incident of
// the same minute is still sent.
func TestRefusedEnqueueIsNotCounted(t *testing.T) {
	const g = 4
	opt := Options{GlobalPerMinute: g, PerIncidentInterval: 40 * time.Minute}
	h := newHarness(t, hopts{params: opt.AlertParams(1, 0), opt: opt})
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.worker.Notifier = notifierFunc(func(ctx context.Context, m notify.Message) error {
		once.Do(func() { close(entered); blockUntil(ctx, release) })
		return h.notif.Send(ctx, m)
	})
	var d drops
	d.watch(h)
	line := func(i int) string { return sshLine(cur(itoa(int64(i))), t0, ipN("203.0.113", i)) }
	// The first notification is being sent, the second fills the queue of
	// one, and the next three are refused. With them counted, the limit of
	// four would be used up.
	h.steps(line(1), func() { recv(t, entered, "the first send") }, line(2), line(3), line(4), line(5), func() {
		if n := d.count(alert.DropQueueFull); n != 3 {
			t.Errorf("refused by the full queue = %d, want 3", n)
		}
		close(release)
		waitFor(t, "two sent", func() bool { return h.count(audit.NotifySent) == 2 })
	}, line(6))
	if err := h.runUntil("the sixth incident", func() bool { return h.savedCursor() == cur("6") && h.count(audit.NotifySent) == 3 }); err != nil {
		t.Fatal(err)
	}
	if ts := h.titles(); len(ts) != 3 || !strings.Contains(ts[2], "203.0.113.6") {
		t.Fatalf("titles = %v, want the sixth incident sent in the same minute", ts)
	}
	if n := len(h.d.attempts); n != 3 {
		t.Fatalf("counted attempts = %d, want the 3 the worker accepted", n)
	}
}

// A stop because the audit log is full without a notifier: there is no
// notice to wait for.
func TestAuditFullStopWithoutAWorker(t *testing.T) {
	h := newHarness(t, hopts{noWorker: true, auditMax: audit.ReserveBytes + 600, opt: Options{DrainTimeout: 5 * time.Second}})
	h.steps(sshLine(cur("1"), t0, "203.0.113.9"), sshLine(cur("2"), t0, "203.0.113.10"))
	began := time.Now()
	if err := h.start().wait(t); !errors.Is(err, ErrAuditFull) {
		t.Fatalf("Run = %v, kinds = %v", err, h.kinds())
	}
	if took := time.Since(began); took >= 5*time.Second {
		t.Fatalf("Run took %s: it waited for a notice nobody sends", took)
	}
	if k := h.kinds(); k[len(k)-1] != audit.DaemonError {
		t.Fatalf("kinds = %v", k)
	}
}

// A stop notice the worker's per-incident limit ends (the same notice went
// out within the interval) is over: it is not handed on again and Run does
// not wait for it.
func TestStopNoticeEndedByThePerIncidentLimit(t *testing.T) {
	probe := newHarness(t, hopts{})
	probe.steps()
	if err := probe.runUntil("start", func() bool { return probe.count(audit.DaemonStart) == 1 }); err != nil {
		t.Fatal(err)
	}
	// Only the start record fits: the record of the first sent notice fills
	// the log.
	h := newHarness(t, hopts{auditMax: audit.ReserveBytes + lineSizes(probe)[0] + 10, opt: Options{DrainTimeout: 5 * time.Second}})
	var d drops
	d.watch(h)
	h.steps(func() {
		h.d.mu.Lock()
		h.d.alertEvent(stopNoticeKey, "an earlier notice of the same key", "body")
		h.d.mu.Unlock()
	})
	began := time.Now()
	if err := h.start().wait(t); !errors.Is(err, ErrAuditFull) {
		t.Fatalf("Run = %v, kinds = %v", err, h.kinds())
	}
	if took := time.Since(began); took >= 5*time.Second {
		t.Fatalf("Run took %s: it waited for a notice that had ended", took)
	}
	if n := d.count(alert.DropIncident); n != 1 || len(d.reasons) != 1 {
		t.Fatalf("drops = %v, want one drop by the per-incident limit", d.reasons)
	}
	if ts := h.titles(); len(ts) != 1 || h.countTitle("audit log is full") != 0 {
		t.Fatalf("titles = %v, want the earlier notice only", ts)
	}
}

// A fatal stop for another reason sends no notice about a full audit log.
func TestOtherFatalStopSendsNoAuditFullNotice(t *testing.T) {
	h := newHarness(t, hopts{opt: Options{MaxRestarts: 1}})
	h.script("", fake.Script{Result: execx.StreamResult{ExitCode: 1}})
	err := h.start().wait(t)
	if !errors.Is(err, ErrStreamEnded) || errors.Is(err, ErrAuditFull) {
		t.Fatalf("Run = %v, want ErrStreamEnded", err)
	}
	if ts := h.titles(); len(ts) != 0 {
		t.Fatalf("titles = %v, want no notification", ts)
	}
	if k := h.kinds(); k[len(k)-1] != audit.DaemonError {
		t.Fatalf("kinds = %v", k)
	}
}

// loginHarness is a harness with a global limit of g per minute, the brute
// force rule at one failure and the login rule past its learning period. at is
// the harness clock, for the lines.
func loginHarness(t *testing.T, o hopts, g int) (h *harness, at time.Time) {
	t.Helper()
	o.opt.GlobalPerMinute = g
	h = newHarness(t, o)
	withBaseline(t, h, h.d, nil)
	h.clk.add(2 * learningPeriod)
	return h, h.clk.now()
}

// settled waits until every accepted job has its result handled.
func (h *harness) settled() {
	h.t.Helper()
	waitFor(h.t, "idle", func() bool {
		h.d.mu.Lock()
		defer h.d.mu.Unlock()
		return h.d.inflightTotal == 0 && len(h.d.results) == 0
	})
}

// pass settles, runs one housekeeping pass and settles again.
func (h *harness) pass() {
	h.t.Helper()
	h.settled()
	housekeepOnce(h.t, h)
	h.settled()
}

// runSteps runs the daemon through items (see steps) and stops it.
func (h *harness) runSteps(items ...any) {
	h.t.Helper()
	done := make(chan struct{})
	h.steps(append(items, func() { h.settled(); close(done) })...)
	r := h.start()
	select {
	case <-done:
	case <-time.After(time.Minute):
		h.t.Fatal("the steps did not end")
	}
	if err := r.stop(h.t); err != nil {
		h.t.Fatal(err)
	}
}

// wantTitles checks the sends in order: one word of each title.
func (h *harness) wantTitles(want ...string) {
	h.t.Helper()
	got := h.titles()
	ok := len(got) == len(want)
	for i := 0; ok && i < len(want); i++ {
		ok = strings.HasSuffix(got[i], want[i]) || strings.Contains(got[i], want[i]+" ")
	}
	if !ok {
		h.t.Fatalf("titles = %q, want %q", got, want)
	}
}

// login_anomaly and the other rules have a window of GlobalPerMinute each, and
// neither uses the other's. The worker built from AlertParams takes both and
// the daemon notices within one minute.
func TestLoginAnomalyHasItsOwnWindow(t *testing.T) {
	const g = 2
	for _, loginFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("login first: %v", loginFirst), func(t *testing.T) {
			opt := Options{GlobalPerMinute: g, PerIncidentInterval: 40 * time.Minute}
			h, at := loginHarness(t, hopts{params: opt.AlertParams(32, 0), opt: opt}, g)
			var brute, logins []any
			for i := 1; i <= g+1; i++ {
				brute = append(brute, sshLine(cur(fmt.Sprintf("b%d", i)), at, ipN("203.0.113", i)))
				logins = append(logins, loginLine(cur(fmt.Sprintf("l%d", i)), at, "alice", ipN("198.51.100", i)))
			}
			items := []any{func() {
				h.d.mu.Lock()
				for i := 0; i < maxNotices; i++ {
					h.d.alertEvent(fmt.Sprintf("k%d", i), fmt.Sprintf("notice %d", i), "body")
				}
				h.d.mu.Unlock()
				h.settled()
			}}
			first, second := brute, logins
			if loginFirst {
				first, second = logins, brute
			}
			h.runSteps(append(append(items, first...), second...)...)
			if n := len(h.titles()); n != maxNotices+2*g {
				t.Fatalf("sends = %d (%q), want the notices and %d of each window", n, h.titles(), g)
			}
			for i := 1; i <= g+1; i++ {
				want := 1
				if i > g {
					want = 0
				}
				for _, ip := range []string{ipN("203.0.113", i), ipN("198.51.100", i)} {
					if n := h.countTitle(ip); n != want {
						t.Errorf("sends for %s = %d, want %d: %q", ip, n, want, h.titles())
					}
				}
			}
			for _, in := range h.store.List() {
				held := strings.Contains(in.Title, ipN("203.0.113", g+1)) || strings.Contains(in.Title, ipN("198.51.100", g+1))
				if in.NotifiedAt.IsZero() != held {
					t.Errorf("incident %q notified at %v, held back = %v", in.Title, in.NotifiedAt, held)
				}
			}
		})
	}
}

// What the global limit holds back is sent once its window has room:
// login_anomaly first, then the longest waiting. A new signal does not take
// the free slot ahead of it.
func TestHeldBackIncidentsAreSentInOrder(t *testing.T) {
	const free = 61 * time.Second
	brute1, brute2, brute3 := ipN("203.0.113", 1), ipN("203.0.113", 2), ipN("203.0.113", 3)
	login1, login2, login3 := ipN("198.51.100", 1), ipN("198.51.100", 2), ipN("198.51.100", 3)
	type env struct {
		h   *harness
		add func(d time.Duration) func()
		// kill is one OOM kill of the named process; again reopens or
		// updates its incident.
		kill  func(name string) string
		brute func(ip string) string
		login func(ip string) string
		close func(name string) func()
		pass  func()
	}
	cases := []struct {
		name string
		// logins selects the harness with the login rule.
		logins bool
		fail   []int // the sends that fail, counted from 1
		items  func(e env) []any
		want   []string
	}{
		{name: "login first, then the longest waiting, new signals behind", logins: true, items: func(e env) []any {
			return []any{
				e.brute(brute1), e.login(login1), e.add(10 * time.Second), e.brute(brute2), e.add(10 * time.Second), e.login(login2),
				e.add(free), e.brute(brute3), e.login(login3), e.pass, e.add(free), e.pass,
			}
		}, want: []string{brute1, login1, login2, brute2, login3, brute3}},
		{name: "a reopened incident waits from its reopening", items: func(e env) []any {
			return []any{
				e.kill("alpha"), e.add(10 * time.Second), e.kill("bravo"), e.close("alpha"), e.add(10 * time.Second), e.kill("alpha"),
				e.add(free), e.pass, e.add(free), e.pass,
			}
		}, want: []string{"alpha", "bravo", "alpha"}},
		{name: "a pacing left from a failed send does not delay it", fail: []int{1}, items: func(e env) []any {
			return []any{e.kill("alpha"), e.close("alpha"), e.add(10 * time.Second), e.kill("alpha"), e.add(free), e.pass}
		}, want: []string{"alpha", "alpha"}},
		{name: "a failed send that is due waits since it was first seen", fail: []int{1}, items: func(e env) []any {
			return []any{
				e.kill("alpha"), e.add(9 * time.Minute), e.kill("charlie"), e.add(10 * time.Second), e.kill("bravo"),
				e.add(free), e.pass, e.add(free), e.pass,
			}
		}, want: []string{"alpha", "charlie", "alpha", "bravo"}},
		{name: "a closed incident waits no longer", items: func(e env) []any {
			return []any{e.kill("alpha"), e.kill("bravo"), e.close("bravo"), e.add(free), e.pass, e.kill("charlie")}
		}, want: []string{"alpha", "charlie"}},
		{name: "a sent incident waits no longer", items: func(e env) []any {
			return []any{e.kill("alpha"), e.kill("bravo"), e.add(free), e.pass, e.add(free), e.kill("charlie")}
		}, want: []string{"alpha", "bravo", "charlie"}},
		{name: "a new generation starts its own hour", items: func(e env) []any {
			return []any{e.kill("alpha"), e.kill("bravo"), e.add(2 * time.Hour), e.close("bravo"), e.kill("bravo"), e.pass}
		}, want: []string{"alpha", "bravo"}},
		{name: "login is sent while the other window is full", logins: true, items: func(e env) []any {
			return []any{e.login(login1), e.login(login2), e.add(free), e.brute(brute1), e.pass}
		}, want: []string{login1, brute1, login2}},
		{name: "a given-up incident starts its pacing anew", fail: []int{1, 3}, items: func(e env) []any {
			// 15m is the gap after one failure.
			return []any{
				e.kill("alpha"), e.add(15 * time.Minute), e.kill("bravo"), e.pass, e.add(time.Hour + time.Second), e.pass,
				e.close("alpha"), e.kill("alpha"), e.add(15 * time.Minute), e.pass,
			}
		}, want: []string{"alpha", "bravo", "alpha", "alpha"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var h *harness
			at := t0
			if tc.logins {
				h, at = loginHarness(t, hopts{}, 1)
			} else {
				// No limit per incident in the worker: a reopened incident
				// is sent again at once.
				h = newHarness(t, hopts{params: alert.Params{QueueSize: 16}, opt: Options{GlobalPerMinute: 1}})
			}
			h.notif.fail = func(n int) error {
				if slices.Contains(tc.fail, n) {
					return errTransient
				}
				return nil
			}
			n := 0
			next := func() string { n++; return cur(itoa(int64(n))) }
			e := env{
				h:     h,
				add:   func(d time.Duration) func() { return func() { h.settled(); h.clk.add(d) } },
				kill:  func(name string) string { c := next(); return oomPid(c, at, 100+n, name) },
				brute: func(ip string) string { return sshLine(next(), at, ip) },
				login: func(ip string) string { return loginLine(next(), at, "alice", ip) },
				close: func(name string) func() {
					return func() {
						h.settled()
						h.d.mu.Lock()
						defer h.d.mu.Unlock()
						for _, in := range h.store.List() {
							if strings.Contains(in.Title, name) {
								if _, err := h.store.Close(in.ID); err != nil {
									t.Error(err)
								}
							}
						}
					}
				},
				pass: h.pass,
			}
			h.runSteps(tc.items(e)...)
			h.wantTitles(tc.want...)
		})
	}
}

// An incident the global limit has held back for more than an hour is marked
// as notified without a message when its turn comes, and one record per pass
// says how many; login_anomaly is never given up.
func TestBacklogEndsAfterAnHour(t *testing.T) {
	h, at := loginHarness(t, hopts{}, 1)
	ssh := func(i int) string { return sshLine(cur(fmt.Sprintf("b%d", i)), at, ipN("203.0.113", i)) }
	login := func(i int) string { return loginLine(cur(fmt.Sprintf("l%d", i)), at, "alice", ipN("198.51.100", i)) }
	h.runSteps(ssh(1), ssh(2), ssh(3), ssh(4), login(1), login(2), login(3), func() {
		h.settled()
		// An hour is not yet too old: one of each window is sent.
		h.clk.add(time.Hour)
		h.pass()
		// Just over it, the other rules' incidents are given up.
		h.clk.add(time.Second)
		h.pass()
		h.clk.add(61 * time.Second)
		h.pass()
		h.clk.add(61 * time.Second)
	}, ssh(5))
	// The given-up incidents wait no longer: the last one is sent at once.
	h.wantTitles(ipN("203.0.113", 1), ipN("198.51.100", 1), ipN("198.51.100", 2), ipN("203.0.113", 2), ipN("198.51.100", 3), ipN("203.0.113", 5))
	for _, in := range h.store.List() {
		if in.NotifiedAt.IsZero() {
			t.Errorf("incident %q is still waiting", in.Title)
		}
	}
	var given []string
	for _, r := range h.records() {
		if strings.Contains(r.Summary, "without a message") {
			given = append(given, r.Summary)
		}
	}
	if len(given) != 1 || !strings.HasPrefix(given[0], "2 incident(s) ") {
		t.Fatalf("records of given-up incidents = %q, want one for 2", given)
	}
}

// A held-back incident is audited once: its updates and the retry passes add
// neither a drop to the count nor a record of the incident.
func TestHeldBackIncidentIsAuditedOnce(t *testing.T) {
	h := newHarness(t, hopts{opt: Options{GlobalPerMinute: 1, AuditBudget: 1, NoiseInterval: 10 * time.Second}})
	var records int
	wait := func() {
		h.settled()
		h.clk.add(11 * time.Second)
		h.pass()
	}
	h.runSteps(oomPid(cur("1"), t0, 100, "first"), oomPid(cur("2"), t0, 101, "worker"), oomPid(cur("3"), t0, 102, "worker"), func() {
		wait()
		records = len(h.records())
		wait()
		wait()
	})
	if got := h.records(); len(got) != records+1 || got[len(got)-1].Kind != audit.DaemonStop {
		t.Errorf("records = %d, want %d and the stop: the retries of a held incident wrote %+v", len(got), records, got[records:])
	}
	if n := h.count(audit.NotifyDropped); n != 1 {
		t.Errorf("notify_dropped records = %d, want 1: %v", n, h.kinds())
	}
	// The held incident is over its rule's budget: it gets no record until
	// it has a turn.
	for _, r := range h.records() {
		if strings.Contains(r.Summary, "found without a recorded notification") {
			t.Errorf("a takeover record for an incident that is still held back: %+v", r)
		}
	}
	h.wantTitles("first")
}

// A refused signal (no stored incident) over the global limit is not held
// back: it does not make a later one queue.
func TestRefusedSignalOverTheLimitDoesNotWait(t *testing.T) {
	// While stored incidents wait for a slot, only a refused login takes a free
	// one: any other would let a flood of refused signals starve them.
	for _, c := range []struct {
		name, rule string
		line       func(at time.Time) string
		want       []string
	}{
		{"login", rules.IDLoginAnomaly, func(at time.Time) string { return loginLine(cur("1"), at, "alice", "203.0.113.1") }, []string{"seed", "203.0.113.1"}},
		{"other rule", "seed", func(at time.Time) string { return sshLine(cur("1"), at, "203.0.113.1") }, []string{"seed", "seed"}},
	} {
		t.Run("others wait, "+c.name, func(t *testing.T) {
			h, at := loginHarness(t, hopts{setup: func(h *harness) {
				writeIncidents(t, h, incident.MaxIncidents, result.Critical, t0, c.rule, c.rule)
			}}, 1)
			h.runSteps(h.pass, func() { h.clk.add(61 * time.Second) }, c.line(at), h.pass)
			h.wantTitles(c.want...)
		})
	}
	h := newHarness(t, hopts{opt: Options{GlobalPerMinute: 1}, setup: func(h *harness) {
		writeIncidents(t, h, incident.MaxIncidents, result.Critical, t0)
	}})
	h.runSteps(sshLine(cur("1"), t0, "203.0.113.1"), sshLine(cur("2"), t0, "203.0.113.2"), func() {
		h.settled()
		h.clk.add(61 * time.Second)
		// A closed incident makes room: the next signal is stored.
		h.d.mu.Lock()
		defer h.d.mu.Unlock()
		if _, err := h.store.Close(h.store.List()[0].ID); err != nil {
			t.Error(err)
		}
	}, sshLine(cur("3"), t0, "203.0.113.3"))
	h.wantTitles("203.0.113.1", "203.0.113.3")
}
