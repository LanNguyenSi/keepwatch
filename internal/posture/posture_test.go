package posture

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/diff"
	"github.com/LanNguyenSi/keepwatch/internal/event"
	"github.com/LanNguyenSi/keepwatch/internal/probes"
	"github.com/LanNguyenSi/keepwatch/internal/result"
	"github.com/LanNguyenSi/keepwatch/internal/state"
)

var t0 = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

func item(raw, shown string) state.Item {
	return state.Item{Key: result.SubjectKey(raw), Subject: shown}
}

func chk(id string, st result.Status, sev result.Severity, items ...state.Item) state.Check {
	return state.Check{ID: id, Kind: "k", Status: st, Severity: sev, Items: append([]state.Item{}, items...)}
}

func st(run time.Time, checks ...state.Check) *state.State {
	return &state.State{SchemaVersion: state.SchemaVersion, RunAt: run, Checks: checks}
}

// seq serves the given load results in order, then repeats the last.
func seq(rs ...state.LoadResult) *Source {
	i := 0
	return &Source{load: func() (state.LoadResult, error) {
		r := rs[i]
		if i < len(rs)-1 {
			i++
		}
		return r, nil
	}}
}

func ok(s *state.State) state.LoadResult { return state.LoadResult{State: s} }

// sigsOf returns the Signals of a poll.
func sigsOf(r Result, err error) ([]event.Signal, error) { return r.Signals, err }

func TestBaselineThenNewFailureAndFixed(t *testing.T) {
	a := st(t0,
		chk("ssh", result.Pass, result.High),
		chk("fw", result.Fail, result.Medium),
	)
	b := st(t0.Add(time.Hour),
		chk("ssh", result.Fail, result.High),
		chk("fw", result.Pass, result.Medium),
	)
	s := seq(ok(a), ok(b))
	now := t0.Add(2 * time.Hour)
	sigs, err := sigsOf(s.Poll(now))
	if err != nil || len(sigs) != 0 {
		t.Fatalf("baseline: %v %v", sigs, err)
	}
	sigs, err = sigsOf(s.Poll(now))
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) != 1 {
		t.Fatalf("want one signal (the fix is no alert), got %+v", sigs)
	}
	g := sigs[0]
	if g.RuleID != RuleID || g.Severity != result.High || !g.Time.Equal(now) {
		t.Errorf("signal %+v", g)
	}
	if g.Fingerprint != event.FingerprintOf(RuleID, "ssh", "new_failure", "") {
		t.Errorf("fingerprint %s", g.Fingerprint)
	}
}

func TestNotifyFalseForEverySignal(t *testing.T) {
	a := st(t0, chk("a", result.Pass, result.High), chk("b", result.Pass, result.Low))
	b := st(t0.Add(time.Hour), chk("a", result.Fail, result.High), chk("b", result.Fail, result.Low), chk("c", result.Fail, result.Medium))
	s := seq(ok(a), ok(b))
	_, _ = sigsOf(s.Poll(t0))
	sigs, _ := sigsOf(s.Poll(t0))
	if len(sigs) != 3 {
		t.Fatalf("got %d signals", len(sigs))
	}
	for _, g := range sigs {
		if g.Notify {
			t.Errorf("Notify true: %+v", g)
		}
	}
}

func TestSameRunAtYieldsNothing(t *testing.T) {
	a := st(t0, chk("a", result.Pass, result.High))
	// Same RunAt, different content: must not be diffed.
	b := st(t0, chk("a", result.Fail, result.High))
	s := seq(ok(a), ok(b))
	_, _ = sigsOf(s.Poll(t0))
	for i := 0; i < 2; i++ {
		if sigs, err := sigsOf(s.Poll(t0)); err != nil || len(sigs) != 0 {
			t.Fatalf("poll %d: %v %v", i, sigs, err)
		}
	}
}

func TestChangeIsReportedOnceThenQuiet(t *testing.T) {
	a := st(t0, chk("a", result.Pass, result.High))
	b := st(t0.Add(time.Hour), chk("a", result.Fail, result.High))
	s := seq(ok(a), ok(b))
	_, _ = sigsOf(s.Poll(t0))
	if sigs, _ := sigsOf(s.Poll(t0)); len(sigs) != 1 {
		t.Fatalf("first: %v", sigs)
	}
	if sigs, _ := sigsOf(s.Poll(t0)); len(sigs) != 0 {
		t.Fatalf("second: %v", sigs)
	}
}

func TestFingerprintUsesRawKeyNotDisplaySubject(t *testing.T) {
	// Two raw subjects that display the same text.
	x, y := "tok-AAA", "tok-BBB"
	shown := "[redacted]"
	a := st(t0, chk("c", result.Fail, result.High, item(x, shown)))
	b := st(t0.Add(time.Hour), chk("c", result.Fail, result.High, item(x, shown), item(y, shown)))
	s := seq(ok(a), ok(b))
	_, _ = sigsOf(s.Poll(t0))
	sigs, _ := sigsOf(s.Poll(t0))
	if len(sigs) != 1 {
		t.Fatalf("got %+v", sigs)
	}
	// Display subject is not unique in the check: the fallback applies.
	want := event.FingerprintOf(RuleID, "c", "subject_new", "subject:"+shown)
	if sigs[0].Fingerprint != want {
		t.Errorf("ambiguous: %s", sigs[0].Fingerprint)
	}

	// Unique display subjects: the raw key is used, and two raw values give
	// two fingerprints even where the display text is what the diff shows.
	a = st(t0, chk("c", result.Fail, result.High))
	b = st(t0.Add(time.Hour), chk("c", result.Fail, result.High, item(x, "one")))
	b2 := st(t0.Add(time.Hour), chk("c", result.Fail, result.High, item(y, "one")))
	fp := func(next *state.State) event.Fingerprint {
		s := seq(ok(a), ok(next))
		_, _ = sigsOf(s.Poll(t0))
		g, _ := sigsOf(s.Poll(t0))
		if len(g) != 1 {
			t.Fatalf("got %+v", g)
		}
		return g[0].Fingerprint
	}
	f1, f2 := fp(b), fp(b2)
	if f1 != event.FingerprintOf(RuleID, "c", "subject_new", "key:"+result.SubjectKey(x)) {
		t.Errorf("raw key fingerprint %s", f1)
	}
	if f1 == f2 {
		t.Error("same display subject, different raw key: fingerprints collide")
	}
	if f1 == event.FingerprintOf(RuleID, "c", "subject_new", "one") || f1 == event.FingerprintOf(RuleID, "c", "subject_new", "subject:one") {
		t.Error("fingerprint built from the display subject")
	}
}

func TestMinSeverity(t *testing.T) {
	a := st(t0, chk("lo", result.Pass, result.Low), chk("hi", result.Pass, result.High))
	b := st(t0.Add(time.Hour), chk("lo", result.Fail, result.Low), chk("hi", result.Fail, result.High))
	mk := func(min result.Severity) int {
		s := seq(ok(a), ok(b))
		s.min = min
		_, _ = sigsOf(s.Poll(t0))
		g, _ := sigsOf(s.Poll(t0))
		return len(g)
	}
	if n := mk(""); n != 2 {
		t.Errorf("empty min: %d", n)
	}
	if n := mk(result.High); n != 1 {
		t.Errorf("high min: %d", n)
	}
}

func TestMissingIsNotAnError(t *testing.T) {
	s := seq(state.LoadResult{Missing: true})
	for i := 0; i < 2; i++ {
		if sigs, err := sigsOf(s.Poll(t0)); err != nil || sigs != nil {
			t.Fatalf("%v %v", sigs, err)
		}
	}
	// The first state after a missing file is the baseline.
	a := st(t0, chk("a", result.Fail, result.High))
	s = seq(state.LoadResult{Missing: true}, ok(a))
	_, _ = sigsOf(s.Poll(t0))
	if sigs, err := sigsOf(s.Poll(t0)); err != nil || len(sigs) != 0 {
		t.Fatalf("%v %v", sigs, err)
	}
}

func TestProblemAndErrorAreReturnedAndBaselineKept(t *testing.T) {
	a := st(t0, chk("a", result.Pass, result.High))
	b := st(t0.Add(time.Hour), chk("a", result.Fail, result.High))
	s := seq(ok(a), state.LoadResult{Problem: "schema version 9"}, ok(b))
	_, _ = sigsOf(s.Poll(t0))
	if sigs, err := sigsOf(s.Poll(t0)); err == nil || sigs != nil {
		t.Fatalf("problem: %v %v", sigs, err)
	}
	if sigs, err := sigsOf(s.Poll(t0)); err != nil || len(sigs) != 1 {
		t.Fatalf("after problem: %v %v", sigs, err)
	}

	boom := errors.New("untrusted dir")
	s = &Source{load: func() (state.LoadResult, error) { return state.LoadResult{}, boom }}
	if _, err := sigsOf(s.Poll(t0)); !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
}

func TestSignalSeverityFollowsChange(t *testing.T) {
	for _, sv := range []result.Severity{result.Low, result.Medium} {
		a := st(t0, chk("a", result.Pass, sv))
		b := st(t0.Add(time.Hour), chk("a", result.Fail, sv))
		s := seq(ok(a), ok(b))
		_, _ = sigsOf(s.Poll(t0))
		g, _ := sigsOf(s.Poll(t0))
		if len(g) != 1 || g[0].Severity != sv {
			t.Errorf("severity %s: %+v", sv, g)
		}
	}
}

func TestSubjectAndSummary(t *testing.T) {
	a := st(t0, chk("c1", result.Pass, result.High), chk("c2", result.Fail, result.High))
	b := st(t0.Add(time.Hour), chk("c1", result.Fail, result.High), chk("c2", result.Fail, result.High, item("x", "shown-x")))
	s := seq(ok(a), ok(b))
	_, _ = sigsOf(s.Poll(t0))
	g, _ := sigsOf(s.Poll(t0))
	if len(g) != 2 {
		t.Fatalf("got %+v", g)
	}
	if g[0].Subject != "c1" || g[0].Summary != "c1: new_failure" {
		t.Errorf("check change: %q %q", g[0].Subject, g[0].Summary)
	}
	if g[1].Subject != "c2 shown-x" || g[1].Summary != "c2: subject_new shown-x" {
		t.Errorf("item change: %q %q", g[1].Subject, g[1].Summary)
	}
}

func TestRawKeyUniqueAcrossCurAndPrev(t *testing.T) {
	// cur lists l, prev lists x, both display "[r]": the change is for l,
	// but the text is shared across the two runs, so the fallback applies.
	a := st(t0, chk("c", result.Fail, result.High, item("raw-x", "[r]")))
	b := st(t0.Add(time.Hour), chk("c", result.Fail, result.High, item("raw-l", "[r]")))
	s := seq(ok(a), ok(b))
	_, _ = sigsOf(s.Poll(t0))
	g, _ := sigsOf(s.Poll(t0))
	if len(g) != 1 {
		t.Fatalf("got %+v", g)
	}
	if g[0].Fingerprint != event.FingerprintOf(RuleID, "c", "subject_new", "subject:[r]") {
		t.Errorf("fingerprint %s", g[0].Fingerprint)
	}
}

func TestRawKeyLookupFindsPrevOnly(t *testing.T) {
	// A subject_gone is not an alert, so use diff directly through uniqueKey.
	a := st(t0, chk("c", result.Fail, result.High, item("raw-x", "only-prev")))
	b := st(t0.Add(time.Hour), chk("c", result.Fail, result.High))
	ch := diffChange("c", "only-prev")
	if got, ok := uniqueKey(ch, a, b); !ok || got != result.SubjectKey("raw-x") {
		t.Errorf("prev-only key %q %v", got, ok)
	}
	if got, ok := uniqueKey(ch, b, a); !ok || got != result.SubjectKey("raw-x") {
		t.Errorf("cur-only key %q %v", got, ok)
	}
	if got, ok := uniqueKey(ch, b, b); ok {
		t.Errorf("none %q %v", got, ok)
	}
}

func TestCappedExceptionChangeUsesFallback(t *testing.T) {
	kx, kl := result.SubjectKey("raw-x"), result.SubjectKey("raw-l")
	keys := []string{kx, kl}
	if keys[0] > keys[1] {
		keys[0], keys[1] = keys[1], keys[0]
	}
	p := state.Check{ID: "c", Kind: "k", Status: result.Fail, Severity: result.High,
		Items: []state.Item{{Key: kx, Subject: "[r]", Excepted: true}, {Key: kl, Subject: "other"}},
		Total: 2, Keys: keys, Digest: "d1"}
	c := state.Check{ID: "c", Kind: "k", Status: result.Fail, Severity: result.High,
		Items: []state.Item{{Key: kl, Subject: "[r]"}},
		Total: 2, Keys: keys, Digest: "d2"}
	s := seq(ok(st(t0, p)), ok(st(t0.Add(time.Hour), c)))
	_, _ = sigsOf(s.Poll(t0))
	g, _ := sigsOf(s.Poll(t0))
	if len(g) == 0 {
		t.Fatal("no signal")
	}
	for _, x := range g {
		if x.Fingerprint == event.FingerprintOf(RuleID, "c", "subject_new", "key:"+kl) {
			t.Errorf("signal carries the key of another item: %+v", x)
		}
	}
	if g[0].Fingerprint != event.FingerprintOf(RuleID, "c", "subject_new", "subject:[r]") {
		t.Errorf("fingerprint %s", g[0].Fingerprint)
	}
}

func TestNewReadsRealStore(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	// min High: the Low failure is filtered, the High one passes.
	s := New(store, result.High)
	if g, err := sigsOf(s.Poll(t0)); err != nil || g != nil {
		t.Fatalf("missing: %v %v", g, err)
	}
	run1 := t0.Truncate(time.Second)
	if err := store.Save(st(run1, chk("lo", result.Pass, result.Low), chk("hi", result.Pass, result.High))); err != nil {
		t.Fatal(err)
	}
	if g, err := sigsOf(s.Poll(t0)); err != nil || len(g) != 0 {
		t.Fatalf("baseline: %v %v", g, err)
	}
	if err := store.Save(st(run1.Add(time.Hour), chk("lo", result.Fail, result.Low), chk("hi", result.Fail, result.High))); err != nil {
		t.Fatal(err)
	}
	g, err := sigsOf(s.Poll(t0))
	if err != nil || len(g) != 1 || g[0].Subject != "hi" || g[0].Notify {
		t.Fatalf("second run: %+v %v", g, err)
	}
}

func TestTransientRaceIsRetriedOnce(t *testing.T) {
	a := st(t0, chk("a", result.Pass, result.High))
	b := st(t0.Add(time.Hour), chk("a", result.Fail, result.High))
	race := state.LoadResult{Problem: "/x/state.json changed while it was being opened"}

	s := seq(ok(a), race, ok(b))
	_, _ = sigsOf(s.Poll(t0))
	if g, err := sigsOf(s.Poll(t0)); err != nil || len(g) != 1 {
		t.Fatalf("one race: %v %v", g, err)
	}

	calls := 0
	s = &Source{load: func() (state.LoadResult, error) { calls++; return race, nil }}
	if _, err := sigsOf(s.Poll(t0)); err == nil {
		t.Fatal("persisting race must be an error")
	}
	if calls != 2 {
		t.Errorf("loads: %d, want 2", calls)
	}
}

func diffChange(check, subject string) diff.Change {
	return diff.Change{Kind: diff.SubjectNew, CheckID: check, Subject: subject}
}

// An exception removed between two runs lists the same item in both; the
// signal still carries the item's raw key, not the display fallback.
func TestExceptionRemovedKeepsRawKey(t *testing.T) {
	kx := result.SubjectKey("raw-x")
	ky := result.SubjectKey("raw-y")
	p := state.Check{ID: "c", Kind: "k", Status: result.Fail, Severity: result.High,
		Items: []state.Item{{Key: kx, Subject: "shown-x", Excepted: true}, {Key: ky, Subject: "shown-y"}}}
	c := state.Check{ID: "c", Kind: "k", Status: result.Fail, Severity: result.High,
		Items: []state.Item{{Key: kx, Subject: "shown-x"}, {Key: ky, Subject: "shown-y"}}}
	s := seq(ok(st(t0, p)), ok(st(t0.Add(time.Hour), c)))
	if _, err := sigsOf(s.Poll(t0)); err != nil {
		t.Fatal(err)
	}
	g, err := sigsOf(s.Poll(t0))
	if err != nil {
		t.Fatal(err)
	}
	want := event.FingerprintOf(RuleID, "c", "subject_new", "key:"+kx)
	for _, x := range g {
		if x.Fingerprint == want {
			return
		}
	}
	t.Errorf("no signal with the raw key %s: %+v", want, g)
}

// The "disappeared" form of the load race is retried like the "changed" one.
func TestDisappearedRaceIsRetried(t *testing.T) {
	gone := state.LoadResult{Problem: "/x/state.json disappeared while it was being opened"}
	s := seq(gone, state.LoadResult{Missing: true})
	if g, err := sigsOf(s.Poll(t0)); err != nil || g != nil {
		t.Fatalf("got %v, %v; want nil, nil after one retry", g, err)
	}
}

// updKind is the probe kind whose pending packages are one incident per check.
const updKind = diff.SecurityUpdatesKind

func TestSecurityUpdatesKindIsTheProbeName(t *testing.T) {
	if _, ok := probes.Lookup(updKind); !ok {
		t.Fatalf("no probe is named %q: the kind constant drifted from the probe", updKind)
	}
}

// upd is a check of the security_updates kind; its items are named n<i> for
// the raw subject r<i>.
func upd(id string, status result.Status, sev result.Severity, items ...state.Item) state.Check {
	return state.Check{ID: id, Kind: updKind, Status: status, Severity: sev, Items: items}
}

func pkgs(from, to int) []state.Item {
	var out []state.Item
	for i := from; i < to; i++ {
		out = append(out, item(fmt.Sprintf("r%d", i), fmt.Sprintf("n%d", i)))
	}
	return out
}

func pendingFP(check string) event.Fingerprint {
	return event.FingerprintOf(RuleID, check, "pending_updates")
}

// polls runs two polls (baseline, then next) and returns the second one.
func polls(t *testing.T, min result.Severity, prev, cur *state.State) []event.Signal {
	t.Helper()
	s := seq(ok(prev), ok(cur))
	s.min = min
	if _, err := sigsOf(s.Poll(t0)); err != nil {
		t.Fatal(err)
	}
	g, err := sigsOf(s.Poll(t0))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestPendingUpdatesAreOneSignalPerCheck(t *testing.T) {
	later := t0.Add(time.Hour)
	// A cut list: the previous run knew 4 packages and listed 2, the current
	// one knows 6 and lists 3, one of them new (subject_new next to hidden_new).
	keysOf := func(n int) []string {
		var ks []string
		for i := 0; i < n; i++ {
			ks = append(ks, result.SubjectKey(fmt.Sprintf("r%d", i)))
		}
		sort.Strings(ks)
		return ks
	}
	cutPrev := state.Check{ID: "u", Kind: updKind, Status: result.Fail, Severity: result.High,
		Items: pkgs(0, 2), Total: 4, Keys: keysOf(4), Digest: "d1"}
	cutCur := state.Check{ID: "u", Kind: updKind, Status: result.Fail, Severity: result.High,
		Items: append(pkgs(0, 2), pkgs(4, 5)...), Total: 6, Keys: keysOf(6), Digest: "d2"}
	// A list too long to compare: set_changed, with 10002 packages.
	hugePrev := state.Check{ID: "u", Kind: updKind, Status: result.Fail, Severity: result.High,
		Items: pkgs(0, 3), Total: result.MaxKeys + 1, Digest: "d1"}
	hugeCur := state.Check{ID: "u", Kind: updKind, Status: result.Fail, Severity: result.High,
		Items: pkgs(0, 3), Total: result.MaxKeys + 2, Digest: "d2"}
	excepted := pkgs(0, 3)
	excepted[1].Excepted = true
	// Items listed in an order that is not the order of the subjects.
	reversed := []state.Item{item("r9", "n9"), item("r1", "n1"), item("r5", "n5")}

	cases := []struct {
		name         string
		prev, cur    state.Check
		wantSummary  string
		wantSeverity result.Severity
	}{
		{"new_failure names the first ten, then one more", upd("u", result.Pass, result.High), upd("u", result.Fail, result.High, pkgs(0, 11)...),
			"u: 11 new packages pending: n0, n1, n2, n3, n4, n5, n6, n7, n8, n9 and 1 more", result.High},
		{"exactly ten have no 'and more'", upd("u", result.Pass, result.High), upd("u", result.Fail, result.High, pkgs(0, 10)...),
			"u: 10 new packages pending: n0, n1, n2, n3, n4, n5, n6, n7, n8, n9", result.High},
		{"one package is singular", upd("u", result.Pass, result.Low), upd("u", result.Fail, result.Low, pkgs(0, 1)...),
			"u: 1 new package pending: n0", result.Low},
		{"subject_new of a failing check", upd("u", result.Fail, result.Medium, pkgs(0, 2)...), upd("u", result.Fail, result.Medium, pkgs(0, 5)...),
			"u: 3 new packages pending: n2, n3, n4", result.Medium},
		{"excepted items are neither counted nor named", upd("u", result.Pass, result.High), upd("u", result.Fail, result.High, excepted...),
			"u: 2 new packages pending: n0, n2", result.High},
		{"a stopped exception is a new package", upd("u", result.Fail, result.High, excepted...), upd("u", result.Fail, result.High, pkgs(0, 3)...),
			"u: 1 new package pending: n1", result.High},
		{"names follow the order of the current run", upd("u", result.Pass, result.High), upd("u", result.Fail, result.High, reversed...),
			"u: 3 new packages pending: n9, n1, n5", result.High},
		{"a failing cut list counts the unlisted ones", upd("u", result.Pass, result.High), state.Check{ID: "u", Kind: updKind, Status: result.Fail, Severity: result.High,
			Items: pkgs(0, 2), Total: 5, Keys: keysOf(5), Digest: "d2"},
			"u: 5 new packages pending: n0, n1 and 3 more", result.High},
		{"one new package among eleven pending", upd("u", result.Fail, result.High, pkgs(0, 11)...), upd("u", result.Fail, result.High, pkgs(0, 12)...),
			"u: 1 new package pending: n11", result.High},
		{"more than ten new packages: ten names, then the rest", upd("u", result.Fail, result.High, pkgs(0, 1)...), upd("u", result.Fail, result.High, pkgs(0, 13)...),
			"u: 12 new packages pending: n1, n10, n11, n12, n2, n3, n4, n5, n6, n7 and 2 more", result.High},
		{"only unlisted new packages have no names", cutPrev, state.Check{ID: "u", Kind: updKind, Status: result.Fail, Severity: result.High,
			Items: pkgs(0, 2), Total: 6, Keys: keysOf(6), Digest: "d2"},
			"u: 2 new packages pending", result.High},
		{"subject_new next to hidden_new", cutPrev, cutCur,
			"u: 2 new packages pending: n4 and 1 more", result.High},
		{"set_changed gives the totals and no names", hugePrev, hugeCur,
			"u: pending packages changed: 10001 before, 10002 now", result.High},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := polls(t, "", st(t0, c.prev), st(later, c.cur))
			if len(g) != 1 {
				t.Fatalf("want one signal, got %+v", g)
			}
			x := g[0]
			if x.Fingerprint != pendingFP("u") || x.Subject != "u" || x.Summary != c.wantSummary || x.Severity != c.wantSeverity || x.Notify || x.RuleID != RuleID {
				t.Errorf("got %+v", x)
			}
		})
	}

	t.Run("a check that is new and failing", func(t *testing.T) {
		g := polls(t, "", st(t0, chk("other", result.Pass, result.Low)), st(later, chk("other", result.Pass, result.Low), upd("u", result.Fail, result.High, pkgs(0, 2)...)))
		if len(g) != 1 || g[0].Fingerprint != pendingFP("u") || g[0].Summary != "u: 2 new packages pending: n0, n1" {
			t.Fatalf("got %+v", g)
		}
	})

	t.Run("the fingerprint ignores the packages and the kind of change", func(t *testing.T) {
		first := polls(t, "", st(t0, upd("u", result.Pass, result.High)), st(later, upd("u", result.Fail, result.High, pkgs(0, 2)...)))
		second := polls(t, "", st(later, upd("u", result.Fail, result.High, pkgs(0, 2)...)), st(later.Add(time.Hour), upd("u", result.Fail, result.High, pkgs(3, 9)...)))
		if len(first) != 1 || len(second) != 1 {
			t.Fatalf("got %+v and %+v", first, second)
		}
		if first[0].Fingerprint != second[0].Fingerprint {
			t.Errorf("new_failure and a later subject_new differ: %s %s", first[0].Fingerprint, second[0].Fingerprint)
		}
		if second[0].Summary != "u: 6 new packages pending: n3, n4, n5, n6, n7, n8" {
			t.Errorf("summary %q", second[0].Summary)
		}
	})

	t.Run("two checks are two incidents, in the order of the first change of each", func(t *testing.T) {
		g := polls(t, "",
			st(t0, upd("u1", result.Pass, result.High), upd("u2", result.Pass, result.High)),
			st(later, upd("u1", result.Fail, result.High, pkgs(0, 1)...), upd("u2", result.Fail, result.High, pkgs(0, 1)...)))
		if len(g) != 2 || g[0].Fingerprint != pendingFP("u1") || g[1].Fingerprint != pendingFP("u2") {
			t.Fatalf("got %+v", g)
		}
	})

	for _, c := range []struct {
		name      string
		prev, cur state.Check
	}{
		{"packages only disappear", upd("u", result.Fail, result.High, pkgs(0, 3)...), upd("u", result.Fail, result.High, pkgs(0, 1)...)},
		{"pass to warn", upd("u", result.Pass, result.High), upd("u", result.Warn, result.High)},
	} {
		t.Run("no signal: "+c.name, func(t *testing.T) {
			if g := polls(t, "", st(t0, c.prev), st(later, c.cur)); len(g) != 0 {
				t.Errorf("got %+v", g)
			}
		})
	}

	t.Run("the minimum severity filters before the grouping", func(t *testing.T) {
		prev := st(t0, upd("u", result.Fail, result.Medium, pkgs(0, 1)...))
		cur := st(later, upd("u", result.Fail, result.Medium, pkgs(0, 3)...))
		if g := polls(t, result.High, prev, cur); len(g) != 0 {
			t.Errorf("below the minimum: %+v", g)
		}
		if g := polls(t, result.Medium, prev, cur); len(g) != 1 {
			t.Errorf("at the minimum: %+v", g)
		}
	})
}

// Changes of the check itself, and every other kind of check, keep one signal
// per change with the fingerprint, subject and summary they always had; a
// pending-updates signal stands where its first change stands.
func TestPendingUpdatesLeaveOtherSignalsAlone(t *testing.T) {
	later := t0.Add(time.Hour)
	t.Run("to error and from error", func(t *testing.T) {
		g := polls(t, "", st(t0, upd("u", result.Pass, result.High)), st(later, upd("u", result.Error, result.High)))
		if len(g) != 1 || g[0].Summary != "u: status_change" || g[0].Fingerprint != event.FingerprintOf(RuleID, "u", "status_change", "") {
			t.Fatalf("to error: %+v", g)
		}
		g = polls(t, "", st(t0, upd("u", result.Error, result.High)), st(later, upd("u", result.Fail, result.High, pkgs(0, 2)...)))
		if len(g) != 1 || g[0].Fingerprint != pendingFP("u") {
			t.Fatalf("from error to fail is pending packages: %+v", g)
		}
	})
	t.Run("a new check in error", func(t *testing.T) {
		g := polls(t, "", st(t0, chk("o", result.Pass, result.Low)), st(later, chk("o", result.Pass, result.Low), upd("u", result.Error, result.High)))
		if len(g) != 1 || g[0].Summary != "u: check_added" || g[0].Fingerprint != event.FingerprintOf(RuleID, "u", "check_added", "") {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("severity_change stays, and the grouped signal keeps its place", func(t *testing.T) {
		prev := st(t0, chk("a", result.Pass, result.High), upd("u", result.Fail, result.Medium, pkgs(0, 1)...), chk("z", result.Pass, result.High))
		cur := st(later, chk("a", result.Fail, result.High), upd("u", result.Fail, result.High, pkgs(0, 3)...), chk("z", result.Fail, result.High))
		g := polls(t, "", prev, cur)
		if len(g) != 4 {
			t.Fatalf("got %+v", g)
		}
		want := []struct {
			fp      event.Fingerprint
			summary string
		}{
			{event.FingerprintOf(RuleID, "a", "new_failure", ""), "a: new_failure"},
			{event.FingerprintOf(RuleID, "u", "severity_change", ""), "u: severity_change"},
			{pendingFP("u"), "u: 2 new packages pending: n1, n2"},
			{event.FingerprintOf(RuleID, "z", "new_failure", ""), "z: new_failure"},
		}
		for i, w := range want {
			if g[i].Fingerprint != w.fp || g[i].Summary != w.summary {
				t.Errorf("signal %d: %+v, want %s", i, g[i], w.summary)
			}
		}
	})
	t.Run("another kind keeps one signal per package", func(t *testing.T) {
		other := func(items ...state.Item) state.Check {
			c := chk("o", result.Fail, result.High, items...)
			c.Kind = "authorized_keys"
			return c
		}
		g := polls(t, "", st(t0, other(pkgs(0, 1)...)), st(later, other(pkgs(0, 3)...)))
		if len(g) != 2 || g[0].Summary != "o: subject_new n1" || g[1].Summary != "o: subject_new n2" {
			t.Fatalf("got %+v", g)
		}
	})
}

// The run a poll hands out tells which problems of earlier Signals are gone:
// the Signals come from one source (run0 to run1), the run asked is the next
// run of that source or, for a restarted daemon, the baseline of a new one.
func TestRunGoneClosesWhatTheRunProves(t *testing.T) {
	ex := func(it state.Item) state.Item { it.Excepted = true; return it }
	x, y := item("raw-x", "x"), item("raw-y", "y")
	w := item("raw-w", "w")
	// warned records items as the warn items of c.
	warned := func(c state.Check, items ...state.Item) state.Check {
		c.Warnings = &state.ItemList{Items: append([]state.Item{}, items...)}
		return c
	}
	tokA, tokB := item("tok-A", "[r]"), item("tok-B", "[r]")
	run0 := st(t0,
		warned(chk("c", result.Fail, result.High, x)),
		chk("d", result.Pass, result.High),
		upd("u", result.Pass, result.High),
		chk("a", result.Fail, result.High, tokA),
	)
	run1 := st(t0.Add(time.Hour),
		warned(chk("c", result.Fail, result.High, x, y), w),
		chk("d", result.Fail, result.High, x),
		upd("u", result.Fail, result.High, pkgs(0, 2)...),
		chk("a", result.Fail, result.High, tokA, tokB),
	)
	src := seq(ok(run0), ok(run1))
	_, _ = src.Poll(t0)
	first, err := src.Poll(t0)
	if err != nil {
		t.Fatal(err)
	}
	scopes := map[string]event.Scope{}
	for _, g := range first.Signals {
		switch g.Fingerprint {
		case event.FingerprintOf(RuleID, "c", "subject_new", "key:"+y.Key):
			scopes["item"] = g.Scope
		case event.FingerprintOf(RuleID, "c", "subject_new", "key:"+w.Key):
			scopes["warn item"] = g.Scope
		case event.FingerprintOf(RuleID, "d", "new_failure", ""):
			scopes["check"] = g.Scope
		case pendingFP("u"):
			scopes["pending"] = g.Scope
		case event.FingerprintOf(RuleID, "a", "subject_new", "subject:[r]"):
			scopes["fallback"] = g.Scope
		}
	}
	if len(scopes) != 5 {
		t.Fatalf("signals %+v", first.Signals)
	}
	sortedKeys := func(items ...state.Item) []string {
		var k []string
		for _, it := range items {
			k = append(k, it.Key)
		}
		sort.Strings(k)
		return k
	}
	// cut is c with a list cut to x, its complete key set holding keys.
	cut := func(keys ...string) state.Check {
		c := chk("c", result.Fail, result.High, x)
		c.Total, c.Keys, c.Digest = len(keys), keys, "digest"
		return c
	}
	tooLong := chk("c", result.Fail, result.High, x)
	tooLong.Total, tooLong.Digest = result.MaxKeys+1, "digest"
	warnTooLong := warned(chk("c", result.Fail, result.High, x))
	warnTooLong.Warnings.Total, warnTooLong.Warnings.Digest = result.MaxKeys+1, "digest"
	later := t0.Add(2 * time.Hour)
	for _, tc := range []struct {
		name     string
		scope    string
		check    *state.Check // the check of the scope in the next run; nil: missing
		baseline bool         // asked of a new source whose first poll is the run
		want     string       // the reason, empty when nothing is gone
	}{
		{name: "item: the check passes", scope: "item", check: ptr(chk("c", result.Pass, result.High)), want: GonePass},
		{name: "item: gone from a complete list", scope: "item", check: ptr(chk("c", result.Fail, result.High, x)), want: GoneItem},
		{name: "item: still failing", scope: "item", check: ptr(chk("c", result.Fail, result.High, x, y))},
		{name: "item: excepted counts as present", scope: "item", check: ptr(chk("c", result.Fail, result.High, x, ex(y)))},
		{name: "item: gone while the check warns", scope: "item", check: ptr(chk("c", result.Warn, result.High, x)), want: GoneItem},
		{name: "item: hidden by a cut list", scope: "item", check: ptr(cut(sortedKeys(x, y)...))},
		{name: "item: gone from a cut list with its key set", scope: "item", check: ptr(cut(sortedKeys(x)...)), want: GoneItem},
		{name: "item: list too long for its keys", scope: "item", check: &tooLong},
		{name: "item: the check is in error", scope: "item", check: ptr(chk("c", result.Error, result.High))},
		{name: "item: the check is skipped", scope: "item", check: ptr(chk("c", result.Skipped, result.High))},
		{name: "item: the check is excepted", scope: "item", check: ptr(chk("c", result.Excepted, result.High))},
		{name: "item: the check is missing", scope: "item"},
		{name: "warn item: still a warning of the failing check", scope: "warn item", check: ptr(warned(chk("c", result.Fail, result.High, x), w))},
		{name: "warn item: gone", scope: "warn item", check: ptr(warned(chk("c", result.Fail, result.High, x))), want: GoneItem},
		{name: "warn item: the check warns and lists it", scope: "warn item", check: ptr(chk("c", result.Warn, result.High, w))},
		{name: "warn item: warn list too long for its keys", scope: "warn item", check: &warnTooLong},
		{name: "item: failing list too long next to a recorded warn list", scope: "item", check: ptr(warned(tooLong, w))},
		{name: "item: kept while the warn list does not hold it", scope: "item", check: ptr(warned(chk("c", result.Fail, result.High, x, y), w))},
		{name: "check: passes", scope: "check", check: ptr(chk("d", result.Pass, result.High)), want: GonePass},
		{name: "check: still fails without its item", scope: "check", check: ptr(chk("d", result.Fail, result.High))},
		{name: "check: warns", scope: "check", check: ptr(chk("d", result.Warn, result.High))},
		{name: "check: error", scope: "check", check: ptr(chk("d", result.Error, result.High))},
		{name: "check: missing", scope: "check"},
		{name: "pending: packages left", scope: "pending", check: ptr(upd("u", result.Fail, result.High, pkgs(1, 2)...))},
		{name: "pending: none left", scope: "pending", check: ptr(upd("u", result.Pass, result.High)), want: GonePass},
		{name: "fallback: its item is gone", scope: "fallback", check: ptr(chk("a", result.Fail, result.High, tokA))},
		{name: "fallback: the check passes", scope: "fallback", check: ptr(chk("a", result.Pass, result.High)), want: GonePass},
		{name: "baseline: the check passes", scope: "item", check: ptr(chk("c", result.Pass, result.High)), baseline: true, want: GonePass},
		{name: "baseline: the item is gone", scope: "item", check: ptr(chk("c", result.Fail, result.High, x)), baseline: true, want: GoneItem},
		{name: "baseline: still failing", scope: "item", check: ptr(chk("c", result.Fail, result.High, x, y)), baseline: true},
		{name: "old incident without a scope", scope: "none", check: ptr(chk("c", result.Pass, result.High))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var checks []state.Check
			if tc.check != nil {
				checks = append(checks, *tc.check)
			}
			next := st(later, checks...)
			s := seq(ok(run0), ok(run1), ok(next))
			if tc.baseline {
				s = seq(ok(next))
			} else {
				_, _ = s.Poll(t0)
				_, _ = s.Poll(t0)
			}
			res, err := s.Poll(t0)
			if err != nil || res.Run == nil {
				t.Fatalf("no run: %+v %v", res, err)
			}
			if tc.baseline && res.Signals != nil {
				t.Errorf("baseline signals %+v", res.Signals)
			}
			// Asked twice of the same run: the second answer comes from
			// what the first one worked out for the check and must agree.
			for i := 0; i < 2; i++ {
				got, gone := res.Run.Gone(scopes[tc.scope])
				if got != tc.want || gone != (tc.want != "") {
					t.Errorf("Gone (call %d) = %q %v, want %q", i+1, got, gone, tc.want)
				}
			}
			// The run is handed out once.
			if again, err := s.Poll(t0); err != nil || again.Run != nil {
				t.Errorf("second poll of the same run: %+v %v", again, err)
			}
		})
	}
}

func ptr(c state.Check) *state.Check { return &c }
