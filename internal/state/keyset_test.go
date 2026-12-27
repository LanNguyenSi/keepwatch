package state

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/LanNguyenSi/keepwatch/internal/catalog"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// roundTrip marshals st and parses it back, as a Save and a Load would.
func roundTrip(t *testing.T, st *State) (*State, error) {
	t.Helper()
	b, err := Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	return parse(b)
}

func writeStateFile(t *testing.T, s *Store, dir, content string) {
	t.Helper()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Path(), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func cappedState(total int) *State {
	return FromResults([]result.Result{capped(total)}, t0, nil)
}

func TestACappedCheckSurvivesSaveAndLoad(t *testing.T) {
	for _, total := range []int{100, 106, 5000, result.MaxKeys, result.MaxKeys + 1, result.MaxKeys + 500} {
		st := cappedState(total)
		got, err := roundTrip(t, st)
		if err != nil {
			t.Fatalf("total %d: %v", total, err)
		}
		a, b := st.Checks[0], got.Checks[0]
		// The state keeps exactly the set the probe built, whatever its size.
		if probeSet := capped(total).Set; a.Total != probeSet.Total || a.Digest != probeSet.Digest || !slices.Equal(a.Keys, probeSet.Keys) {
			t.Errorf("total %d: the state's set differs from the probe's", total)
		}
		if a.Total != b.Total || a.Digest != b.Digest || !slices.Equal(a.Keys, b.Keys) || len(a.Items) != len(b.Items) {
			t.Errorf("total %d: the check changed in the round trip", total)
		}
		if (total <= result.MaxKeys) != (len(b.Keys) == total) || (total > result.MaxKeys && b.Keys != nil) {
			t.Errorf("total %d: %d keys kept", total, len(b.Keys))
		}
	}
}

func TestKeySetValidation(t *testing.T) {
	valid := func() *State { return cappedState(130) }
	digestOnly := func() *State { return cappedState(result.MaxKeys + 3) }
	swap := func(keys []string, i, j int) { keys[i], keys[j] = keys[j], keys[i] }
	cases := []struct {
		name string
		base func() *State
		mut  func(c *Check)
		ok   bool
	}{
		{"valid, keys listed", valid, func(c *Check) {}, true},
		{"valid, digest only", digestOnly, func(c *Check) {}, true},
		{"total zero with keys", valid, func(c *Check) { c.Total = 0 }, false},
		{"negative total", valid, func(c *Check) { c.Total = -1 }, false},
		{"total absurd", digestOnly, func(c *Check) { c.Total = maxTotal + 1 }, false},
		{"fewer keys than the total", valid, func(c *Check) { c.Keys = c.Keys[:len(c.Keys)-1] }, false},
		{"fewer keys than the total, with the digest of those keys", valid, func(c *Check) {
			listed := map[string]bool{}
			for _, it := range c.Items {
				listed[it.Key] = true
			}
			for i, k := range c.Keys { // drop a key that no listed item uses
				if !listed[k] {
					c.Keys = append(c.Keys[:i:i], c.Keys[i+1:]...)
					break
				}
			}
			c.Digest = result.DigestOfKeys(c.Keys)
		}, false},
		{"more keys than the total", valid, func(c *Check) { c.Total-- }, false},
		{"no keys though the total is small", valid, func(c *Check) { c.Keys = nil }, false},
		{"keys not sorted", valid, func(c *Check) { swap(c.Keys, 3, 4) }, false},
		{"duplicate key", valid, func(c *Check) { c.Keys[5] = c.Keys[4] }, false},
		{"duplicate key with a matching digest", valid, func(c *Check) {
			c.Keys[5] = c.Keys[4]
			c.Digest = result.DigestOfKeys(c.Keys)
		}, false},
		{"upper-case key", valid, func(c *Check) { c.Keys[5] = strings.ToUpper(c.Keys[5]) }, false},
		{"short key", valid, func(c *Check) { c.Keys[5] = c.Keys[5][:63] }, false},
		{"digest missing", valid, func(c *Check) { c.Digest = "" }, false},
		{"digest not hex", valid, func(c *Check) { c.Digest = strings.Repeat("z", 64) }, false},
		{"digest of other keys", valid, func(c *Check) { c.Digest = result.SubjectKey("other") }, false},
		{"item missing from the set", valid, func(c *Check) { c.Items[0].Key = result.SubjectKey("not in the set") }, false},
		{"keys listed above the maximum", digestOnly, func(c *Check) { c.Keys = []string{result.SubjectKey("a")} }, false},
		{"digest only with a bad digest", digestOnly, func(c *Check) { c.Digest = "x" }, false},
		{"keys without total and digest", func() *State {
			st := valid()
			st.Checks[0].Total, st.Checks[0].Digest = 0, ""
			return st
		}, func(c *Check) {}, false},
		{"digest without total", func() *State {
			st := valid()
			st.Checks[0].Total, st.Checks[0].Keys = 0, nil
			return st
		}, func(c *Check) {}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := c.base()
			st.Checks[0].Keys = slices.Clone(st.Checks[0].Keys)
			c.mut(&st.Checks[0])
			_, err := roundTrip(t, st)
			if (err == nil) != c.ok {
				t.Fatalf("parse error = %v, want ok=%v", err, c.ok)
			}
			if err != nil {
				if _, isProblem := err.(*problem); !isProblem {
					t.Errorf("error is %T, want a problem (a baseline with a warning)", err)
				}
			}
		})
	}
}

// The boundary is exact: MaxKeys keys are listed, one more is not.
func TestKeySetBoundary(t *testing.T) {
	at, over := cappedState(result.MaxKeys), cappedState(result.MaxKeys+1)
	if len(at.Checks[0].Keys) != result.MaxKeys || over.Checks[0].Keys != nil {
		t.Fatalf("keys at the boundary: %d, above: %v", len(at.Checks[0].Keys), over.Checks[0].Keys != nil)
	}
	over.Checks[0].Keys = at.Checks[0].Keys
	if _, err := roundTrip(t, over); err == nil {
		t.Error("a check with more than MaxKeys members and listed keys was accepted")
	}
}

// Files of the older schemas are not read: a baseline with a warning, never a
// comparison that guesses.
func TestOlderSchemasAreABaselineWithAWarning(t *testing.T) {
	v2 := `{"schema_version": 2, "run_at": "2026-11-10T12:00:00Z", "checks": [{"id": "a.b", "kind": "k", "status": "fail", "severity": "low",
 "items": [{"key": "` + result.SubjectKey("a") + `", "subject": "a", "exact": true}], "hidden": 5, "cutoff": "a"}]}`
	v1 := `{"schema_version": 1, "run_at": "2026-11-10T12:00:00Z", "checks": [{"id": "a.b", "kind": "k", "status": "pass", "severity": "low", "items": []}]}`
	for name, doc := range map[string]string{"v1": v1, "v2": v2} {
		s, dir := newStore(t)
		writeStateFile(t, s, dir, doc)
		lr, err := s.Load()
		if err != nil || lr.State != nil || lr.Missing || !strings.Contains(lr.Problem, "this keepwatch reads version 4 only") {
			t.Errorf("%s: Load = %+v, %v", name, lr, err)
		}
	}
}

// MaxFileSize must hold the largest state keepwatch can write: every check of
// the base catalog capped and full, with the longest display subjects, and the
// warn list of the authorized_keys check as full as its failing list. That is
// filled up to 31 full lists, nine checks more than the catalog holds, so that
// a new check does not need a new limit.
func TestMaxFileSizeHoldsTheWorstCaseState(t *testing.T) {
	cat, err := catalog.Base()
	if err != nil {
		t.Fatal(err)
	}
	longSubject := strings.Repeat("<", displayRunes) // json escapes each as <: 6 bytes
	// These kinds list a bounded number of items, far below result.MaxKeys:
	// file_age one per glob (at most 50 globs are accepted) and docker_health one
	// per examined container (at most 500 are examined). Every other kind is
	// taken to be able to list result.MaxKeys. TestListBoundsMatchTheStateSizeTest
	// in internal/probes fails when one of the two bounds is not what is counted here.
	bounded := map[string]int{"file_age": 50, "docker_health": 500}
	st := &State{SchemaVersion: SchemaVersion, RunAt: t0}
	type entry struct{ ID, Kind string }
	var entries []entry
	for _, e := range cat.Entries() {
		entries = append(entries, entry{e.ID, e.Kind})
	}
	for i := 0; len(entries) < 30; i++ { // and one warn list
		entries = append(entries, entry{fmt.Sprintf("future.check_%d", i), "future"})
	}
	warnLists := 0
	for _, e := range entries {
		c := Check{ID: e.ID, Kind: e.Kind, Status: result.Fail, Severity: result.High, Items: []Item{}}
		keys := result.MaxKeys
		if n, ok := bounded[e.Kind]; ok {
			keys = n
		}
		all := make([]result.Evidence, keys)
		for i := range all {
			all[i] = result.Evidence{Subject: fmt.Sprintf("%s/%d", e.ID, i)}
		}
		set := result.NewEvidenceSet(all)
		c.Total, c.Keys, c.Digest = set.Total, set.Keys, set.Digest
		for i := 0; i < min(displayItems, keys); i++ {
			c.Items = append(c.Items, Item{Key: set.Keys[i], Subject: longSubject, Excepted: true})
		}
		if e.Kind == "authorized_keys" {
			c.Warnings = &ItemList{Items: c.Items, Total: c.Total, Keys: c.Keys, Digest: c.Digest}
			warnLists++
		}
		st.Checks = append(st.Checks, c)
	}
	if warnLists != 1 {
		t.Fatalf("%d checks with a warn list, the worst case counts one", warnLists)
	}
	b, err := Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("worst case: %d checks and %d warn list, %d bytes (limit %d)", len(st.Checks), warnLists, len(b), MaxFileSize)
	if len(b) >= MaxFileSize {
		t.Fatalf("%d bytes do not fit in MaxFileSize %d", len(b), MaxFileSize)
	}
	// The comment on MaxFileSize says a key costs 72 bytes in the file.
	size := func(n int) int {
		set := cappedState(n).Checks[0]
		b, _ := Marshal(&State{SchemaVersion: SchemaVersion, RunAt: t0, Checks: []Check{set}})
		return len(b)
	}
	if per := (size(1100) - size(1000)) / 100; per != 72 {
		t.Errorf("a key costs %d bytes in the file, the MaxFileSize comment says 72", per)
	}
	if _, err := parse(b); err != nil {
		t.Fatalf("the worst case state does not load: %v", err)
	}
}
