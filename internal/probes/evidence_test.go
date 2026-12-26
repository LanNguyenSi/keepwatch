package probes_test

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/LanNguyenSi/keepwatch/internal/probes"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

func evidenceN(n int) []result.Evidence {
	ev := make([]result.Evidence, n)
	for i := range ev {
		ev[i] = result.Evidence{Subject: fmt.Sprintf("s%05d", n-i), Detail: "d"}
	}
	return ev
}

func TestLimitEvidence(t *testing.T) {
	t.Run("a list at the cap is untouched and has no set", func(t *testing.T) {
		ev, hidden, set := probes.LimitEvidence(evidenceN(probes.MaxEvidence))
		if len(ev) != probes.MaxEvidence || hidden != 0 || set != nil {
			t.Fatalf("%d items, %d hidden, set %v", len(ev), hidden, set != nil)
		}
		for _, e := range ev {
			if strings.Contains(e.Subject, "more not shown") {
				t.Fatalf("marker in an uncapped list: %+v", e)
			}
		}
	})
	t.Run("one over the cap is cut and the set covers the whole list", func(t *testing.T) {
		in := evidenceN(probes.MaxEvidence + 1)
		var all []string
		for _, e := range in {
			all = append(all, e.Subject)
		}
		sort.Strings(all)
		ev, hidden, set := probes.LimitEvidence(in)
		if len(ev) != probes.MaxEvidence || hidden != 2 || ev[probes.MaxEvidence-1].Subject != "(2 more not shown)" {
			t.Fatalf("%d items, %d hidden, last %+v", len(ev), hidden, ev[len(ev)-1])
		}
		wantCapped(t, ev, set, probes.MaxEvidence+1)
		member := map[string]bool{}
		for _, k := range set.Keys {
			member[k] = true
		}
		// The two items that were cut are in the set.
		for _, s := range all[probes.MaxEvidence-1:] {
			if !member[result.SubjectKey(s)] {
				t.Fatalf("cut subject %q is not in the set", s)
			}
		}
	})
	t.Run("kept subjects stay listed and the last other items give way", func(t *testing.T) {
		// the list is s00001 to s00150 and the given further subjects, which
		// all sort behind it; the cut shows 99 of them
		for _, c := range []struct {
			name       string
			more, keep []string
			last       []string // the listed subjects from position 96 on
			hidden     int
		}{
			{"one behind the cut", []string{"t1"}, []string{"t1"}, []string{"s00097", "s00098", "t1"}, 52},
			{"two behind the cut", []string{"t2", "t1"}, []string{"t2", "t1"}, []string{"s00097", "t1", "t2"}, 53},
			{"one visible anyway and one behind", []string{"t1"}, []string{"s00001", "t1"}, []string{"s00097", "s00098", "t1"}, 52},
			{"not in the list", nil, []string{"t1"}, []string{"s00097", "s00098", "s00099"}, 51},
		} {
			in := evidenceN(150)
			for _, s := range c.more {
				in = append(in, result.Evidence{Subject: s, Detail: "d"})
			}
			total := len(in)
			ev, hidden, set := probes.LimitEvidence(in, c.keep...)
			var got []string
			for _, e := range ev {
				got = append(got, e.Subject)
			}
			want := append(append([]string{}, c.last...), fmt.Sprintf("(%d more not shown)", c.hidden))
			if len(got) != probes.MaxEvidence || hidden != c.hidden || !sort.StringsAreSorted(got[:len(got)-1]) || got[0] != "s00001" || !eq(got[96:], want) {
				t.Fatalf("%s: %d items, %d hidden, tail %v", c.name, len(got), hidden, got[max(0, len(got)-4):])
			}
			wantCapped(t, ev, set, total)
		}
	})
	t.Run("duplicate subjects count once in the set", func(t *testing.T) {
		in := evidenceN(probes.MaxEvidence + 50)
		in = append(in, in[:20]...)
		ev, _, set := probes.LimitEvidence(in)
		wantCapped(t, ev, set, probes.MaxEvidence+50)
	})
	t.Run("a very long list keeps only the total and the digest", func(t *testing.T) {
		_, _, set := probes.LimitEvidence(evidenceN(result.MaxKeys + 1))
		if set == nil || set.Total != result.MaxKeys+1 || set.Keys != nil || len(set.Digest) != 64 {
			t.Fatalf("%+v", set)
		}
	})
}
