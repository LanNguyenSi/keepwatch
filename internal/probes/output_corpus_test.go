package probes_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/LanNguyenSi/keepwatch/internal/diff"
	"github.com/LanNguyenSi/keepwatch/internal/history"
	"github.com/LanNguyenSi/keepwatch/internal/probes"
	"github.com/LanNguyenSi/keepwatch/internal/redact"
	"github.com/LanNguyenSi/keepwatch/internal/render"
	"github.com/LanNguyenSi/keepwatch/internal/result"
	"github.com/LanNguyenSi/keepwatch/internal/state"
)

// The probes put the text of the host into subjects, summaries, causes and
// details exactly as they got it. The only change made to it is the one of
// redact.Redactor.Clean at the point where it leaves the program (report,
// notices, weekly report) or is stored (state, history): redact, then escape,
// then cut. These tests follow the text to those outputs.

// secretKind is one shape of secret the built-in patterns know.
type secretKind struct {
	name string
	// text is the secret with what the pattern needs around it.
	text string
	// probe is the part that must not be in any output (8 characters of it,
	// so no prefix of 8 or more characters of the secret can be).
	probe string
	// ws: the text holds white space
	ws bool
}

func secretKinds() []secretKind {
	return []secretKind{
		{"github token", "ghp_" + strings.Repeat("Z", 36), "ghp_ZZZZ", false},
		{"aws key id", "AKIA" + strings.Repeat("Q", 16), "AKIAQQQQ", false},
		{"bearer token", "bearer " + strings.Repeat("B", 20), "BBBBBBBB", true},
		{"password flag", "--password hunter2flag", "hunter2f", true},
		{"pass assignment", "pass=hunter2pass", "hunter2p", false},
		{"url user info", "", "hunter2u", false}, // text depends on the place
		{"operator pattern", "INT-1234567890", "INT-1234", false},
	}
}

// what stands in front of the secret, directly: nothing, white space, a
// punctuation mark, control characters, a character that makes the secret
// part of a longer word, and a terminal color sequence.
var corpusSeparators = []string{"", " ", "-", "\t", "\n", "\x01", "\x1b", "?", ",", "a", "\x1b[31m"}

// foundAfter says whether the built-in patterns find a secret of kind k right
// behind sep. Most separators end a word; the ones that glue the secret to the
// text before it hide only the shapes whose pattern needs a word boundary:
// the long, specific token prefixes and the scheme of a URL do not, and every
// built-in shape is found behind a terminal CSI (color) sequence. The rest is
// a stated limit (docs/okf/limit-known-limits.md).
func foundAfter(k secretKind, sep string) bool {
	switch sep {
	case "a":
		return k.name == "github token" || k.name == "url user info"
	case "\x1b[31m":
		return k.name != "operator pattern" // a pattern of the operator has its own boundary
	}
	return true
}

func hasCtl(s string) bool { return strings.ContainsAny(s, "\x00\x01\x1b\t\n") }
func hasWS(s string) bool  { return strings.ContainsAny(s, " \t\n") }

// fragFor builds the text a role gets: padding, a dot, the separator and the
// secret. ok is false when the role cannot hold that combination.
func fragFor(r corpusRole, k secretKind, sep string, pad int) (string, bool) {
	text := k.text
	if k.name == "url user info" {
		switch r.url {
		case "full":
			text = "https://user:hunter2urls@host.example"
		case "host":
			// the place supplies the scheme: the user info runs from there to
			// the "@". A comma, a space or a tab in front of it is covered (the
			// user info must then have the form user:password); a newline or a
			// "?" ends the URL for the pattern whatever the probe does
			if strings.Contains(sep, "\n") || sep == "?" {
				return "", false
			}
			text = "user:hunter2urls@host.example"
		default:
			return "", false
		}
	}
	if !foundAfter(k, sep) {
		return "", false
	}
	if (r.noCtl && hasCtl(sep)) || (r.noWS && (hasWS(sep) || hasWS(text))) || (r.noNL && strings.Contains(sep+text, "\n")) {
		return "", false
	}
	return strings.Repeat("a", padFor(r, pad)) + "." + sep + text, true
}

// padFor is the padding a role is given for the padding pad: a role that reads
// its place with a small limit gets at most that many characters. What a case
// covers is counted at this padding, not at the one that was asked for.
func padFor(r corpusRole, pad int) int {
	if r.maxPad > 0 && pad > r.maxPad {
		return r.maxPad
	}
	return pad
}

// outputsOf puts one outcome through every place text leaves the program.
func outputsOf(t *testing.T, role corpusRole, o probes.Outcome, red *redact.Redactor) map[string][]byte {
	t.Helper()
	now := time.Unix(1700000000, 0)
	res := result.Result{CheckID: "c.x", Kind: role.kind, Status: o.Status, Severity: result.High, Summary: o.Summary, Evidence: o.Evidence, Set: o.Set}
	other := result.Result{CheckID: "c.x", Kind: role.kind, Status: result.Fail, Severity: result.High, Summary: "other", Evidence: []result.Evidence{{Subject: "other", Detail: "other"}}}
	cur := state.FromResults([]result.Result{res}, now, red.Clean)
	prev := state.FromResults([]result.Result{other}, now.Add(-time.Hour), red.Clean)
	rep := diff.Compute(prev, cur)
	out := map[string][]byte{}

	baseline := render.Input{GeneratedAt: now, Host: "host", FailOn: result.Medium, State: render.StateInfo{Used: true, Baseline: true, Reason: "first run"}, Results: []result.Result{res}}
	changed := render.Input{GeneratedAt: now, Host: "host", FailOn: result.Medium, State: render.StateInfo{Used: true, PrevRunAt: now.Add(-time.Hour)}, Results: []result.Result{res}, Diff: rep}
	for name, in := range map[string]render.Input{"baseline": baseline, "changed": changed} {
		for _, f := range []render.Format{render.Text, render.JSON, render.Markdown} {
			var b bytes.Buffer
			if err := render.Render(&b, f, in, red); err != nil {
				t.Fatal(err)
			}
			out[name+" "+string(f)] = b.Bytes()
		}
		if n, ok := render.BuildNotice(in, nil, red); ok {
			out[name+" notice"] = []byte(n.Title + "\n" + n.Body)
		}
	}
	run := history.FromReport(now, rep, red.Clean)
	runs := []history.Run{run}
	for _, md := range []bool{true, false} {
		n := render.BuildDigest(render.DigestInput{GeneratedAt: now, Host: "host", Days: 7, State: cur, Runs: runs}, md, red)
		out[fmt.Sprintf("digest markdown=%v", md)] = []byte(n.Title + "\n" + n.Body)
	}
	b, err := state.Marshal(cur)
	if err != nil {
		t.Fatal(err)
	}
	out["state"] = b
	hb, err := json.Marshal(runs)
	if err != nil {
		t.Fatal(err)
	}
	out["history"] = hb
	return out
}

// corpusCase is one text a role is given: a kind of secret (an index into
// secretKinds) behind a separator, after pad characters.
type corpusCase struct {
	kind int
	sep  string
	pad  int
}

// corpusKey names a case that ran: the role (an index into corpusRoles) and
// the case, with the padding the role really got (see padFor).
type corpusKey struct {
	role int
	corpusCase
}

// keyOf is the corpusKey of a case that the role with the index ri ran.
func keyOf(ri int, role corpusRole, c corpusCase) corpusKey {
	return corpusKey{ri, corpusCase{c.kind, c.sep, padFor(role, c.pad)}}
}

// The paddings of the full run: the secret straddles the 30 to 300 runes a
// probe used to cut at, the 200 runes the state shows of a subject, or the 2000
// runes the report keeps of a field.
var corpusPads = []int{0, 5, 20, 190, 1990}

// raceSeparators is the list of separators that every role runs in the race
// build: nothing, white space (a space, a tab, a newline), a control
// character, a comma, a letter that glues the secret to the text before it and
// a color sequence.
var raceSeparators = []string{"", " ", "\t", "\n", "\x01", ",", "a", "\x1b[31m"}

// requiredRaceSeparators is what the race build must cover for every role. It
// is a list of its own, not raceSeparators, so that a separator taken out of
// raceSeparators is reported and does not just disappear from the sample.
var requiredRaceSeparators = []string{"", " ", "\t", "\n", "\x01", ",", "a", "\x1b[31m"}

// racePad is the padding of the cases a role runs first in the race build.
const racePad = 190

// minFullCases is the size of the full product when it was last counted. The
// plan and the check of the full run share the rules of fragFor and the lists
// above, so an error in those would shrink both alike; this number does not
// move with them. More cases are fine; lower it only with a role, kind,
// separator or padding that is taken out on purpose.
const minFullCases = 22270

// holds says whether a role can be given a secret of kind k behind sep.
func holds(role corpusRole, k secretKind, sep string) bool {
	_, ok := fragFor(role, k, sep, 0)
	return ok
}

// holdsAt says whether it can be given that text with exactly the padding pad
// (a role with a small limit cannot).
func holdsAt(role corpusRole, k secretKind, sep string, pad int) bool {
	return padFor(role, pad) == pad && holds(role, k, sep)
}

// fullPlan is every case: for each role, each kind of secret it can hold,
// each separator and each padding.
func fullPlan(roles []corpusRole, kinds []secretKind, seps []string, pads []int) [][]corpusCase {
	plan := make([][]corpusCase, len(roles))
	for ri, role := range roles {
		for ki, k := range kinds {
			for _, sep := range seps {
				if !holds(role, k, sep) {
					continue
				}
				for _, pad := range pads {
					plan[ri] = append(plan[ri], corpusCase{ki, sep, pad})
				}
			}
		}
	}
	return plan
}

// edgeCover returns the fewest edges of the bipartite graph adj (adj[i][j]:
// row i and column j are an edge) that together touch every row and every
// column that has an edge. It is a maximum matching, found with augmenting
// paths and trying the edges prefer names first, plus one edge for every row
// or column the matching leaves out.
func edgeCover(adj [][]bool, prefer func(i, j int) bool) [][2]int {
	rows, cols := len(adj), len(adj[0])
	rowOf := make([]int, cols)
	for j := range rowOf {
		rowOf[j] = -1
	}
	var augment func(i int, seen []bool) bool
	augment = func(i int, seen []bool) bool {
		for _, preferred := range []bool{true, false} {
			for j := 0; j < cols; j++ {
				if !adj[i][j] || seen[j] || prefer(i, j) != preferred {
					continue
				}
				seen[j] = true
				if rowOf[j] < 0 || augment(rowOf[j], seen) {
					rowOf[j] = i
					return true
				}
			}
		}
		return false
	}
	for i := 0; i < rows; i++ {
		augment(i, make([]bool, cols))
	}
	var edges [][2]int
	rowDone := make([]bool, rows)
	colDone := make([]bool, cols)
	for j, i := range rowOf {
		if i >= 0 {
			edges = append(edges, [2]int{i, j})
			rowDone[i], colDone[j] = true, true
		}
	}
	// the edge of a row or a column the matching left out; one that the
	// caller prefers first
	best := func(edges [][2]int) [2]int {
		for _, e := range edges {
			if prefer(e[0], e[1]) {
				return e
			}
		}
		return edges[0]
	}
	for i := 0; i < rows; i++ {
		var edgesOfRow [][2]int
		for j := 0; j < cols; j++ {
			if adj[i][j] {
				edgesOfRow = append(edgesOfRow, [2]int{i, j})
			}
		}
		if !rowDone[i] && len(edgesOfRow) > 0 {
			e := best(edgesOfRow)
			edges = append(edges, e)
			rowDone[i], colDone[e[1]] = true, true
		}
	}
	for j := 0; j < cols; j++ {
		var edgesOfCol [][2]int
		for i := 0; i < rows; i++ {
			if adj[i][j] {
				edgesOfCol = append(edgesOfCol, [2]int{i, j})
			}
		}
		if !colDone[j] && len(edgesOfCol) > 0 {
			e := best(edgesOfCol)
			edges = append(edges, e)
			rowDone[e[0]], colDone[j] = true, true
		}
	}
	return edges
}

// raceSample is the cases the race build runs. The race detector adds nothing
// to a pure function and costs minutes here, so the full product (see
// fullPlan) runs in the build without it, and this sample covers:
//
//   - for every role, each kind of secret it can hold and each of roleSeps it
//     can hold, with as few cases as that takes (about one per separator),
//   - over all roles, each pair of a kind and a separator of seps that any role
//     can hold,
//   - at each padding of pads, each kind and each separator of seps at least
//     once, by a role that really gets that padding.
//
// corpusGaps checks the result against what the roles can hold.
func raceSample(roles []corpusRole, kinds []secretKind, roleSeps, seps []string, pads []int) [][]corpusCase {
	plan := make([][]corpusCase, len(roles))
	type pair struct {
		kind int
		sep  string
	}
	type kindPad struct{ kind, pad int }
	type sepPad struct {
		sep string
		pad int
	}
	seen := map[pair]bool{}
	kindAt, sepAt := map[kindPad]bool{}, map[sepPad]bool{}
	add := func(ri int, c corpusCase) {
		plan[ri] = append(plan[ri], c)
		seen[pair{c.kind, c.sep}] = true
		p := padFor(roles[ri], c.pad)
		kindAt[kindPad{c.kind, p}], sepAt[sepPad{c.sep, p}] = true, true
	}
	for ri, role := range roles {
		adj := make([][]bool, len(kinds))
		for ki, k := range kinds {
			adj[ki] = make([]bool, len(roleSeps))
			for si, sep := range roleSeps {
				adj[ki][si] = holds(role, k, sep)
			}
		}
		for _, e := range edgeCover(adj, func(ki, si int) bool { return !seen[pair{ki, roleSeps[si]}] }) {
			add(ri, corpusCase{e[0], roleSeps[e[1]], racePad})
		}
	}
	// holders of a case, in the order of the roles (with pad -1: at any padding);
	// the cases that no role has run yet go to the holders in turn, so that none
	// of them gets them all
	holders := func(ki int, sep string, pad int) []int {
		var rs []int
		for ri, role := range roles {
			if (pad < 0 && holds(role, kinds[ki], sep)) || (pad >= 0 && holdsAt(role, kinds[ki], sep, pad)) {
				rs = append(rs, ri)
			}
		}
		return rs
	}
	turn := 0
	for ki := range kinds {
		for _, sep := range seps {
			if hs := holders(ki, sep, -1); len(hs) > 0 && !seen[pair{ki, sep}] {
				add(hs[turn%len(hs)], corpusCase{ki, sep, racePad})
				turn++
			}
		}
	}
	for _, pad := range pads {
		// a kind or a separator that no case ran at this padding yet needs an
		// edge, and so does what that edge ends in
		adj := make([][]bool, len(kinds))
		for ki := range kinds {
			adj[ki] = make([]bool, len(seps))
			for si, sep := range seps {
				adj[ki][si] = len(holders(ki, sep, pad)) > 0 && (!kindAt[kindPad{ki, pad}] || !sepAt[sepPad{sep, pad}])
			}
		}
		for _, e := range edgeCover(adj, func(int, int) bool { return false }) {
			hs := holders(e[0], seps[e[1]], pad)
			add(hs[turn%len(hs)], corpusCase{e[0], seps[e[1]], pad})
			turn++
		}
	}
	return plan
}

// corpusGaps names what the roles can hold and the run did not do: for every
// role each kind of secret and each of roleSeps it can hold, over all roles
// each pair of a kind and a separator of seps, and each kind and each
// separator with each padding of pads that a role really gets.
func corpusGaps(roles []corpusRole, kinds []secretKind, roleSeps, seps []string, pads []int, ran map[corpusKey]bool) []string {
	type roleKind struct{ role, kind int }
	type roleSep struct {
		role int
		sep  string
	}
	type kindSep struct {
		kind int
		sep  string
	}
	type kindPad struct{ kind, pad int }
	type sepPad struct {
		sep string
		pad int
	}
	rk, rs, ks, kp, sp := map[roleKind]bool{}, map[roleSep]bool{}, map[kindSep]bool{}, map[kindPad]bool{}, map[sepPad]bool{}
	for c := range ran {
		rk[roleKind{c.role, c.kind}] = true
		rs[roleSep{c.role, c.sep}] = true
		ks[kindSep{c.kind, c.sep}] = true
		kp[kindPad{c.kind, c.pad}] = true
		sp[sepPad{c.sep, c.pad}] = true
	}
	var gaps []string
	pairHeldBy := map[kindSep]string{} // the first role that can hold the pair
	kindHeldAt, sepHeldAt := map[kindPad]bool{}, map[sepPad]bool{}
	for ri, role := range roles {
		for ki, k := range kinds {
			for _, sep := range seps {
				if !holds(role, k, sep) {
					continue
				}
				if _, ok := pairHeldBy[kindSep{ki, sep}]; !ok {
					pairHeldBy[kindSep{ki, sep}] = role.name
				}
				for _, pad := range pads {
					if holdsAt(role, k, sep, pad) {
						kindHeldAt[kindPad{ki, pad}], sepHeldAt[sepPad{sep, pad}] = true, true
					}
				}
			}
			for _, sep := range roleSeps {
				if holds(role, k, sep) && !rk[roleKind{ri, ki}] {
					gaps = append(gaps, fmt.Sprintf("role %q did not run the kind %q, which it can hold", role.name, k.name))
					break
				}
			}
		}
		for _, sep := range roleSeps {
			for _, k := range kinds {
				if holds(role, k, sep) && !rs[roleSep{ri, sep}] {
					gaps = append(gaps, fmt.Sprintf("role %q did not run the separator %q, which it can hold", role.name, sep))
					break
				}
			}
		}
	}
	for ki, k := range kinds {
		for _, sep := range seps {
			if by, ok := pairHeldBy[kindSep{ki, sep}]; ok && !ks[kindSep{ki, sep}] {
				gaps = append(gaps, fmt.Sprintf("no role ran the kind %q behind %q (role %q can hold it)", k.name, sep, by))
			}
		}
	}
	for _, pad := range pads {
		for ki, k := range kinds {
			if kindHeldAt[kindPad{ki, pad}] && !kp[kindPad{ki, pad}] {
				gaps = append(gaps, fmt.Sprintf("the kind %q did not run with padding %d", k.name, pad))
			}
		}
		for _, sep := range seps {
			if sepHeldAt[sepPad{sep, pad}] && !sp[sepPad{sep, pad}] {
				gaps = append(gaps, fmt.Sprintf("the separator %q did not run with padding %d", sep, pad))
			}
		}
	}
	return gaps
}

// fullGaps names every case of the full product that a role can hold and the
// run did not do: each role with each kind of secret it can hold, each of
// seps and each of pads (at the padding the role gets). At most limit of them
// are named, and the last line says how many there were.
func fullGaps(roles []corpusRole, kinds []secretKind, seps []string, pads []int, ran map[corpusKey]bool, limit int) []string {
	var gaps []string
	missing := 0
	for ri, role := range roles {
		for ki, k := range kinds {
			for _, sep := range seps {
				if !holds(role, k, sep) {
					continue
				}
				for _, pad := range pads {
					if ran[keyOf(ri, role, corpusCase{ki, sep, pad})] {
						continue
					}
					if missing++; missing <= limit {
						gaps = append(gaps, fmt.Sprintf("the full run did not run role %q with the kind %q, separator %q and padding %d", role.name, k.name, sep, pad))
					}
				}
			}
		}
	}
	if missing > limit {
		gaps = append(gaps, fmt.Sprintf("the full run left out %d cases in all", missing))
	}
	return gaps
}

// raceBuild says from the build information of the test binary whether it was
// built with the race detector. raceEnabled has to agree: both plans and the
// check of the full run hang on it.
func raceBuild() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return raceEnabled
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" {
			return s.Value == "true"
		}
	}
	return false
}

// requireRaceFlag fails the test when raceEnabled does not tell what the build
// is: a test binary without the detector that took the sample for the full
// product (or one with it that ran the full product) would still pass.
func requireRaceFlag(t *testing.T) {
	t.Helper()
	if raceEnabled != raceBuild() {
		t.Fatalf("raceEnabled is %v, but the test binary was built with the race detector: %v", raceEnabled, raceBuild())
	}
}

// Every secret, whatever stands in front of it and wherever the cut of the
// report falls, is gone from every output, and no output holds a raw control
// character. The probes keep the host text as it is, so a pattern that wants a
// word boundary sees the same boundary the host text has.
//
// The full product of roles, kinds, separators and paddings runs without the
// race detector (CI, the release verification and make test run it so) and
// takes a few minutes; under the detector it costs far more, so the race build
// runs the sample of raceSample. Both builds fail when what ran leaves out
// something that a role can hold: the race build the pairs that the sample
// stands for, the other one any case of the product.
//
// The roles run in parallel: a case writes nothing outside its own role, and
// the coverage is read after the last of them has finished.
func TestEverySecretIsGoneFromEveryOutput(t *testing.T) {
	requireRaceFlag(t)
	red, err := redact.New([]string{`\bINT-[0-9]{10}\b`})
	if err != nil {
		t.Fatal(err)
	}
	roles, kinds := corpusRoles(), secretKinds()
	pads := corpusPads
	var plan [][]corpusCase
	if raceEnabled {
		plan = raceSample(roles, kinds, raceSeparators, corpusSeparators, pads)
	} else {
		if testing.Short() {
			pads = pads[:4]
		}
		plan = fullPlan(roles, kinds, corpusSeparators, pads)
	}
	var mu sync.Mutex
	ran := map[corpusKey]bool{}
	finished := 0
	// runs after every role has finished, parallel ones included
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		// a run of some roles only (-run) cannot cover the pairs over all of them
		if finished != len(roles) {
			return
		}
		for _, gap := range corpusGaps(roles, kinds, requiredRaceSeparators, corpusSeparators, pads, ran) {
			t.Error(gap)
		}
		if !raceBuild() && !testing.Short() {
			if n := planSize(plan); n < minFullCases {
				t.Errorf("the full run has %d cases, want at least %d", n, minFullCases)
			}
			for _, gap := range fullGaps(roles, kinds, corpusSeparators, corpusPads, ran, 20) {
				t.Error(gap)
			}
		}
	})
	for ri, role := range roles {
		t.Run(role.name, func(t *testing.T) {
			t.Parallel()
			// a skipped role would look like a run of some roles only
			t.Cleanup(func() {
				if t.Skipped() {
					t.Error("the role was skipped, so nothing checks what the run covered")
				}
			})
			if len(plan[ri]) == 0 {
				t.Fatal("no case ran")
			}
			did := make([]corpusKey, 0, len(plan[ri]))
			for _, c := range plan[ri] {
				k := kinds[c.kind]
				frag, ok := fragFor(role, k, c.sep, c.pad)
				if !ok {
					t.Fatalf("%s sep %q pad %d: the role cannot hold it", k.name, c.sep, c.pad)
				}
				checkCorpusCase(t, role, k, c.sep, c.pad, frag, red)
				did = append(did, keyOf(ri, role, c))
			}
			mu.Lock()
			defer mu.Unlock()
			for _, key := range did {
				ran[key] = true
			}
			finished++
		})
	}
}

// planSize is the number of cases of a plan.
func planSize(plan [][]corpusCase) int {
	n := 0
	for _, cases := range plan {
		n += len(cases)
	}
	return n
}

// ranOf is the cases of a plan as the test records them: with the padding a
// role really gets.
func ranOf(roles []corpusRole, plan [][]corpusCase) map[corpusKey]bool {
	ran := map[corpusKey]bool{}
	for ri, cases := range plan {
		for _, c := range cases {
			ran[keyOf(ri, roles[ri], c)] = true
		}
	}
	return ran
}

// What the race sample and the checks of what ran count is the padding a role
// gets, not the one it was asked for: a role that cuts the padding to a few
// characters does not stand in for the others at a longer one. The roles of
// the corpus do not show that today (the one such role comes late), so the
// layouts that would are made here, and a full run with one case missing.
func TestCorpusCoverageChecksCountWhatRan(t *testing.T) {
	kinds := secretKinds()
	small := corpusRole{name: "small", maxPad: 5}
	smallURL := corpusRole{name: "small with a URL", maxPad: 5, url: "full"}
	plain := corpusRole{name: "plain"}
	sampleGaps := func(roles []corpusRole, kinds []secretKind, edit func(plan [][]corpusCase)) []string {
		plan := raceSample(roles, kinds, raceSeparators, corpusSeparators, corpusPads)
		if edit != nil {
			edit(plan)
		}
		return corpusGaps(roles, kinds, requiredRaceSeparators, corpusSeparators, corpusPads, ranOf(roles, plan))
	}
	fullGapsOf := func(roles []corpusRole, drop func(ri int, c corpusCase) bool) []string {
		plan := fullPlan(roles, kinds, corpusSeparators, corpusPads)
		for ri := range plan {
			var kept []corpusCase
			for _, c := range plan[ri] {
				if !drop(ri, c) {
					kept = append(kept, c)
				}
			}
			plan[ri] = kept
		}
		return fullGaps(roles, kinds, corpusSeparators, corpusPads, ranOf(roles, plan), 20)
	}
	tests := []struct {
		name string
		gaps []string
		// want is a gap that has to be among them, "" when there must be none
		want string
	}{
		{name: "sample, a role with a small limit first", gaps: sampleGaps([]corpusRole{small, plain}, kinds, nil)},
		{name: "sample, the only holder of a kind has a small limit", gaps: sampleGaps([]corpusRole{smallURL, plain}, kinds, nil)},
		// with one kind each separator has a case of its own, and the first of
		// those that the race list leaves out goes to the small role
		{name: "sample, one kind, the small role first", gaps: sampleGaps([]corpusRole{small, plain}, kinds[:1], nil)},
		{
			name: "sample, the long paddings run by the small role only",
			gaps: sampleGaps([]corpusRole{small, plain}, kinds, func(plan [][]corpusCase) {
				var kept []corpusCase
				for _, c := range plan[1] {
					if c.pad < racePad {
						kept = append(kept, c)
					}
				}
				plan[1] = kept
				plan[0] = append(plan[0], corpusCase{0, "", racePad}, corpusCase{0, "", 1990})
			}),
			want: `the kind "github token" did not run with padding 190`,
		},
		{name: "full run, every case ran", gaps: fullGapsOf([]corpusRole{small, plain}, func(int, corpusCase) bool { return false })},
		{
			name: "full run, one case of the plain role is missing",
			gaps: fullGapsOf([]corpusRole{small, plain}, func(ri int, c corpusCase) bool { return ri == 1 && c.kind == 0 && c.sep == "\n" && c.pad == 20 }),
			want: `the full run did not run role "plain" with the kind "github token", separator "\n" and padding 20`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.want == "" {
				if len(tc.gaps) > 0 {
					t.Fatalf("gaps: %q", tc.gaps)
				}
				return
			}
			for _, g := range tc.gaps {
				if g == tc.want {
					return
				}
			}
			t.Fatalf("no gap %q in %q", tc.want, tc.gaps)
		})
	}
}

// checkCorpusCase runs one role with one text and follows it to every output.
func checkCorpusCase(t *testing.T, role corpusRole, k secretKind, sep string, pad int, frag string, red *redact.Redactor) {
	t.Helper()
	o := role.run(t, frag)
	if o.Status != role.status {
		t.Fatalf("%s sep %q pad %d: status %s (%s), want %s", k.name, sep, pad, o.Status, o.Summary, role.status)
	}
	// the probe kept the text: the secret is still there
	texts := []string{o.Summary}
	for _, e := range o.Evidence {
		texts = append(texts, e.Subject, e.Detail)
	}
	if all := strings.Join(texts, "\x00"); !strings.Contains(all, k.probe) {
		t.Fatalf("%s sep %q pad %d: the probe did not keep the secret in %q", k.name, sep, pad, texts)
	}
	sawRedacted := false
	for name, b := range outputsOf(t, role, o, red) {
		if leak := leakIn(b, k.probe); leak != "" {
			t.Fatalf("%s sep %q pad %d: %s holds the secret (%s): %.300q", k.name, sep, pad, name, leak, b)
		}
		for i, c := range b {
			if (c < 0x20 && c != '\n') || c == 0x7f {
				t.Fatalf("%s sep %q pad %d: %s holds the control byte %#x at %d", k.name, sep, pad, name, c, i)
			}
		}
		if bytes.Contains(b, []byte("[REDACTED]")) {
			sawRedacted = true
		}
	}
	// a secret that starts close to the cut of the report may be cut away
	// with its replacement
	if !sawRedacted && pad < 1990 {
		t.Fatalf("%s sep %q pad %d: nothing was redacted in any output, the case does not reach the report", k.name, sep, pad)
	}
}

// leakIn says where probe (a part of a secret) is in an output: "" when it is
// nowhere. JSON outputs are searched as written and decoded, since a JSON
// string escapes characters of the secret's surroundings (a probe that is in
// the decoded text is in the output whatever the escaping).
func leakIn(b []byte, probe string) string {
	if bytes.Contains(b, []byte(probe)) {
		return "as written"
	}
	var v any
	if json.Unmarshal(b, &v) == nil {
		var strs []string
		var walk func(any)
		walk = func(x any) {
			switch x := x.(type) {
			case string:
				strs = append(strs, x)
			case []any:
				for _, e := range x {
					walk(e)
				}
			case map[string]any:
				for k, e := range x {
					strs = append(strs, k)
					walk(e)
				}
			}
		}
		walk(v)
		if strings.Contains(strings.Join(strs, "\n"), probe) {
			return "after decoding the JSON"
		}
	}
	return ""
}

// The old cuts of the probes were at 30 to 300 runes of a subject, a summary
// or a detail. For every text of a role that names the host's text, the secret
// is put so that it starts 16 and 24 runes before each of those cut points
// (the probe of every kind is within its first 24 runes), and no output may
// hold a part of it: a probe that cut the text before the report redacted it
// would leave one.
func TestNoProbeCutsATextBeforeItIsRedacted(t *testing.T) {
	red, err := redact.New([]string{`\bINT-[0-9]{10}\b`})
	if err != nil {
		t.Fatal(err)
	}
	cuts := []int{30, 60, 80, 100, 120, 200, 300}
	before := []int{16, 24}
	seps := []string{"", "\t"}
	switch {
	case raceEnabled:
		cuts, before, seps = []int{200}, []int{16}, []string{""}
	case testing.Short():
		cuts = []int{30, 80, 200}
	}
	const marker = "MARKERMARKER"
	for _, role := range corpusRoles() {
		t.Run(role.name, func(t *testing.T) {
			t.Parallel()
			// where the text of the host stands in each text of the outcome
			base := role.run(t, marker)
			at := map[string]int{}
			for key, tx := range textsOf(base) {
				if i := strings.Index(tx, marker); i >= 0 {
					at[key] = utf8.RuneCountInString(tx[:i])
				}
			}
			if len(at) == 0 {
				t.Fatalf("the text of the host is in no text of the outcome %+v", base)
			}
			ran := 0
			for _, k := range secretKinds() {
				for _, sep := range seps {
					done := map[int]bool{}
					for _, q := range at {
						for _, c := range cuts {
							for _, b := range before {
								pad := c - b - q - 1 - utf8.RuneCountInString(sep)
								if pad < 0 || done[pad] {
									continue
								}
								frag, ok := fragFor(role, k, sep, pad)
								if !ok {
									continue
								}
								done[pad] = true
								ran++
								checkCorpusCase(t, role, k, sep, pad, frag, red)
							}
						}
					}
				}
			}
			if ran == 0 {
				t.Fatal("no case ran")
			}
		})
	}
}

// textsOf names the texts of an outcome that the report shows.
func textsOf(o probes.Outcome) map[string]string {
	m := map[string]string{"summary": o.Summary}
	for i, e := range o.Evidence {
		m[fmt.Sprintf("subject %d", i)] = e.Subject
		m[fmt.Sprintf("detail %d", i)] = e.Detail
	}
	return m
}

// The probes do not change what the host gave them: no cut, no escape, no
// quoting. The first place the text is changed is the one that also redacts.
// Each text of the outcome that names the host's text (the summary, a subject,
// a detail) is checked on its own: one that is intact does not vouch for
// another.
func TestProbesKeepTheHostTextAsItIs(t *testing.T) {
	token := secretKinds()[0]
	const marker = "MARKERMARKER"
	for _, role := range corpusRoles() {
		t.Run(role.name, func(t *testing.T) {
			named := []string{}
			for key, tx := range textsOf(role.run(t, marker)) {
				if strings.Contains(tx, marker) {
					named = append(named, key)
				}
			}
			if len(named) == 0 {
				t.Fatal("the text of the host is in no text of the outcome")
			}
			for _, sep := range []string{"-", "\t", "\n", "\x01", "\x1b"} {
				for _, pad := range []int{5, 60, 250, 2100} {
					frag, ok := fragFor(role, token, sep, pad)
					if !ok {
						continue
					}
					got := textsOf(role.run(t, frag))
					for _, key := range named {
						if !strings.Contains(got[key], frag) {
							t.Fatalf("sep %q pad %d: the %s was changed: %q does not hold %q", sep, pad, key, got[key], frag)
						}
					}
				}
			}
		})
	}
}

// Each place that shows a subject applies the clean itself, whatever it was
// handed: the change lists of the report, the notices, the weekly report and
// the history take a subject from the state, which cleaned it already, and
// must not depend on that.
func TestEveryConsumerCleansWhatItShows(t *testing.T) {
	red, err := redact.New([]string{`\bINT-[0-9]{10}\b`})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	for _, k := range secretKinds() {
		text := k.text
		if k.name == "url user info" {
			text = "https://user:hunter2urls@host.example"
		}
		for _, sep := range corpusSeparators {
			if !foundAfter(k, sep) {
				continue
			}
			raw := "x." + sep + text
			ch := diff.Change{Kind: diff.SubjectNew, CheckID: "c.x", CheckKind: "cert_expiry", Severity: result.High, From: result.Fail, To: result.Fail, Subject: raw, Alert: true}
			rep := diff.Report{Changes: []diff.Change{ch}}
			in := render.Input{GeneratedAt: now, Host: "host", FailOn: result.Medium, State: render.StateInfo{Used: true, PrevRunAt: now}, Diff: rep}
			st := &state.State{SchemaVersion: state.SchemaVersion, RunAt: now, Checks: []state.Check{{ID: "c.x", Kind: "cert_expiry", Status: result.Fail, Severity: result.High, Items: []state.Item{{Key: result.SubjectKey(raw), Subject: raw}}}}}
			outs := map[string][]byte{}
			for _, f := range []render.Format{render.Text, render.JSON, render.Markdown} {
				var b bytes.Buffer
				if err := render.Render(&b, f, in, red); err != nil {
					t.Fatal(err)
				}
				outs["report "+string(f)] = b.Bytes()
			}
			if n, ok := render.BuildNotice(in, nil, red); ok {
				outs["notice"] = []byte(n.Title + "\n" + n.Body)
			}
			run := history.FromReport(now, rep, red.Clean)
			hb, err := json.Marshal(run)
			if err != nil {
				t.Fatal(err)
			}
			outs["history"] = hb
			for _, md := range []bool{true, false} {
				n := render.BuildDigest(render.DigestInput{GeneratedAt: now, Host: "host", Days: 7, State: st, Runs: []history.Run{run}}, md, red)
				outs[fmt.Sprintf("digest markdown=%v", md)] = []byte(n.Title + "\n" + n.Body)
			}
			for name, b := range outs {
				if leak := leakIn(b, k.probe); leak != "" {
					t.Fatalf("%s sep %q: %s holds the secret (%s): %.300q", k.name, sep, name, leak, b)
				}
				for i, c := range b {
					if (c < 0x20 && c != '\n') || c == 0x7f {
						t.Fatalf("%s sep %q: %s holds the control byte %#x at %d", k.name, sep, name, c, i)
					}
				}
			}
		}
	}
}
