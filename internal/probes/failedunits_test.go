package probes_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/probes"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// failedArgv is the one command of the failed_units kind: a query of the
// system manager that lists units.
var failedArgv = []string{"systemctl", "--system", "list-units", "--all", "--state=failed", "--no-pager", "--output=json"}

func failedProbe(t *testing.T) probes.Probe { return prepare(t, "failed_units", nil) }

// failedListing is what systemctl prints for the units: one JSON array in one
// line that ends in a line end, with the keys of systemctl 249 and 255.
func failedListing(units ...string) string {
	type entry struct {
		Unit        string `json:"unit"`
		Load        string `json:"load"`
		Active      string `json:"active"`
		Sub         string `json:"sub"`
		Description string `json:"description"`
	}
	list := make([]entry, 0, len(units))
	for _, u := range units {
		list = append(list, entry{u, "loaded", "failed", "failed", u})
	}
	b, err := json.Marshal(list)
	if err != nil {
		panic(err)
	}
	return string(b) + "\n"
}

// madeToFail are the units that capture.sh makes fail, written there with the
// same names: the oracle of the captured listings, not what the parser read.
const madeToFailLong = "kwlongname-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789.service"

var madeToFail = []string{
	"kwfail.service",     // an ordinary failed service
	`kw\x2dfail.service`, // an escape that systemd writes into the name
	"-dash.service",      // a name that starts with "-"
	madeToFailLong,       // longer than 80 characters
	"kwgone.service",     // failed, its unit file removed afterwards
	"kwsock.socket",      // not a service
	"kwmnt.mount",        // not a service
}

func TestFailedUnitsFromCapturedListings(t *testing.T) {
	if len(madeToFailLong) <= 80 {
		t.Fatalf("the long name has %d characters", len(madeToFailLong))
	}
	cases := []struct {
		fixture string
		want    []string
	}{
		{"systemctl_list_failed_none", nil},
		{"systemctl_list_failed_one", madeToFail[:1]},
		{"systemctl_list_failed_several", madeToFail},
	}
	for _, v := range versions {
		for _, c := range cases {
			t.Run(v+"/"+c.fixture, func(t *testing.T) {
				o := exec(failedProbe(t), newRunner().Add(failedArgv, v+"/"+c.fixture), nil)
				if len(c.want) == 0 {
					wantStatus(t, o, result.Pass)
					if len(o.Evidence) != 0 {
						t.Fatalf("pass carries evidence: %+v", o.Evidence)
					}
					return
				}
				wantStatus(t, o, result.Fail)
				got := subjects(o)
				want := slices.Clone(c.want)
				slices.Sort(got)
				slices.Sort(want)
				if !eq(got, want) {
					t.Fatalf("subjects = %q, want the units made to fail %q", got, want)
				}
				if o.Set != nil {
					t.Fatalf("a list below the limit has a set: %+v", o.Set)
				}
				for _, e := range o.Evidence {
					if e.Subject == "kwgone.service" && e.Detail != "state: failed (load: not-found, sub: failed)" {
						t.Fatalf("detail of kwgone.service = %q", e.Detail)
					}
				}
			})
		}
	}
}

// failedAllTypes holds one name per unit type and one of every character class
// of a unit name: upper case, digits, ":", "_", an inner "." and "@".
var failedAllTypes = []string{
	"a.service", "a.socket", "a.target", "a.device", "a.mount", "a.automount",
	"a.swap", "a.timer", "a.path", "a.slice", "a.scope",
	"Foo@Inst:Z_9.x.service",
}

func failedAllTypesSorted() []string {
	s := slices.Clone(failedAllTypes)
	slices.Sort(s)
	return s
}

func TestFailedUnitsNeverPassWithoutAnAnswer(t *testing.T) {
	two := failedListing("certbot.service", "esm-cache.service")
	good := failedListing("certbot.service")
	cases := []struct {
		name string
		res  execx.Result
		err  error
		want result.Status
		sub  string   // part of the summary
		subj []string // the subjects of a fail, in order
	}{
		{name: "systemctl is not installed", err: execx.ErrNotFound, want: result.Skipped, sub: "systemctl"},
		{name: "timeout", err: execx.ErrTimeout, want: result.Error, sub: "timed out"},
		{name: "killed by a signal", res: execx.Result{Stdout: []byte(good), ExitCode: -1, Signaled: true}, want: result.Error, sub: "terminated"},
		{name: "truncated listing that is a whole document", res: execx.Result{Stdout: []byte(good), Truncated: true}, want: result.Error, sub: "truncated"},
		{name: "truncated empty listing", res: execx.Result{Stdout: []byte("[]\n"), Truncated: true}, want: result.Error, sub: "truncated"},
		{name: "pipes still open", res: execx.Result{Stdout: []byte("[]\n"), IOIncomplete: true}, want: result.Error, sub: "incomplete"},
		{name: "exit 1 with empty output", res: inline("", 1), want: result.Error},
		{name: "exit 3 with empty output", res: inline("", 3), want: result.Error},
		{name: "exit 1 with a well-formed listing", res: inline(good, 1), want: result.Error},
		{name: "exit 1 with an empty list", res: inline("[]\n", 1), want: result.Error},
		{name: "exit 0 with no output at all", res: inline("", 0), want: result.Error},
		{name: "exit 0 with an empty list", res: inline("[]\n", 0), want: result.Pass},
		{name: "exit 0 with one unit", res: inline(good, 0), want: result.Fail, subj: []string{"certbot.service"}},
		{name: "a line that is no unit line", res: inline("certbot.service loaded failed failed Certbot\n", 0), want: result.Error},
		{name: "an item without a unit", res: inline(`[{"load":"loaded","active":"failed","sub":"failed","description":"x"}]`+"\n", 0), want: result.Error},
		{name: "an item without a load state", res: inline(`[{"unit":"a.service","active":"failed","sub":"failed","description":"x"}]`+"\n", 0), want: result.Error},
		{name: "an item without the active state", res: inline(`[{"unit":"a.service","load":"loaded","sub":"failed","description":"x"}]`+"\n", 0), want: result.Error},
		{name: "an item without a sub state", res: inline(`[{"unit":"a.service","load":"loaded","active":"failed","description":"x"}]`+"\n", 0), want: result.Error},
		{name: "an item that is no object", res: inline("[\"certbot.service\"]\n", 0), want: result.Error},
		{name: "no array", res: inline("null\n", 0), want: result.Error},
		{name: "cut in the name", res: inline(`[{"unit":"certbot.serv`, 0), want: result.Error},
		{name: "cut in the states", res: inline(`[{"unit":"certbot.service","load":"loaded","active":"fai`, 0), want: result.Error},
		{name: "cut after the first item", res: inline(strings.TrimSuffix(two, "]\n")[:strings.Index(two, "},{")+2], 0), want: result.Error},
		{name: "cut before the closing bracket", res: inline(strings.TrimSuffix(two, "]\n")+"\n", 0), want: result.Error},
		{name: "last line end missing", res: inline(strings.TrimSuffix(good, "\n"), 0), want: result.Error},
		{name: "last line end missing on an empty list", res: inline("[]", 0), want: result.Error},
		{name: "a white space in place of the last line end", res: inline("[] ", 0), want: result.Error},
		{name: "text after the list", res: inline("[]\nunits listed\n", 0), want: result.Error},
		{name: "a second list behind the first", res: inline("[]\n[]\n", 0), want: result.Error},
		{name: "a unit that is not failed", res: inline(`[{"unit":"ssh.service","load":"loaded","active":"active","sub":"running","description":"x"}]`+"\n", 0), want: result.Error},
		{name: "a unit in the state activating", res: inline(`[{"unit":"ssh.service","load":"loaded","active":"activating","sub":"auto-restart","description":"x"}]`+"\n", 0), want: result.Error},
		{name: "a failed unit next to one that is not", res: inline(`[{"unit":"a.service","load":"loaded","active":"failed","sub":"failed","description":"x"},{"unit":"b.service","load":"loaded","active":"inactive","sub":"dead","description":"x"}]`+"\n", 0), want: result.Error},
		{name: "a name without a type", res: inline(failedListing("certbot"), 0), want: result.Error},
		{name: "a name longer than systemd accepts", res: inline(failedListing(strings.Repeat("a", 250)+".service"), 0), want: result.Error},
		{name: "the longest name systemd accepts", res: inline(failedListing(strings.Repeat("a", 247)+".service"), 0), want: result.Fail, subj: []string{strings.Repeat("a", 247) + ".service"}},
		{name: "one name per unit type, an upper-case template instance with a colon, an underscore and an inner dot", res: inline(failedListing(failedAllTypes...), 0), want: result.Fail, subj: failedAllTypesSorted()},
		{name: "a sub state of four words", res: inline(`[{"unit":"a.service","load":"loaded","active":"failed","sub":"failed-before-auto-restart","description":"x"}]`+"\n", 0), want: result.Fail, subj: []string{"a.service"}},
		{name: "a load state that is not understood", res: inline(`[{"unit":"a.service","load":"lo aded","active":"failed","sub":"failed","description":"x"}]`+"\n", 0), want: result.Error},
		{name: "a name with a space", res: inline(failedListing("cert bot.service"), 0), want: result.Error},
		{name: "a name with a text behind the type", res: inline(failedListing("certbot.service.bak"), 0), want: result.Error},
		{name: "a type without a name", res: inline(failedListing(".service"), 0), want: result.Error},
		{name: "an empty name", res: inline(failedListing(""), 0), want: result.Error},
		{name: "a name with a control character", res: inline(failedListing("cert\x1bbot.service"), 0), want: result.Error},
		{name: "the same unit twice", res: inline(failedListing("certbot.service", "certbot.service"), 0), want: result.Error},
		{name: "the captured answer without systemd, 22.04", res: fixtureResult(t, "ubuntu2204"), want: result.Error, sub: "System has not been booted"},
		{name: "the captured answer without systemd, 24.04", res: fixtureResult(t, "ubuntu2404"), want: result.Error, sub: "System has not been booted"},
		{name: "exit 0, an empty list and a text on stderr", res: execx.Result{Stdout: []byte("[]\n"), Stderr: []byte("Failed to get properties: Connection timed out\n")}, want: result.Error, sub: "Failed to get properties"},
		{name: "exit 0, two units and a text on stderr", res: execx.Result{Stdout: []byte(two), Stderr: []byte("Failed to get properties: Connection timed out\n")}, want: result.Fail, subj: []string{"certbot.service", "esm-cache.service"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRunner()
			if c.err != nil {
				r.AddError(failedArgv, c.err)
			} else {
				r.AddResult(failedArgv, c.res)
			}
			o := exec(failedProbe(t), r, nil)
			wantStatus(t, o, c.want)
			if c.sub != "" {
				wantSummary(t, o, c.sub)
			}
			if c.want == result.Fail && !eq(subjects(o), c.subj) {
				t.Fatalf("subjects = %q, want %q", subjects(o), c.subj)
			}
			if c.want != result.Fail && len(o.Evidence) != 0 {
				t.Fatalf("a %s carries evidence: %+v", c.want, o.Evidence)
			}
		})
	}
}

// fixtureResult reads the captured answer of systemctl on a host that was not
// booted with systemd, in the way the fake runner reads a fixture.
func fixtureResult(t *testing.T, version string) execx.Result {
	t.Helper()
	res, err := fake.New(os.DirFS("testdata")).Add(failedArgv, version+"/systemctl_list_failed_no_systemd").
		Run(context.Background(), failedArgv, execx.Opts{})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode == 0 || len(res.Stdout) != 0 || len(res.Stderr) == 0 {
		t.Fatalf("the captured answer without systemd is %+v", res)
	}
	return res
}

func TestFailedUnitsPrepareTakesNoParameters(t *testing.T) {
	if err := prepareErr(t, "failed_units", map[string]any{"x": 1}); !strings.Contains(err.Error(), `unknown parameter "x"`) {
		t.Fatal(err)
	}
}

func TestFailedUnitsCommandsOnlyRead(t *testing.T) {
	none := failedListing()
	several := failedListing("certbot.service", "esm-cache.service", "mnt.mount")
	for name, stdout := range map[string]string{"no failed unit": none, "several": several} {
		t.Run(name, func(t *testing.T) {
			r := newRunner().AddResult(failedArgv, inline(stdout, 0))
			exec(failedProbe(t), r, nil)
			calls := r.Calls()
			if len(calls) != 1 {
				t.Fatalf("%d commands, want one: %+v", len(calls), calls)
			}
			// the complete argument list, written out: the system manager
			// only, and a verb that lists
			want := []string{"systemctl", "--system", "list-units", "--all", "--state=failed", "--no-pager", "--output=json"}
			if !eq(calls[0].Argv, want) {
				t.Fatalf("argv = %q, want %q", calls[0].Argv, want)
			}
		})
	}
}

func TestFailedUnitsBeyondTheEvidenceLimit(t *testing.T) {
	names := make([]string, 150)
	for i := range names {
		names[i] = fmt.Sprintf("unit%03d.service", i)
	}
	// in an order that is not sorted: the cut has to follow the sorted names
	slices.Reverse(names)
	r := newRunner().AddResult(failedArgv, inline(failedListing(names...), 0))
	o := exec(failedProbe(t), r, nil)
	wantStatus(t, o, result.Fail)
	wantSummary(t, o, "150 systemd unit(s) are failed")
	wantSummary(t, o, "and 51 more")
	// the query has to hold the 10,000 units that the count is exact for
	if calls := r.Calls(); len(calls) != 1 || calls[0].Opts.MaxOutput < 16<<20 {
		t.Fatalf("calls = %+v, want one with an output limit of at least 16 MiB", calls)
	}
	if len(o.Evidence) != 100 {
		t.Fatalf("%d items, want 99 and the marker", len(o.Evidence))
	}
	if last := o.Evidence[99].Subject; last != "(51 more not shown)" {
		t.Fatalf("marker = %q", last)
	}
	if o.Evidence[0].Subject != "unit000.service" || o.Evidence[98].Subject != "unit098.service" {
		t.Fatalf("the listed units are %q to %q", o.Evidence[0].Subject, o.Evidence[98].Subject)
	}
	wantCapped(t, o.Evidence, o.Set, 150)
}
