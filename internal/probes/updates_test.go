package probes_test

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/probes"
	"github.com/LanNguyenSi/keepwatch/internal/probes/probestest"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

var aptArgv = []string{"apt-get", "-s", "-o", "Debug::NoLocking=true", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "-o", "APT::Get::Always-Include-Phased-Updates=true", "dist-upgrade"}

// policyArgv is what the probe asks apt-cache for the given packages.
func policyArgv(names ...string) []string {
	return append(append([]string{}, policyHeadArgv...), names...)
}

// policyHeadArgv is the command line of apt-cache up to the package names.
var policyHeadArgv = []string{"apt-cache", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "-o", "APT::Get::Always-Include-Phased-Updates=true", "policy", "--"}

// policyHead is the number of arguments before the first package name.
var policyHead = len(policyHeadArgv)

var instUpgrade = regexp.MustCompile(`^Inst (\S+) \[(\S+)\] \((\S+) (.+?) \[[^\]]*\]\)`)

var removeLine = regexp.MustCompile(`^(?:Remv|Purg) (\S+) \[\S+\]`)

// instNames returns the names the probe asks apt-cache about for a
// simulation: the upgraded packages that have an installed version, sorted,
// then the kept back packages, sorted, then the removed packages that have a
// version, sorted.
func instNames(sim string) []string {
	var names, kept, removed []string
	inKept := false
	for _, l := range strings.Split(sim, "\n") {
		if inKept && strings.HasPrefix(l, " ") {
			kept = append(kept, strings.Fields(l)...)
			continue
		}
		inKept = l == "The following packages have been kept back:" || l == "The following upgrades have been deferred due to phasing:"
		if m := instUpgrade.FindStringSubmatch(l); m != nil {
			names = append(names, m[1])
		}
		if m := removeLine.FindStringSubmatch(l); m != nil {
			removed = append(removed, m[1])
		}
	}
	sort.Strings(names)
	sort.Strings(kept)
	sort.Strings(removed)
	return append(append(names, kept...), removed...)
}

// withPolicy registers, for the upgraded packages of a simulation, an
// apt-cache policy answer that agrees with the Inst lines: the candidate on
// top, from the pockets the line names, and the installed version below it.
func withPolicy(r *fake.FakeRunner, sim string) *fake.FakeRunner {
	texts := map[string]string{}
	for _, l := range strings.Split(sim, "\n") {
		m := instUpgrade.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n     %s 500\n", m[1], m[2], m[3], m[3])
		for _, origin := range strings.Split(m[4], ", ") {
			fmt.Fprintf(&b, "        500 http://archive.example %s/main amd64 Packages\n", origin[strings.LastIndex(origin, "/")+1:])
		}
		fmt.Fprintf(&b, " *** %s 100\n        100 /var/lib/dpkg/status\n", m[2])
		texts[m[1]] = b.String()
	}
	names := instNames(sim)
	for len(names) > 0 {
		n := min(100, len(names))
		var out strings.Builder
		for _, name := range names[:n] {
			out.WriteString(texts[name])
		}
		r.AddResult(policyArgv(names[:n]...), inline(out.String(), 0))
		names = names[n:]
	}
	return r
}

var t0 = time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)

// execAt runs p with a fixed clock.
func execAt(p probes.Probe, r execx.Runner, files probes.FS, now time.Time) probes.Outcome {
	return p.Run(context.Background(), &probes.Env{Runner: r, FS: files, Now: func() time.Time { return now }})
}

// lists is a file system whose newest InRelease file is age old.
func lists(age time.Duration) probestest.FakeFS {
	return probestest.FakeFS{Times: map[string]time.Time{
		"/var/lib/apt/lists/archive.example_dists_x-security_InRelease": t0.Add(-age),
		"/var/lib/apt/lists/archive.example_dists_x_InRelease":          t0.Add(-age - 100*time.Hour),
	}}
}

func updatesProbe(t *testing.T, params map[string]any) probes.Probe {
	return prepare(t, "security_updates", params)
}

func aptRunner(stdout string) *fake.FakeRunner {
	return withPolicy(newRunner().AddResult(aptArgv, inline(stdout, 0)), stdout)
}

// aptFixtureRunner is a runner for a captured simulation and the captured
// apt-cache policy answer for the packages it upgrades.
func aptFixtureRunner(t *testing.T, v, sim, policy string) *fake.FakeRunner {
	t.Helper()
	names := instNames(fixtureFile(t, v+"/"+sim+".stdout"))
	if len(names) == 0 || len(names) > 100 {
		t.Fatalf("%s/%s: %d upgraded packages", v, sim, len(names))
	}
	return newRunner().Add(aptArgv, v+"/"+sim).Add(policyArgv(names...), v+"/"+policy)
}

func TestSecurityUpdatesCaptured(t *testing.T) {
	for _, v := range versions {
		t.Run(v+"/pending", func(t *testing.T) {
			o := execAt(updatesProbe(t, nil), aptFixtureRunner(t, v, "apt_pending", "apt_policy_pending"), lists(5*time.Hour), t0)
			wantStatus(t, o, result.Fail)
			if got := subjects(o); len(got) != 3 || got[0] != "apt" || !strings.HasPrefix(got[1], "libapt-pkg") || got[2] != "libpcre2-8-0" {
				t.Fatalf("subjects = %v", got)
			}
			if d := o.Evidence[0].Detail; !strings.Contains(d, "-> 2.") || !strings.Contains(d, "-security") {
				t.Fatalf("detail %q", d)
			}
			wantSummary(t, o, "3 pending security update(s): apt")
			wantSummary(t, o, "package lists are 5 hours old")
		})
		t.Run(v+"/updates pocket only", func(t *testing.T) {
			o := execAt(updatesProbe(t, nil), aptFixtureRunner(t, v, "apt_updates_only", "apt_policy_updates_only"), lists(5*time.Hour), t0)
			wantStatus(t, o, result.Pass)
			wantSummary(t, o, "3 other upgrade(s) pending")
		})
		t.Run(v+"/current", func(t *testing.T) {
			o := execAt(updatesProbe(t, nil), newRunner().Add(aptArgv, v+"/apt_current"), lists(5*time.Hour), t0)
			wantStatus(t, o, result.Pass)
			wantSummary(t, o, "no pending security updates")
		})
		t.Run(v+"/unprivileged run prints notes first", func(t *testing.T) {
			o := execAt(updatesProbe(t, nil), aptFixtureRunner(t, v, "apt_notroot", "apt_policy_pending"), lists(time.Hour), t0)
			wantStatus(t, o, result.Fail)
		})
		t.Run(v+"/apt fails", func(t *testing.T) {
			o := execAt(updatesProbe(t, nil), newRunner().Add(aptArgv, v+"/apt_error"), lists(time.Hour), t0)
			wantStatus(t, o, result.Error)
			wantSummary(t, o, "status 100")
		})
	}
}

func TestSecurityUpdatesListAge(t *testing.T) {
	current := aptRunner("Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	pending := aptRunner(aptOut(1, 0, "Inst libc6 [1] (2 Ubuntu:24.04/noble-security [arm64])\n"))
	// suites is a file system with one InRelease per suite, each of its age.
	suites := func(ages map[string]time.Duration) probestest.FakeFS {
		times := map[string]time.Time{}
		for suite, age := range ages {
			times["/var/lib/apt/lists/archive.example_dists_"+suite+"_InRelease"] = t0.Add(-age)
		}
		return probestest.FakeFS{Times: times}
	}
	const twoWeeks = 336 * time.Hour
	secOnly := []string{"apt-security-lists"}
	cases := []struct {
		name   string
		params map[string]any
		fs     probestest.FakeFS
		run    *fake.FakeRunner
		want   result.Status
		sub    string
		items  []string // of a warn, default apt-lists
	}{
		{"fresh", nil, lists(time.Hour), current, result.Pass, "1 hours old", nil},
		{"exactly the limit", nil, lists(48 * time.Hour), current, result.Pass, "48 hours old", nil},
		{"one second over the limit", nil, lists(48*time.Hour + time.Second), current, result.Warn, "48 hours old", nil},
		{"days are shown beyond three", nil, lists(100 * time.Hour), current, result.Warn, "4 days old", nil},
		{"custom limit", map[string]any{"max_list_age_hours": 2}, lists(3 * time.Hour), current, result.Warn, "3 hours old", nil},
		{"custom limit, within", map[string]any{"max_list_age_hours": 2}, lists(2 * time.Hour), current, result.Pass, "", nil},
		{"no InRelease file", nil, probestest.FakeFS{}, current, result.Warn, "age is unknown", nil},
		{"timestamp in the future", nil, lists(-time.Hour), current, result.Warn, "future", nil},
		{"stale lists do not hide a pending update", nil, lists(500 * time.Hour), pending, result.Fail, "stale", nil},
		{"a pending update with fresh lists", nil, lists(time.Hour), pending, result.Fail, "1 hours old", nil},
		{"security lists at the limit", nil, suites(map[string]time.Duration{"x": time.Hour, "x-security": twoWeeks}), current, result.Pass, "1 hours old", nil},
		{"security lists over the limit", nil, suites(map[string]time.Duration{"x": time.Hour, "x-security": twoWeeks + time.Second}), current, result.Warn, "security suites are 14 days old", secOnly},
		{"apps security suite over the limit", nil, suites(map[string]time.Duration{"x": time.Hour, "x-apps-security": 400 * time.Hour}), current, result.Warn, "16 days old", secOnly},
		{"the newest security suite counts", nil, suites(map[string]time.Duration{"x": time.Hour, "x-security": time.Hour, "x-infra-security": 1000 * time.Hour}), current, result.Pass, "", nil},
		{"another suite may be old", nil, suites(map[string]time.Duration{"x": 1000 * time.Hour, "x-security": time.Hour}), current, result.Pass, "", nil},
		{"custom security limit", map[string]any{"max_security_list_age_hours": 24}, suites(map[string]time.Duration{"x": time.Hour, "x-security": 25 * time.Hour}), current, result.Warn, "25 hours old", secOnly},
		{"no security suite", nil, suites(map[string]time.Duration{"x": time.Hour}), current, result.Pass, "no InRelease file of a security suite", nil},
		{"both rules", nil, suites(map[string]time.Duration{"x": 500 * time.Hour, "x-security": 500 * time.Hour}), current, result.Warn, "security suites are 20 days old", []string{"apt-lists", "apt-security-lists"}},
		{"old security lists do not hide a pending update", nil, suites(map[string]time.Duration{"x": time.Hour, "x-security": 500 * time.Hour}), pending, result.Fail, "those of the security suites are 20 days old", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := execAt(updatesProbe(t, c.params), c.run, c.fs, t0)
			wantStatus(t, o, c.want)
			if c.sub != "" {
				wantSummary(t, o, c.sub)
			}
			if c.want == result.Warn {
				items := c.items
				if items == nil {
					items = []string{"apt-lists"}
				}
				if !eq(subjects(o), items) {
					t.Fatalf("evidence %+v", o.Evidence)
				}
			}
		})
	}
	t.Run("a file that cannot be stat'ed is ignored, the others count", func(t *testing.T) {
		fsys := lists(time.Hour)
		fsys.Errs = map[string]error{"/var/lib/apt/lists/archive.example_dists_x-security_InRelease": fmt.Errorf("boom")}
		fsys.Times["/var/lib/apt/lists/other_InRelease"] = t0.Add(-10 * time.Hour)
		o := execAt(updatesProbe(t, nil), current, fsys, t0)
		wantStatus(t, o, result.Pass)
		wantSummary(t, o, "10 hours old")
	})
	t.Run("a glob that fails is an error", func(t *testing.T) {
		o := execAt(updatesProbe(t, nil), current, probestest.FakeFS{GlobErr: fmt.Errorf("boom")}, t0)
		wantStatus(t, o, result.Error)
	})
	t.Run("a file system without the operations is an error", func(t *testing.T) {
		o := execAt(updatesProbe(t, nil), current, probestest.MemFS{}, t0)
		wantStatus(t, o, result.Error)
		wantSummary(t, o, "does not offer")
	})
}

// aptOut builds simulation output with n upgraded and m new packages and the
// given Inst lines.
func aptOut(n, m int, inst string) string {
	return fmt.Sprintf("Reading package lists...\nBuilding dependency tree...\nCalculating upgrade...\n%d upgraded, %d newly installed, 0 to remove and 0 not upgraded.\n%s", n, m, inst)
}

func TestSecurityUpdatesPockets(t *testing.T) {
	cases := []struct {
		origin   string
		security bool
	}{
		{"Ubuntu:24.04/noble-security", true},
		{"Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security", true},
		{"Ubuntu:22.04/jammy-security, Ubuntu:22.04/jammy-updates", true},
		{"UbuntuESM:24.04/noble-infra-security", true},
		{"UbuntuESM:24.04/noble-apps-security", true},
		{"Ubuntu:24.04/noble-updates", false},
		{"Ubuntu:24.04/noble-proposed", false},
		{"Ubuntu:24.04/noble-backports", false},
		{"Ubuntu:24.04/noble", false},
		{"Ubuntu:24.04/noble-security-staging", false},
		{"Ubuntu:24.04/noble-securityx", false},
		{"Ubuntu:24.04/security", false},
		{"Ubuntu:24.04/noble-extra-security", false},
		{"a-security/b:1/noble-updates", false},
		{"Third Party:1.0/stable", false},
	}
	for _, c := range cases {
		t.Run(c.origin, func(t *testing.T) {
			line := fmt.Sprintf("Inst pkg-a [1.0] (1.1 %s [amd64])\nConf pkg-a (1.1 %s [amd64])\n", c.origin, c.origin)
			o := execAt(updatesProbe(t, nil), aptRunner(aptOut(1, 0, line)), lists(time.Hour), t0)
			if c.security {
				wantStatus(t, o, result.Fail)
				if !eq(subjects(o), []string{"pkg-a"}) {
					t.Fatalf("subjects %v", subjects(o))
				}
			} else {
				wantStatus(t, o, result.Pass)
			}
		})
	}
	t.Run("a new package from the security pocket counts", func(t *testing.T) {
		o := execAt(updatesProbe(t, nil), aptRunner(aptOut(0, 1, "Inst linux-image-6.8 (6.8.1 Ubuntu:24.04/noble-security [amd64])\n")), lists(time.Hour), t0)
		wantStatus(t, o, result.Fail)
		if !strings.Contains(o.Evidence[0].Detail, "(new)") {
			t.Fatalf("detail %q", o.Evidence[0].Detail)
		}
	})
	t.Run("multiarch names and plus signs", func(t *testing.T) {
		line := "Inst libc6:i386 [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst g++-13 [1] (2 Ubuntu:24.04/noble-security [amd64]) []\n"
		o := execAt(updatesProbe(t, nil), aptRunner(aptOut(2, 0, line)), lists(time.Hour), t0)
		wantStatus(t, o, result.Fail)
		if !eq(subjects(o), []string{"g++-13", "libc6:i386"}) {
			t.Fatalf("subjects %v", subjects(o))
		}
	})
	t.Run("a reinstalled package is counted with the others", func(t *testing.T) {
		out := "Reading package lists...\n0 upgraded, 0 newly installed, 1 reinstalled, 0 to remove and 0 not upgraded.\n" +
			"Inst pkg-a [1] (1 Ubuntu:24.04/noble-security [amd64])\n"
		o := execAt(updatesProbe(t, nil), aptRunner(out), lists(time.Hour), t0)
		wantStatus(t, o, result.Fail)
		out = strings.Replace(out, "1 reinstalled", "0 reinstalled", 1)
		wantStatus(t, execAt(updatesProbe(t, nil), aptRunner(out), lists(time.Hour), t0), result.Error)
	})
	t.Run("removed and kept-back packages are looked up", func(t *testing.T) {
		out := "Reading package lists...\nThe following packages have been kept back:\n  held-pkg\nThe following packages will be REMOVED:\n  old\n" +
			"0 upgraded, 0 newly installed, 1 to remove and 1 not upgraded.\nRemv old [1]\n"
		r := newRunner().AddResult(aptArgv, inline(out, 0)).
			AddResult(policyArgv("held-pkg", "old"), inline(policyText("held-pkg", "2.0@noble-updates", "*1.0@dpkg")+policyText("old", "*1@dpkg"), 0))
		o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
		wantStatus(t, o, result.Pass)
		wantSummary(t, o, "1 package(s) not upgraded")
	})
}

// The origins of a newly installed package: the pocket is the text after the
// last "/" and then after the last ":", and an origin that shows a site and no
// suite may be a security pocket. apt-cache show is not registered, so a new
// package of a security or an unclear pocket stays counted.
func TestSecurityUpdatesNewPackageOrigins(t *testing.T) {
	const unclear = "(new) -> 1.1, the pocket is unclear (apt shows a site and no suite for its origin), so it counts as a security update"
	cases := []struct {
		origin string
		detail string // empty: not counted
	}{
		{"Ubuntu:noble-security", "(new) -> 1.1 from noble-security"},
		{"noble-security", "(new) -> 1.1 from noble-security"},
		{"a/b:noble-security", "(new) -> 1.1 from noble-security"},
		// a label can hold both separators: only the last one of each counts
		{"a/b:24.04/noble-security", "(new) -> 1.1 from noble-security"},
		{"a:b:noble-security", "(new) -> 1.1 from noble-security"},
		{"a:noble-security, b:noble-security", "(new) -> 1.1 from noble-security"},
		{"kwtest:noble-updates", ""},
		{"kwtest:1.0/stable", ""},
		{"kwtest:stable", ""},
		// a host name of one word is not told from a suite
		{"kwtest:mirror", ""},
		{"localhost", unclear},
		{"kwtest:localhost", unclear},
		{"repo.example.com", unclear},
		{"kwtest:repo.example.com", unclear},
		{"a/b:repo.example.com", unclear},
		{"a:b/c:localhost", unclear},
		{"127.0.0.1", unclear},
		{"fd00::1", unclear},
		{"kwtest:fd00::1", unclear},
		{"Ubuntu:24.04/noble-updates, localhost", unclear},
		{"localhost, Ubuntu:24.04/noble-updates", unclear},
		{"localhost, kwtest:noble-security", "(new) -> 1.1 from noble-security"},
	}
	for _, c := range cases {
		t.Run(c.origin, func(t *testing.T) {
			sim := aptOut(0, 1, fmt.Sprintf("Inst pkg-a (1.1 %s [amd64])\n", c.origin))
			o := execAt(updatesProbe(t, nil), aptRunner(sim), lists(time.Hour), t0)
			if c.detail == "" {
				wantStatus(t, o, result.Pass)
				return
			}
			wantStatus(t, o, result.Fail)
			if !eq(subjects(o), []string{"pkg-a"}) || o.Evidence[0].Detail != c.detail {
				t.Fatalf("evidence %+v", o.Evidence)
			}
		})
	}
}

// The packages that the upgrade removes: "Remv" lines, "Purg" when the host
// purges. want maps the counted packages to the start of their detail.
func TestSecurityUpdatesRemovals(t *testing.T) {
	fix := func(name string) string { return policyText(name, "2.0@noble-security", "*1.0@dpkg") }
	const removed = "apt's dist-upgrade would remove it; installed 1.0, the security version 2.0 from noble-security is newer"
	simOf := func(lines ...string) string { return aptOut(0, 0, strings.Join(lines, "\n")+"\n") }
	cases := []struct {
		name   string
		sim    string
		asked  []string // the names apt-cache policy is asked about, none: not run
		policy string
		want   map[string]string
	}{
		{"a newer security version", simOf("Remv old [1.0]"), []string{"old"}, fix("old"), map[string]string{"old": removed}},
		{"purged", simOf("Purg old [1.0]"), []string{"old"}, fix("old"), map[string]string{"old": removed}},
		{"with the packages left broken", simOf("Remv old [1.0] [a:amd64 b:amd64 ]"), []string{"old"}, fix("old"), map[string]string{"old": removed}},
		{"a foreign architecture", simOf("Remv old:armhf [1.0] []"), []string{"old:armhf"}, fix("old:armhf"), map[string]string{"old:armhf": removed}},
		{"a newer version in -updates only", simOf("Remv old [1.0]"), []string{"old"}, policyText("old", "2.0@noble-updates", "*1.0@dpkg"), nil},
		{"the security version is installed", simOf("Remv old [1.0]"), []string{"old"}, policyText("old", "*1.0@noble-security dpkg"), nil},
		{"without a version", simOf("Purg old"), nil, "", nil},
		{"without a version, with the packages left broken", simOf("Purg old [a:amd64 ]"), nil, "", nil},
		{"named twice", simOf("Remv old [1.0]", "Purg old [1.0]"), []string{"old"}, fix("old"), map[string]string{"old": removed}},
		{"also upgraded", aptOut(1, 0, "Remv old [1.0]\nInst old [1.0] (2.0 Ubuntu:24.04/noble-security [amd64])\n"), []string{"old"}, fix("old"), map[string]string{"old": "1.0 -> 2.0 from noble-security"}},
		{
			"also kept back",
			"Reading package lists...\nThe following packages have been kept back:\n  old\n0 upgraded, 0 newly installed, 1 to remove and 1 not upgraded.\nRemv old [1.0]\n",
			[]string{"old"}, fix("old"), map[string]string{"old": "kept back by apt"},
		},
		{
			"asked about after the upgraded and the kept back ones",
			"Reading package lists...\nThe following packages have been kept back:\n  mid\n1 upgraded, 0 newly installed, 2 to remove and 1 not upgraded.\n" +
				"Remv beta [1.0]\nRemv alpha [1.0]\nInst zeta [1.0] (2.0 Ubuntu:24.04/noble-security [amd64])\n",
			[]string{"zeta", "mid", "alpha", "beta"}, fix("zeta") + fix("mid") + fix("alpha") + fix("beta"),
			map[string]string{"alpha": removed, "beta": removed, "mid": "kept back by apt", "zeta": "1.0 -> 2.0 from noble-security"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRunner().AddResult(aptArgv, inline(c.sim, 0))
			calls := 1
			if len(c.asked) > 0 {
				r.AddResult(policyArgv(c.asked...), inline(c.policy, 0))
				calls = 2
			}
			o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
			if len(r.Calls()) != calls {
				t.Fatalf("calls %+v", r.Calls())
			}
			if len(c.want) == 0 {
				wantStatus(t, o, result.Pass)
				return
			}
			wantStatus(t, o, result.Fail)
			if len(o.Evidence) != len(c.want) {
				t.Fatalf("evidence %+v", o.Evidence)
			}
			for _, e := range o.Evidence {
				if d, ok := c.want[e.Subject]; !ok || !strings.HasPrefix(e.Detail, d) {
					t.Fatalf("evidence %+v", o.Evidence)
				}
			}
			if !sort.StringsAreSorted(subjects(o)) {
				t.Fatalf("subjects %v", subjects(o))
			}
		})
	}
	// a lookup that fails is an error: it never passes for a package that may
	// have a security fix
	t.Run("the lookup fails", func(t *testing.T) {
		r := newRunner().AddResult(aptArgv, inline(simOf("Remv old [1.0]"), 0)).AddResult(policyArgv("old"), inline(fix("old"), 100))
		wantStatus(t, execAt(updatesProbe(t, nil), r, lists(time.Hour), t0), result.Error)
	})
}

func TestSecurityUpdatesEvidenceOrderMixesUpgradedAndKeptBack(t *testing.T) {
	// the kept back package sorts before the upgraded one and is looked up
	// after it: the names in the summary (and the evidence) are sorted over both
	out := "Reading package lists...\nThe following packages have been kept back:\n  alpha\n" +
		"1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n" +
		"Inst zeta [1.0] (3.0 Ubuntu:24.04/noble-security [amd64])\n"
	r := newRunner().AddResult(aptArgv, inline(out, 0)).
		AddResult(policyArgv("zeta", "alpha"), inline(policyText("zeta", "3.0@noble-security", "*1.0@dpkg")+policyText("alpha", "2.0@noble-security", "*1.0@dpkg"), 0))
	o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
	wantStatus(t, o, result.Fail)
	if !eq(subjects(o), []string{"alpha", "zeta"}) {
		t.Fatalf("subjects %v", subjects(o))
	}
	wantSummary(t, o, "2 pending security update(s): alpha, zeta;")
}

func TestSecurityUpdatesUnderstandsOrErrors(t *testing.T) {
	inst := "Inst a [1] (2 Ubuntu:24.04/noble-security [amd64])\n"
	bad := map[string]string{
		"empty":                    "",
		"no summary":               "Reading package lists...\n" + inst,
		"two summaries":            aptOut(1, 0, inst) + "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",
		"fewer Inst than promised": aptOut(2, 0, inst),
		"more Inst than promised":  aptOut(0, 0, inst),
		"unknown line":             aptOut(1, 0, inst) + "Surprise: something\n",
		"malformed Inst":           aptOut(1, 0, "Inst a [1] 2 Ubuntu:24.04/noble-security\n"),
		"bad package name":         aptOut(1, 0, "Inst A_b [1] (2 Ubuntu:24.04/noble-security [amd64])\n"),
		"name with a space":        aptOut(1, 0, "Inst a b [1] (2 Ubuntu:24.04/noble-security [amd64])\n"),
		"E line on stdout":         "E: Unable to locate package\n" + aptOut(0, 0, ""),
		"summary glued to text":    "Reading package lists...\nx 1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",
		"negative count":           "Reading package lists...\n-1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",
		"html":                     "<html><body>503</body></html>",
	}
	for name, removal := range map[string]string{
		"removal: text behind the version":   "Remv old [1.0] extra",
		"removal: version without brackets":  "Remv old 1.0",
		"removal: version not closed":        "Purg old [1.0",
		"removal: version in parentheses":    "Remv old (1.0)",
		"removal: two blanks before name":    "Purg  old [1.0]",
		"removal: two blanks before version": "Remv old  [1.0]",
	} {
		bad[name] = aptOut(0, 0, removal+"\n")
	}
	for name, out := range bad {
		t.Run(name, func(t *testing.T) {
			o := execAt(updatesProbe(t, nil), aptRunner(out), lists(time.Hour), t0)
			wantStatus(t, o, result.Error)
		})
	}
	t.Run("plausible output with a failing exit status", func(t *testing.T) {
		for _, code := range []int{1, 100, 127} {
			r := newRunner().AddResult(aptArgv, inline(aptOut(0, 0, ""), code))
			wantStatus(t, execAt(updatesProbe(t, nil), r, lists(time.Hour), t0), result.Error)
		}
	})
	t.Run("a carriage return at the end of a line is tolerated", func(t *testing.T) {
		out := strings.ReplaceAll(aptOut(1, 0, inst), "\n", "\r\n")
		wantStatus(t, execAt(updatesProbe(t, nil), aptRunner(out), lists(time.Hour), t0), result.Fail)
	})
}

func TestSecurityUpdatesEvidenceIsLimited(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 150; i++ {
		fmt.Fprintf(&b, "Inst pkg-%03d [1] (2 Ubuntu:24.04/noble-security [amd64])\n", i)
	}
	o := execAt(updatesProbe(t, nil), aptRunner(aptOut(150, 0, b.String())), lists(time.Hour), t0)
	wantStatus(t, o, result.Fail)
	if len(o.Evidence) != 100 {
		t.Fatalf("%d evidence items", len(o.Evidence))
	}
	last := o.Evidence[99]
	if last.Subject != "(51 more not shown)" || o.Evidence[98].Subject != "pkg-098" {
		t.Fatalf("last %+v, previous %+v", last, o.Evidence[98])
	}
	wantCapped(t, o.Evidence, o.Set, 150)
	wantSummary(t, o, "150 pending security update(s)")
	wantSummary(t, o, "and 51 more")
}

func TestSecurityUpdatesCommonFailures(t *testing.T) {
	commonFailures(t, updatesProbe(t, nil), aptArgv, "apt-get", lists(time.Hour))
}

func TestSecurityUpdatesParams(t *testing.T) {
	for name, params := range map[string]map[string]any{
		"zero":      {"max_list_age_hours": 0},
		"negative":  {"max_list_age_hours": -5},
		"too large": {"max_list_age_hours": 24*365 + 1},
		"string":    {"max_list_age_hours": "48"},
		"float":     {"max_list_age_hours": 48.5},
		"bool":      {"max_list_age_hours": true},
		"unknown":   {"max_age": 1},
		"list":      {"max_list_age_hours": []any{1}},

		"security zero":      {"max_security_list_age_hours": 0},
		"security too large": {"max_security_list_age_hours": 24*365 + 1},
	} {
		t.Run(name, func(t *testing.T) { prepareErr(t, "security_updates", params) })
	}
	prepare(t, "security_updates", map[string]any{"max_list_age_hours": 24 * 365})
	prepare(t, "security_updates", map[string]any{"max_list_age_hours": int64(5)})
	prepareErr(t, "security_updates", map[string]any{"max_list_age_hours": int64(0)})
	prepareErr(t, "security_updates", map[string]any{"max_list_age_hours": int64(1) << 40})
}

func TestSecurityUpdatesArgvIsReadOnlyAndLockFree(t *testing.T) {
	r := aptFixtureRunner(t, "ubuntu2404", "apt_pending", "apt_policy_pending")
	execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
	c := r.Calls()
	if len(c) != 2 {
		t.Fatalf("calls %+v", c)
	}
	if got := strings.Join(c[0].Argv, " "); got != "apt-get -s -o Debug::NoLocking=true -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o APT::Get::Always-Include-Phased-Updates=true dist-upgrade" {
		t.Fatalf("simulation: %s", got)
	}
	if got := strings.Join(c[1].Argv[:policyHead], " "); got != "apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o APT::Get::Always-Include-Phased-Updates=true policy --" {
		t.Fatalf("policy: %s", got)
	}
}

// policyText builds the apt-cache policy answer for one package from rows
// given newest first: "*" before a version marks the installed one, and the
// suites follow after an at sign ("dpkg" is the status file).
func policyText(name string, rows ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s:\n  Installed: x\n  Candidate: y\n  Version table:\n", name)
	for _, row := range rows {
		ver, suites, _ := strings.Cut(row, "@")
		if v, ok := strings.CutPrefix(ver, "*"); ok {
			fmt.Fprintf(&b, " *** %s 100\n", v)
		} else {
			fmt.Fprintf(&b, "     %s 500\n", ver)
		}
		for _, s := range strings.Fields(suites) {
			if s == "dpkg" {
				b.WriteString("        100 /var/lib/dpkg/status\n")
			} else {
				fmt.Fprintf(&b, "        500 http://archive.example %s/main amd64 Packages\n", s)
			}
		}
	}
	return b.String()
}

const instOne = "Inst pkg-a [1.0] (3.0 Ubuntu:24.04/noble-updates [amd64])\n"

func policyRunner(sim string, policy string) *fake.FakeRunner {
	return newRunner().AddResult(aptArgv, inline(sim, 0)).AddResult(policyArgv("pkg-a"), inline(policy, 0))
}

func TestSecurityUpdatesSupersededSecurityFix(t *testing.T) {
	sim := aptOut(1, 0, instOne)
	run := func(policy string) probes.Outcome {
		return execAt(updatesProbe(t, nil), policyRunner(sim, policy), lists(time.Hour), t0)
	}
	t.Run("captured on both releases", func(t *testing.T) {
		want := map[string]string{"ubuntu2204": "libapparmor1", "ubuntu2404": "krb5-locales"}
		for _, v := range versions {
			o := execAt(updatesProbe(t, nil), aptFixtureRunner(t, v, "apt_superseded", "apt_policy_superseded"), lists(time.Hour), t0)
			wantStatus(t, o, result.Fail)
			if !eq(subjects(o), []string{want[v]}) {
				t.Fatalf("%s: subjects %v", v, subjects(o))
			}
			d := o.Evidence[0].Detail
			if !strings.Contains(d, "-updates") && !strings.Contains(d, "security version") || !strings.Contains(d, "-security") {
				t.Fatalf("%s: detail %q", v, d)
			}
			// the same simulation without the policy answer would have passed
			wantSummary(t, o, "1 pending security update(s): "+want[v])
		}
	})
	t.Run("the candidate is newer than the security version", func(t *testing.T) {
		o := run(policyText("pkg-a", "3.0@noble-updates", "2.0@noble-security", "*1.0@noble dpkg"))
		wantStatus(t, o, result.Fail)
		d := o.Evidence[0].Detail
		if d != "1.0 -> 3.0, but the security version 2.0 from noble-security is newer than the installed one" {
			t.Fatalf("detail %q", d)
		}
	})
	t.Run("the newest security version is named", func(t *testing.T) {
		o := run(policyText("pkg-a", "4.0@noble-updates", "3.0@noble-security", "2.0@noble-security", "*1.0@dpkg"))
		wantStatus(t, o, result.Fail)
		if !strings.Contains(o.Evidence[0].Detail, "security version 3.0 ") {
			t.Fatalf("detail %q", o.Evidence[0].Detail)
		}
	})
	t.Run("a security version below the installed one does not count", func(t *testing.T) {
		wantStatus(t, run(policyText("pkg-a", "3.0@noble-updates", "*1.5@dpkg", "1.0@noble-security")), result.Pass)
	})
	t.Run("the installed version itself in a security pocket does not count", func(t *testing.T) {
		wantStatus(t, run(policyText("pkg-a", "3.0@noble-updates", "*1.0@noble-security dpkg")), result.Pass)
	})
	t.Run("the order of apt decides, not the version text", func(t *testing.T) {
		// an epoch makes 1:0.5 newer than 2.0; the code does not compare versions
		wantStatus(t, run(policyText("pkg-a", "1:0.5@noble-security", "*2.0@dpkg")), result.Fail)
		wantStatus(t, run(policyText("pkg-a", "3.0@noble-updates", "*2.0@dpkg", "1:0.5@noble-security")), result.Pass)
	})
	t.Run("every security pocket name counts", func(t *testing.T) {
		for _, pocket := range []string{"noble-security", "noble-infra-security", "noble-apps-security"} {
			wantStatus(t, run(policyText("pkg-a", "3.0@noble-updates", "2.0@"+pocket, "*1.0@dpkg")), result.Fail)
		}
		for _, pocket := range []string{"noble-updates", "noble-proposed", "noble-security-staging", "security", "noble-extra-security"} {
			wantStatus(t, run(policyText("pkg-a", "3.0@noble-updates", "2.0@"+pocket, "*1.0@dpkg")), result.Pass)
		}
	})
	t.Run("a candidate from a security pocket counts even when the table does not say so", func(t *testing.T) {
		sec := aptOut(1, 0, "Inst pkg-a [1.0] (3.0 Ubuntu:24.04/noble-security [amd64])\n")
		o := execAt(updatesProbe(t, nil), newRunner().AddResult(aptArgv, inline(sec, 0)).AddResult(policyArgv("pkg-a"), inline(policyText("pkg-a", "3.0@noble-updates", "*1.0@dpkg"), 0)), lists(time.Hour), t0)
		wantStatus(t, o, result.Fail)
		if o.Evidence[0].Detail != "1.0 -> 3.0 from noble-security" {
			t.Fatalf("detail %q", o.Evidence[0].Detail)
		}
	})
	t.Run("a new package is not looked up", func(t *testing.T) {
		r := newRunner().AddResult(aptArgv, inline(aptOut(0, 1, "Inst pkg-b (3.0 Ubuntu:24.04/noble-updates [amd64])\n"), 0))
		wantStatus(t, execAt(updatesProbe(t, nil), r, lists(time.Hour), t0), result.Pass)
		if len(r.Calls()) != 1 {
			t.Fatalf("calls %+v", r.Calls())
		}
	})
	t.Run("stale lists are a warning next to the failure", func(t *testing.T) {
		o := execAt(updatesProbe(t, nil), policyRunner(sim, policyText("pkg-a", "3.0@noble-updates", "2.0@noble-security", "*1.0@dpkg")), lists(500*time.Hour), t0)
		wantStatus(t, o, result.Fail)
		if len(o.Warnings) != 2 || o.Warnings[0].Subject != "apt-lists" || o.Warnings[1].Subject != "apt-security-lists" {
			t.Fatalf("warnings %+v", o.Warnings)
		}
		if d := o.Warnings[1].Detail; !strings.Contains(d, "limit is 336 hours") {
			t.Fatalf("detail %q", d)
		}
		o = execAt(updatesProbe(t, nil), policyRunner(sim, policyText("pkg-a", "3.0@noble-updates", "2.0@noble-security", "*1.0@dpkg")), lists(time.Hour), t0)
		if len(o.Warnings) != 0 {
			t.Fatalf("warnings %+v", o.Warnings)
		}
	})
}

func TestSecurityUpdatesInstAnnotations(t *testing.T) {
	// "Inst x [old] (new origin [arch]) [pkg on dep] [pkg ]": apt appends the
	// packages it has to upgrade together
	// The captured state is the e2fsprogs family at the release pocket's
	// version. On 22.04 the security pocket has a fix that the updates pocket
	// has superseded, so the five packages are pending security updates; on
	// 24.04 the fix came through -updates only. Either way the line with
	// annotations is read and is not an error.
	o := execAt(updatesProbe(t, nil), aptFixtureRunner(t, "ubuntu2204", "apt_annotations", "apt_policy_annotations"), lists(time.Hour), t0)
	wantStatus(t, o, result.Fail)
	if got := subjects(o); len(got) != 5 || got[0] != "e2fsprogs" || !strings.HasPrefix(got[1], "libcom-err2") {
		t.Fatalf("subjects %v", got)
	}
	o = execAt(updatesProbe(t, nil), aptFixtureRunner(t, "ubuntu2404", "apt_annotations", "apt_policy_annotations"), lists(time.Hour), t0)
	wantStatus(t, o, result.Pass)
	wantSummary(t, o, "5 other upgrade(s) pending")
	if !strings.Contains(fixtureFile(t, "ubuntu2404/apt_annotations.stdout"), "] [e2fsprogs:arm64 ]") || !strings.Contains(fixtureFile(t, "ubuntu2204/apt_annotations.stdout"), "] [e2fsprogs:arm64 ]") {
		t.Fatal("the captured simulations lack the annotation groups")
	}
	line := "Inst a [1] (2 Ubuntu:24.04/noble-updates [amd64]) [b:amd64 on a:amd64] [b:amd64 ] [c]\n"
	wantStatus(t, execAt(updatesProbe(t, nil), aptRunner(aptOut(1, 0, line)), lists(time.Hour), t0), result.Pass)
	for name, bad := range map[string]string{
		"nested brackets": "Inst a [1] (2 Ubuntu:24.04/noble-updates [amd64]) [b [c]]\n",
		"text after":      "Inst a [1] (2 Ubuntu:24.04/noble-updates [amd64]) [b] trailing\n",
		"unclosed":        "Inst a [1] (2 Ubuntu:24.04/noble-updates [amd64]) [b\n",
	} {
		t.Run(name, func(t *testing.T) {
			wantStatus(t, execAt(updatesProbe(t, nil), aptRunner(aptOut(1, 0, bad)), lists(time.Hour), t0), result.Error)
		})
	}
}

func TestSecurityUpdatesPolicyIsUnderstoodOrError(t *testing.T) {
	sim := aptOut(1, 0, instOne)
	good := policyText("pkg-a", "3.0@noble-updates", "*1.0@dpkg")
	run := func(res execResultT) probes.Outcome {
		r := newRunner().AddResult(aptArgv, inline(sim, 0)).AddResult(policyArgv("pkg-a"), res.Result)
		return execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
	}
	wantStatus(t, run(execResult(good, "", 0)), result.Pass)
	bad := map[string]string{
		"nothing printed (unknown package)": "",
		"another package":                   policyText("pkg-b", "3.0@noble-updates", "*1.0@dpkg"),
		"the package twice":                 good + good,
		"an extra package":                  good + policyText("pkg-b", "3.0@noble-updates", "*1.0@dpkg"),
		"no installed row":                  policyText("pkg-a", "3.0@noble-updates", "1.0@dpkg"),
		"two installed rows":                policyText("pkg-a", "*3.0@noble-updates", "*1.0@dpkg"),
		"unknown line":                      good + "Surprise: something\n",
		"line before a package":             "stray\n" + good,
		"origin before a version":           strings.Replace(good, "     3.0 500\n", "", 1),
		"bad version row":                   strings.Replace(good, "     3.0 500", "     3.0", 1),
		"bad origin line":                   strings.Replace(good, "500 http://archive.example noble-updates/main amd64 Packages", "500", 1),
		"html":                              "<html>503</html>",
	}
	for name, out := range bad {
		t.Run(name, func(t *testing.T) { wantStatus(t, run(execResult(out, "", 0)), result.Error) })
	}
	t.Run("exit status", func(t *testing.T) {
		for _, code := range []int{1, 100, 127} {
			o := run(execResult(good, "E: Unable to parse package file\n", code))
			wantStatus(t, o, result.Error)
			wantSummary(t, o, fmt.Sprintf("status %d", code))
		}
	})
	t.Run("apt-cache failures", func(t *testing.T) {
		pa := policyArgv("pkg-a")
		for name, c := range map[string]struct {
			err  error
			want result.Status
			sub  string
		}{
			"not installed":   {execx.ErrNotFound, result.Error, "apt-cache"},
			"not allowlisted": {execx.ErrNotAllowed, result.Error, "allowlist"},
			"timeout":         {execx.ErrTimeout, result.Error, "timed out"},
		} {
			t.Run(name, func(t *testing.T) {
				o := execAt(updatesProbe(t, nil), newRunner().AddResult(aptArgv, inline(sim, 0)).AddError(pa, c.err), lists(time.Hour), t0)
				wantStatus(t, o, c.want)
				wantSummary(t, o, c.sub)
			})
		}
		for name, res := range map[string]execx.Result{
			"truncated":                 {Stdout: []byte(good), Truncated: true},
			"signaled":                  {Stdout: []byte(good), Signaled: true, ExitCode: -1},
			"pipes cut":                 {Stdout: []byte(good), IOIncomplete: true},
			"pipes cut after a failure": {Stdout: []byte(good), ExitCode: 100, IOIncomplete: true},
		} {
			t.Run(name, func(t *testing.T) {
				o := execAt(updatesProbe(t, nil), newRunner().AddResult(aptArgv, inline(sim, 0)).AddResult(pa, res), lists(time.Hour), t0)
				wantStatus(t, o, result.Error)
			})
		}
	})
}

func TestSecurityUpdatesPolicyBatches(t *testing.T) {
	var inst strings.Builder
	for i := 0; i < 230; i++ {
		fmt.Fprintf(&inst, "Inst pkg-%03d [1] (2 Ubuntu:24.04/noble-updates [amd64])\n", i)
	}
	r := aptRunner(aptOut(230, 0, inst.String()))
	o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
	wantStatus(t, o, result.Pass)
	calls := r.Calls()
	if len(calls) != 4 {
		t.Fatalf("%d calls, want the simulation and 3 batches", len(calls))
	}
	for i, want := range []int{100, 100, 30} {
		c := calls[i+1].Argv
		if got := len(c) - policyHead; got != want || c[policyHead-1] != "--" {
			t.Fatalf("batch %d: %d names, argv %v", i, got, c[:policyHead+1])
		}
	}
	// exactly at the bound the packages are all looked up
	var edge strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&edge, "Inst pkg-%04d [1] (2 Ubuntu:24.04/noble-updates [amd64])\n", i)
	}
	r = aptRunner(aptOut(2000, 0, edge.String()))
	wantStatus(t, execAt(updatesProbe(t, nil), r, lists(time.Hour), t0), result.Pass)
	if len(r.Calls()) != 21 {
		t.Fatalf("%d calls, want the simulation and 20 batches", len(r.Calls()))
	}
	// beyond the bound the check does not guess
	var many strings.Builder
	for i := 0; i < 2001; i++ {
		fmt.Fprintf(&many, "Inst pkg-%04d [1] (2 Ubuntu:24.04/noble-updates [amd64])\n", i)
	}
	o = execAt(updatesProbe(t, nil), newRunner().AddResult(aptArgv, inline(aptOut(2001, 0, many.String()), 0)), lists(time.Hour), t0)
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "2000")
	// removed packages are looked up too and count against the bound
	o = execAt(updatesProbe(t, nil), newRunner().AddResult(aptArgv, inline(aptOut(2000, 0, edge.String()+"Remv old [1]\n"), 0)), lists(time.Hour), t0)
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "2000")
}

func TestSecurityUpdatesSamePackageTwice(t *testing.T) {
	// apt does not print a package twice; if it did, it is asked about once and both lines get the answer
	sim := aptOut(2, 0, instOne+instOne)
	r := newRunner().AddResult(aptArgv, inline(sim, 0)).
		AddResult(policyArgv("pkg-a"), inline(policyText("pkg-a", "3.0@noble-updates", "2.0@noble-security", "*1.0@dpkg"), 0))
	o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
	wantStatus(t, o, result.Fail)
	if !eq(subjects(o), []string{"pkg-a", "pkg-a"}) || len(r.Calls()) != 2 {
		t.Fatalf("subjects %v, %d calls", subjects(o), len(r.Calls()))
	}
}

// A package name from the simulation reaches the command line of apt-cache, so
// it must match the strict pattern first: a name that does not is an error
// and apt-cache is never asked about it, even when an answer would be at hand.
func TestSecurityUpdatesNamesAreCheckedBeforeTheyReachAptCache(t *testing.T) {
	for _, name := range []string{"A_b", "-x", "--version", "a;b", "a$b", "", "é", "a/b", "a.b:", ".a"} {
		t.Run(name, func(t *testing.T) {
			sim := aptOut(1, 0, fmt.Sprintf("Inst %s [1.0] (3.0 Ubuntu:24.04/noble-updates [amd64])\n", name))
			r := newRunner().AddResult(aptArgv, inline(sim, 0)).
				AddResult(policyArgv(name), inline(policyText(name, "3.0@noble-updates", "*1.0@dpkg"), 0))
			o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
			wantStatus(t, o, result.Error)
			for _, c := range r.Calls() {
				if c.Argv[0] == "apt-cache" {
					t.Fatalf("apt-cache was run with %q", c.Argv)
				}
			}
			// the same for the name of a removal line
			sim = aptOut(0, 0, fmt.Sprintf("Remv %s [1.0]\n", name))
			r = newRunner().AddResult(aptArgv, inline(sim, 0)).
				AddResult(policyArgv(name), inline(policyText(name, "3.0@noble-updates", "*1.0@dpkg"), 0))
			wantStatus(t, execAt(updatesProbe(t, nil), r, lists(time.Hour), t0), result.Error)
			if len(r.Calls()) != 1 {
				t.Fatalf("calls %+v", r.Calls())
			}
		})
	}
}

// showHeadArgv is the command line of apt-cache show up to the package names.
var showHeadArgv = []string{"apt-cache", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "-o", "APT::Get::Always-Include-Phased-Updates=true", "show", "--no-all-versions", "--"}

func showArgv(names ...string) []string {
	return append(append([]string{}, showHeadArgv...), names...)
}

// dpkgArgv is what the probe asks dpkg for the sources of the installed
// packages.
var dpkgArgv = []string{"dpkg-query", "-W", "-f=${source:Package}\t${source:Version}\t${db:Status-Status}\n"}

// noClash is a dpkg-query answer that holds no source of a new package.
const noClash = "x-unrelated\t1\tinstalled\n"

// inSimulation returns every package of the Inst lines, sorted: the names the
// probe asks apt-cache show about.
func inSimulation(sim string) []string {
	var names []string
	for _, l := range strings.Split(sim, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "Inst" {
			names = append(names, f[1])
		}
	}
	sort.Strings(names)
	return names
}

// The captures of aptdeps.sh: updates of installed packages that need packages
// that are not installed, on a local repository (see the script).
func TestSecurityUpdatesNewDependenciesCaptured(t *testing.T) {
	every := []string{"kwalt", "kwapp", "kwdeep", "kwf:armhf", "kwfdep:armhf", "kwlib", "kwpre", "kwprov", "kwrec"}
	const six = "6 new package(s) from a security pocket not counted, pulled in only by updates that are not security updates: kwalt, kwdeep, kwfdep:armhf, kwlib, kwpre, ..."
	cases := []struct {
		scenario   string
		status     result.Status
		subjects   []string
		notCounted string
		detail     string // in the detail of the first item
	}{
		{"normal", result.Pass, nil, "7 new package(s) from a security pocket not counted, pulled in only by updates that are not security updates: kwalt, kwdeep, kwfdep:armhf, kwlib, kwpre, ...", ""},
		{"security", result.Fail, every, "", ""},
		{"mixed", result.Fail, []string{"kwprov", "kwsec"}, six, ""},
		// as mixed, with Release files without a Version, and without a Suite
		{"noversion", result.Fail, []string{"kwprov", "kwsec"}, six, "(new) -> 1.0 from "},
		{"nosuite", result.Fail, []string{"kwprov", "kwsec"}, six, "(new) -> 1.0, the pocket is unclear"},
		// a security fix under a new package name, next to the installed
		// unfixed package (renamed) and replacing it (replaced, with a Remv line)
		{"renamed", result.Fail, []string{"kwnew1"}, "", ""},
		{"replaced", result.Fail, []string{"kwnew1"}, "", ""},
		// the same simulation with the source installed in the new version
		{"samesrc", result.Pass, nil, "1 new package(s) from a security pocket not counted, pulled in only by updates that are not security updates: kwnew1;", ""},
		// apt removes a package that has a security fix, as Remv and, on a
		// host that purges, as Purg
		{"removed", result.Fail, []string{"kwgone"}, "1 new package(s) from a security pocket not counted, pulled in only by updates that are not security updates: kwnew1;", "would remove it; installed 1.0, the security version 1.1 from "},
		{"removed_purge", result.Fail, []string{"kwgone"}, "1 new package(s) from a security pocket not counted, pulled in only by updates that are not security updates: kwnew1;", "would remove it; installed 1.0, the security version 1.1 from "},
	}
	for _, v := range []string{"ubuntu2204", "ubuntu2404", "debian12", "debian13"} {
		for _, c := range cases {
			t.Run(v+"/"+c.scenario, func(t *testing.T) {
				// the purge simulation has the other answers of its scenario
				name := v + "/aptdeps_" + strings.TrimSuffix(c.scenario, "_purge")
				simName := v + "/aptdeps_" + c.scenario
				sim := fixtureFile(t, simName+".stdout")
				r := newRunner().Add(aptArgv, simName).
					Add(policyArgv(instNames(sim)...), name+"_policy").
					Add(showArgv(inSimulation(sim)...), name+"_show").
					Add(dpkgArgv, name+"_dpkg")
				if got := strings.Contains(sim, "\nRemv "); got != (c.scenario == "replaced" || c.scenario == "removed") {
					t.Fatalf("Remv line: %v", got)
				}
				if got := strings.Contains(sim, "\nPurg "); got != (c.scenario == "removed_purge") {
					t.Fatalf("Purg line: %v", got)
				}
				o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
				wantStatus(t, o, c.status)
				if !eq(subjects(o), c.subjects) {
					t.Fatalf("subjects %v", subjects(o))
				}
				if c.detail != "" && !strings.Contains(o.Evidence[0].Detail, c.detail) {
					t.Fatalf("detail %q", o.Evidence[0].Detail)
				}
				if c.notCounted != "" {
					wantSummary(t, o, c.notCounted)
				} else if strings.Contains(o.Summary, "not counted") {
					t.Fatalf("summary %q", o.Summary)
				}
				calls := r.Calls()
				if len(calls) != 4 || strings.Join(calls[2].Argv[:len(showHeadArgv)], " ") != "apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o APT::Get::Always-Include-Phased-Updates=true show --no-all-versions --" || !eq(calls[3].Argv, []string{"dpkg-query", "-W", "-f=${source:Package}\t${source:Version}\t${db:Status-Status}\n"}) {
					t.Fatalf("calls %+v", calls)
				}
			})
		}
	}
}

// Records of the real archive: apt and what "apt-cache depends --recurse" says
// it depends on or recommends. When apt is a normal update and all the others
// are new from a security pocket, every one of them is pulled in by apt, so the
// records must all be read and none may be counted.
func TestSecurityUpdatesDependenciesOfTheRealArchive(t *testing.T) {
	for _, v := range []string{"ubuntu2204", "ubuntu2404", "debian12", "debian13"} {
		t.Run(v, func(t *testing.T) {
			show := fixtureFile(t, v+"/aptdeps_closure_show.stdout")
			field := func(record, name string) string {
				m := regexp.MustCompile(`(?m)^` + name + `: (.+)$`).FindStringSubmatch(record)
				if m == nil {
					t.Fatalf("no %s in %q", name, record)
				}
				return m[1]
			}
			var inst strings.Builder
			var apt string
			records := 0
			for _, record := range strings.Split(strings.TrimSpace(show), "\n\n") {
				name, ver, arch := field(record, "Package"), field(record, "Version"), field(record, "Architecture")
				records++
				if name == "apt" {
					apt = ver
					fmt.Fprintf(&inst, "Inst apt [0] (%s X:1/x-updates [%s])\n", ver, arch)
					continue
				}
				fmt.Fprintf(&inst, "Inst %s (%s X:1/x-security [%s])\n", name, ver, arch)
			}
			if records < 20 || apt == "" {
				t.Fatalf("%d records, apt %q", records, apt)
			}
			sim := aptOut(1, records-1, inst.String())
			r := newRunner().AddResult(aptArgv, inline(sim, 0)).
				AddResult(policyArgv("apt"), inline(policyText("apt", apt+"@x-updates", "*0@dpkg"), 0)).
				Add(showArgv(inSimulation(sim)...), v+"/aptdeps_closure_show").
				AddResult(dpkgArgv, inline(noClash, 0))
			o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
			wantStatus(t, o, result.Pass)
			wantSummary(t, o, fmt.Sprintf("%d new package(s) from a security pocket not counted", records-1))
		})
	}
}

// depPkg is one package of a built simulation. kind: "normal" and "security"
// are installed packages whose update is from -updates or -security,
// "superseded" is one whose -updates candidate has superseded a security fix,
// "new" and "new-updates" are not installed and come from -security or from
// -updates only, "kept" is installed, has a security fix and is kept back (it
// has no Inst line). relations are record lines such as "Depends: b".
type depPkg struct {
	name, kind string
	relations  []string
}

// dep reads "name kind|Field: value|...".
func dep(spec string) depPkg {
	parts := strings.Split(spec, "|:")
	name, kind, _ := strings.Cut(parts[0], " ")
	return depPkg{name: name, kind: kind, relations: parts[1:]}
}

// depArch is the architecture of the Inst line of a package.
func depArch(name string) string {
	if _, a, ok := strings.Cut(name, ":"); ok {
		return a
	}
	return "amd64"
}

// depSimulation builds the simulation, the apt-cache policy answer for the
// installed packages and the apt-cache show answer for all of them.
func depSimulation(pkgs []depPkg) (sim, policy, show string, upgraded, all []string) {
	sorted := append([]depPkg{}, pkgs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })
	var inst, pol, sh strings.Builder
	installed := 0
	var kept []depPkg
	for _, p := range sorted {
		if p.kind == "kept" {
			kept = append(kept, p)
			continue
		}
		pocket := "x-security"
		if p.kind == "normal" || p.kind == "superseded" || p.kind == "new-updates" {
			pocket = "x-updates"
		}
		old := "[1] "
		if strings.HasPrefix(p.kind, "new") {
			old = ""
			installed++
		} else {
			upgraded = append(upgraded, p.name)
			rows := []string{"2@" + pocket, "*1@dpkg"}
			if p.kind == "superseded" {
				rows = []string{"2@x-updates", "1.5@x-security", "*1@dpkg"}
			}
			pol.WriteString(policyText(p.name, rows...))
		}
		all = append(all, p.name)
		fmt.Fprintf(&inst, "Inst %s %s(2 X:1/%s [%s])\n", p.name, old, pocket, depArch(p.name))
		base, _, _ := strings.Cut(p.name, ":")
		fmt.Fprintf(&sh, "Package: %s\nVersion: 2\nArchitecture: %s\n", base, depArch(p.name))
		for _, r := range p.relations {
			sh.WriteString(r + "\n")
		}
		sh.WriteString("Description: test\n  more: text\n .\n\n")
	}
	sim = aptOut(len(upgraded), installed, inst.String())
	for _, p := range kept {
		// kept back packages are looked up behind the upgraded ones
		upgraded = append(upgraded, p.name)
		pol.WriteString(policyText(p.name, "2@x-security", "*1@dpkg"))
		sim = strings.Replace(sim, "0 to remove and 0 not upgraded.", "0 to remove and 1 not upgraded.", 1)
		sim = strings.Replace(sim, "Calculating upgrade...\n", "Calculating upgrade...\nThe following packages have been kept back:\n  "+p.name+"\n", 1)
	}
	return sim, pol.String(), sh.String(), upgraded, all
}

func depRunner(sim, policy string, upgraded []string) *fake.FakeRunner {
	r := newRunner().AddResult(aptArgv, inline(sim, 0))
	if len(upgraded) > 0 {
		r.AddResult(policyArgv(upgraded...), inline(policy, 0))
	}
	// the installed packages, each of a source of its own name
	installed := noClash
	for _, name := range upgraded {
		base, _, _ := strings.Cut(name, ":")
		installed += base + "\t1\tinstalled\n"
	}
	return r.AddResult(dpkgArgv, inline(installed, 0))
}

// Which new packages from a security pocket are counted. Each row is its own
// simulation; want lists the counted packages.
func TestSecurityUpdatesNewDependencies(t *testing.T) {
	cases := []struct {
		name string
		pkgs []string
		want []string
	}{
		// left out: a normal update pulls it in
		{"depends", []string{"a normal|:Depends: b", "b new"}, nil},
		{"pre-depends", []string{"a normal|:Pre-Depends: b", "b new"}, nil},
		{"recommends", []string{"a normal|:Recommends: b", "b new"}, nil},
		{"over several new packages", []string{"a normal|:Depends: b", "b new|:Depends: c", "c new"}, nil},
		{"through a virtual package", []string{"a normal|:Depends: v (>= 1)", "b new|:Provides: w, v (= 1)"}, nil},
		{"an alternative", []string{"a normal|:Depends: x | b", "b new"}, nil},
		{"constraint and qualifier", []string{"a normal|:Depends: b:any (>= 2)", "b new"}, nil},
		{"a folded field", []string{"a normal|:Depends: x,\n b", "b new"}, nil},
		{"both of a foreign architecture", []string{"a:armhf normal|:Depends: b", "b:armhf new"}, nil},
		// counted: a security update can pull it in too
		{"security update, directly", []string{"a normal|:Depends: n", "s security|:Depends: n", "n new"}, []string{"n", "s"}},
		{"superseded security fix, directly", []string{"a normal|:Depends: n", "s superseded|:Depends: n", "n new"}, []string{"n", "s"}},
		{"security update, over several steps", []string{"a normal|:Depends: n", "s security|:Depends: m", "m new|:Depends: n", "n new"}, []string{"m", "n", "s"}},
		{"security update, over a new package of -updates", []string{"a normal|:Depends: n", "s security|:Depends: m", "m new-updates|:Depends: n", "n new"}, []string{"n", "s"}},
		{"security update, over an upgraded normal package", []string{"a normal|:Depends: n", "s security|:Depends: l", "l normal|:Depends: n", "n new"}, []string{"n", "s"}},
		{"security update, through a virtual package", []string{"a normal|:Depends: n", "s security|:Depends: v", "n new|:Provides: v"}, []string{"n", "s"}},
		{"security update, as an alternative", []string{"a normal|:Depends: n", "s security|:Depends: x | n", "n new"}, []string{"n", "s"}},
		{"security update, pre-depends", []string{"a normal|:Depends: n", "s security|:Pre-Depends: n", "n new"}, []string{"n", "s"}},
		{"security update, recommends", []string{"a normal|:Depends: n", "s security|:Recommends: n", "n new"}, []string{"n", "s"}},
		{"security update, suggests", []string{"a normal|:Depends: n", "s security|:Suggests: n", "n new"}, []string{"n", "s"}},
		{"security update of another architecture", []string{"a normal|:Depends: n", "s:armhf security|:Depends: n", "n new"}, []string{"n", "s:armhf"}},
		// counted: no normal update explains it
		{"no puller", []string{"a normal", "n new"}, []string{"n"}},
		{"new packages that need each other", []string{"a normal", "m new|:Depends: n", "n new|:Depends: m"}, []string{"m", "n"}},
		{"only suggested", []string{"a normal|:Suggests: n", "n new"}, []string{"n"}},
		{"pulled in only by new packages of -updates that need each other", []string{"a normal", "l new-updates|:Depends: m, n", "m new-updates|:Depends: l", "n new"}, []string{"n"}},
		{"only of another architecture", []string{"a normal|:Depends: n", "n:armhf new"}, []string{"n:armhf"}},
		{"needed by a new package without a puller", []string{"a normal|:Depends: n", "m new|:Depends: n", "n new"}, []string{"m", "n"}},
		{"needed by a new package of -updates without a puller", []string{"a normal|:Depends: n", "m new-updates|:Depends: n", "n new"}, []string{"n"}},
		// an installed package with a security update stays counted
		{"installed package", []string{"a normal|:Depends: s, b", "b new", "s security"}, []string{"s"}},
		{"kept back package", []string{"a normal|:Depends: b", "b new", "h kept"}, []string{"h"}},
	}
	// kernel packages are counted whoever pulls them in
	for _, name := range []string{
		"linux-image-6.8.0-1-generic", "linux-image-6.1.0-18-amd64", "linux-modules-extra-6.8.0-1-generic",
		"linux-modules-6.8.0-1-generic", "linux-headers-6.8.0-1", "linux-aws-headers-6.8.0-1", "linux-restricted-modules-generic",
		"linux-headers-6.8.0-1:armhf", "linux-libc-dev", "linux-hwe-6.8-headers-6.8.0-45", "linux-aws-headers",
	} {
		from := "a normal|:Depends: " + strings.TrimSuffix(name, ":armhf")
		if strings.HasSuffix(name, ":armhf") {
			from = "a:armhf normal|:Depends: " + strings.TrimSuffix(name, ":armhf")
		}
		cases = append(cases, struct {
			name string
			pkgs []string
			want []string
		}{"kernel " + name, []string{from, name + " new"}, []string{name}})
	}
	cases = append(cases, []struct {
		name string
		pkgs []string
		want []string
	}{
		{"what a kernel package needs is counted", []string{"a normal|:Depends: linux-image-1, n", "linux-image-1 new|:Depends: n", "n new"}, []string{"linux-image-1", "n"}},
		{"a foreign libc-dev beside another new package", []string{"a:armhf normal|:Depends: linux-libc-dev, n", "linux-libc-dev:armhf new", "n:armhf new"}, []string{"linux-libc-dev:armhf"}},
		{"what a foreign libc-dev needs is counted", []string{"a:armhf normal|:Depends: linux-libc-dev, n", "linux-libc-dev:armhf new|:Depends: n", "n:armhf new"}, []string{"linux-libc-dev:armhf", "n:armhf"}},
		{"two providers of one virtual name", []string{"a normal|:Depends: n, o", "n new|:Provides: v", "o new|:Provides: v", "s security|:Depends: v"}, []string{"n", "o", "s"}},
		{"a package and a provider of its name", []string{"a normal|:Depends: v, z", "v new", "z new|:Provides: v", "s security|:Depends: v"}, []string{"s", "v", "z"}},
		{"a new package of -updates with both pullers", []string{"a normal|:Depends: m", "m new-updates|:Depends: n", "n new", "s security|:Depends: m"}, []string{"n", "s"}},
		{"a foreign puller of a native package", []string{"a:armhf normal|:Depends: n", "n new"}, []string{"n"}},
		{"not a kernel package", []string{"a normal|:Depends: linux-firmware, linux-tools-6.8, linux-imagemagick", "linux-firmware new", "linux-imagemagick new", "linux-tools-6.8 new"}, nil},
	}...)

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var pkgs []depPkg
			for _, s := range c.pkgs {
				pkgs = append(pkgs, dep(s))
			}
			sim, policy, show, upgraded, all := depSimulation(pkgs)
			r := depRunner(sim, policy, upgraded).AddResult(showArgv(all...), inline(show, 0))
			o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
			if len(c.want) == 0 {
				wantStatus(t, o, result.Pass)
				wantSummary(t, o, "not counted")
				return
			}
			wantStatus(t, o, result.Fail)
			if !eq(subjects(o), c.want) {
				t.Fatalf("subjects %v, summary %s", subjects(o), o.Summary)
			}
		})
	}
}

// Only new packages of a security pocket are named as not counted.
func TestSecurityUpdatesNotCountedNames(t *testing.T) {
	sim, policy, show, upgraded, all := depSimulation([]depPkg{dep("a normal|:Depends: b, c"), dep("b new"), dep("c new-updates")})
	o := execAt(updatesProbe(t, nil), depRunner(sim, policy, upgraded).AddResult(showArgv(all...), inline(show, 0)), lists(time.Hour), t0)
	wantStatus(t, o, result.Pass)
	wantSummary(t, o, "3 other upgrade(s) pending; 1 new package(s) from a security pocket not counted, pulled in only by updates that are not security updates: b;")
}

// Without an answer that can be read and that describes exactly the packages of
// the simulation, every new security package is counted, and the check fails:
// it does not report an error.
func TestSecurityUpdatesDependencyLookupFails(t *testing.T) {
	sim, policy, show, upgraded, all := depSimulation([]depPkg{dep("a normal|:Depends: b"), dep("b new")})
	argv := showArgv(all...)
	recordA, recordB, ok := strings.Cut(strings.TrimSuffix(show, "\n"), "\n\n")
	if !ok {
		t.Fatalf("two records expected in %q", show)
	}
	join := func(records ...string) string { return strings.Join(records, "\n\n") + "\n" }
	change := func(old, new string) string {
		if !strings.Contains(recordB, old) {
			t.Fatalf("%q lacks %q", recordB, old)
		}
		return join(recordA, strings.Replace(recordB, old, new, 1))
	}
	run := func(r *fake.FakeRunner) probes.Outcome { return execAt(updatesProbe(t, nil), r, lists(time.Hour), t0) }

	// the answer as apt-cache gives it, with which b is left out
	o := run(depRunner(sim, policy, upgraded).AddResult(argv, inline(show, 0)))
	wantStatus(t, o, result.Pass)
	wantSummary(t, o, "not counted")

	results := map[string]execx.Result{
		"exit status":               {Stdout: []byte(show), ExitCode: 100},
		"truncated":                 {Stdout: []byte(show), Truncated: true},
		"signaled":                  {Stdout: []byte(show), Signaled: true, ExitCode: -1},
		"pipes cut":                 {Stdout: []byte(show), IOIncomplete: true},
		"nothing printed":           {},
		"a package is left out":     {Stdout: []byte(join(recordA))},
		"another package":           {Stdout: []byte(join(recordA, recordB, strings.Replace(recordB, "Package: b", "Package: c", 1)))},
		"a package instead":         {Stdout: []byte(change("Package: b", "Package: c"))},
		"described twice":           {Stdout: []byte(join(recordA, recordB, recordB))},
		"one twice for the other":   {Stdout: []byte(join(recordA, recordA))},
		"another version":           {Stdout: []byte(change("Version: 2", "Version: 3"))},
		"another architecture":      {Stdout: []byte(change("Architecture: amd64", "Architecture: armhf"))},
		"a continuation first":      {Stdout: []byte(" x\n" + show)},
		"a line without a field":    {Stdout: []byte(change("Description: test", "Description: test\nnonsense"))},
		"a field name with a blank": {Stdout: []byte(change("Description: test", "Description: test\nno field: x"))},
		"a field twice":             {Stdout: []byte(change("Version: 2", "Version: 2\nVersion: 2"))},
		"an unreadable relation":    {Stdout: []byte(change("Version: 2", "Version: 2\nDepends: x [amd64]"))},
		"an unreadable provides":    {Stdout: []byte(change("Version: 2", "Version: 2\nProvides: ${x}"))},
		"an empty source":           {Stdout: []byte(change("Version: 2", "Version: 2\nSource:"))},
		"an unreadable source":      {Stdout: []byte(change("Version: 2", "Version: 2\nSource: s (1) x"))},
		"an extra record, cut off":  {Stdout: []byte(join(recordA, recordB) + "\nPackage: c")},
		"html":                      {Stdout: []byte("<html>503</html>")},
	}
	wantCounted := func(t *testing.T, o probes.Outcome) {
		t.Helper()
		wantStatus(t, o, result.Fail)
		if !eq(subjects(o), []string{"b"}) || strings.Contains(o.Summary, "not counted") {
			t.Fatalf("subjects %v, summary %s", subjects(o), o.Summary)
		}
	}
	for name, res := range results {
		t.Run(name, func(t *testing.T) { wantCounted(t, run(depRunner(sim, policy, upgraded).AddResult(argv, res))) })
	}
	for name, err := range map[string]error{"not installed": execx.ErrNotFound, "not allowlisted": execx.ErrNotAllowed, "timeout": execx.ErrTimeout} {
		t.Run(name, func(t *testing.T) { wantCounted(t, run(depRunner(sim, policy, upgraded).AddError(argv, err))) })
		t.Run("dpkg-query "+name, func(t *testing.T) {
			wantCounted(t, run(depRunner(sim, policy, upgraded).AddResult(argv, inline(show, 0)).AddError(dpkgArgv, err)))
		})
	}
	// the sources of the installed packages
	for name, res := range map[string]execx.Result{
		"exit status":               {Stdout: []byte(noClash), ExitCode: 2},
		"truncated":                 {Stdout: []byte(noClash), Truncated: true},
		"signaled":                  {Stdout: []byte(noClash), Signaled: true, ExitCode: -1},
		"pipes cut":                 {Stdout: []byte(noClash), IOIncomplete: true},
		"nothing printed":           {},
		"no installed package":      {Stdout: []byte("b\t\tnot-installed\nb\t1\tconfig-files\n")},
		"the last line cut off":     {Stdout: []byte(noClash + "b\t2\tinstalled")},
		"a field too few":           {Stdout: []byte(noClash + "b\t1\n")},
		"a field too many":          {Stdout: []byte(noClash + "c\t1\tinstalled\tx\n")},
		"an unknown status":         {Stdout: []byte(noClash + "b\t1\tsomething\n")},
		"installed without source":  {Stdout: []byte(noClash + "\t1\tinstalled\n")},
		"installed without version": {Stdout: []byte(noClash + "c\t\tinstalled\n")},
	} {
		t.Run("dpkg-query "+name, func(t *testing.T) {
			wantCounted(t, run(depRunner(sim, policy, upgraded).AddResult(argv, inline(show, 0)).AddResult(dpkgArgv, res)))
		})
	}
}

// A new package whose source is installed in another version is counted: it
// may be the fix of that source under a new name. b is needed by a normal
// update in every row.
func TestSecurityUpdatesNewDependenciesSource(t *testing.T) {
	const installed, plain, named = "\tinstalled\n", "b new|:Source: s", "b new|:Source: s (7)"
	cases := []struct {
		name, pkg, dpkg string
		counted         bool
	}{
		{"the same source version", plain, "s\t2" + installed, false},
		{"an older source version installed", plain, "s\t1" + installed, true},
		{"a newer source version installed", plain, "s\t3" + installed, true},
		{"one of two installed versions differs", plain, "s\t2" + installed + "s\t1" + installed, true},
		{"one of two installed versions differs, listed first", plain, "s\t1" + installed + "s\t2" + installed, true},
		{"another source", plain, "t\t1" + installed, false},
		{"the source version of the record, installed", named, "s\t7" + installed, false},
		{"the source version of the record, not the package version", named, "s\t2" + installed, true},
		{"no Source field: the package is the source, older", "b new", "b\t1" + installed, true},
		{"no Source field: the package is the source, same", "b new", "b\t2" + installed, false},
		{"unpacked", plain, "s\t1\tunpacked\n", true},
		{"half configured", plain, "s\t1\thalf-configured\n", true},
		{"half installed", plain, "s\t1\thalf-installed\n", true},
		{"triggers awaited", plain, "s\t1\ttriggers-awaited\n", true},
		{"triggers pending", plain, "s\t1\ttriggers-pending\n", true},
		{"only configuration files left", plain, "s\t1\tconfig-files\n", false},
		{"not installed", plain, "s\t\tnot-installed\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sim, policy, show, upgraded, all := depSimulation([]depPkg{dep("a normal|:Depends: b"), dep(c.pkg)})
			r := depRunner(sim, policy, upgraded).AddResult(showArgv(all...), inline(show, 0)).AddResult(dpkgArgv, inline(noClash+c.dpkg, 0))
			o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
			if !c.counted {
				wantStatus(t, o, result.Pass)
				wantSummary(t, o, "1 new package(s) from a security pocket not counted")
				return
			}
			wantStatus(t, o, result.Fail)
			if !eq(subjects(o), []string{"b"}) {
				t.Fatalf("subjects %v", subjects(o))
			}
		})
	}
	t.Run("what such a package needs is counted too", func(t *testing.T) {
		sim, policy, show, upgraded, all := depSimulation([]depPkg{dep("a normal|:Depends: b, c"), dep("b new|:Source: s|:Depends: c"), dep("c new")})
		r := depRunner(sim, policy, upgraded).AddResult(showArgv(all...), inline(show, 0)).AddResult(dpkgArgv, inline("s\t1"+installed, 0))
		o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
		wantStatus(t, o, result.Fail)
		if !eq(subjects(o), []string{"b", "c"}) {
			t.Fatalf("subjects %v", subjects(o))
		}
	})
	t.Run("a kernel package is counted whatever its source says", func(t *testing.T) {
		sim, policy, show, upgraded, all := depSimulation([]depPkg{dep("a normal|:Depends: linux-image-1, n"), dep("linux-image-1 new|:Source: s"), dep("n new")})
		r := depRunner(sim, policy, upgraded).AddResult(showArgv(all...), inline(show, 0)).AddResult(dpkgArgv, inline("s\t2"+installed, 0))
		o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
		wantStatus(t, o, result.Fail)
		if !eq(subjects(o), []string{"linux-image-1"}) {
			t.Fatalf("subjects %v", subjects(o))
		}
	})
}

func TestSecurityUpdatesDependencyLookupBounds(t *testing.T) {
	// one normal update that needs n new packages
	many := func(n int) (sim, policy, show string, upgraded, all []string) {
		var needs []string
		var pkgs []depPkg
		for i := 0; i < n; i++ {
			needs = append(needs, fmt.Sprintf("n%04d", i))
			pkgs = append(pkgs, dep(needs[i]+" new"))
		}
		return depSimulation(append(pkgs, dep("a normal|:Depends: "+strings.Join(needs, ", "))))
	}
	// answer registers the show answer for every batch of 100 names
	answer := func(r *fake.FakeRunner, show string, all []string) {
		records := strings.SplitAfter(show, "\n\n")
		for i := 0; i < len(all); i += 100 {
			end := min(i+100, len(all))
			r.AddResult(showArgv(all[i:end]...), inline(strings.Join(records[i:end], ""), 0))
		}
	}
	for name, c := range map[string]struct {
		n, calls int
		status   result.Status
	}{
		"two batches":      {150, 5, result.Pass},
		"at the limit":     {1999, 23, result.Pass},
		"beyond the limit": {2000, 2, result.Fail},
	} {
		t.Run(name, func(t *testing.T) {
			sim, policy, show, upgraded, all := many(c.n)
			r := depRunner(sim, policy, upgraded)
			answer(r, show, all)
			wantStatus(t, execAt(updatesProbe(t, nil), r, lists(time.Hour), t0), c.status)
			if got := len(r.Calls()); got != c.calls {
				t.Fatalf("%d calls", got)
			}
		})
	}
}

// A failure of a later batch counts every package, also when the security
// update that pulls b in is only in that batch and the failed answer can be
// read but lacks its dependency.
func TestSecurityUpdatesDependencyLookupLaterBatchFails(t *testing.T) {
	pkgs := []depPkg{dep("a normal|:Depends: b"), dep("b new"), dep("z security|:Depends: b")}
	for i := 0; i < 120; i++ {
		pkgs = append(pkgs, dep(fmt.Sprintf("n%04d new-updates", i)))
	}
	sim, policy, show, upgraded, all := depSimulation(pkgs)
	records := strings.SplitAfter(show, "\n\n")
	r := depRunner(sim, policy, upgraded).
		AddResult(showArgv(all[:100]...), inline(strings.Join(records[:100], ""), 0)).
		AddResult(showArgv(all[100:]...), inline(strings.ReplaceAll(strings.Join(records[100:], ""), "Depends: b\n", ""), 100))
	o := execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
	wantStatus(t, o, result.Fail)
	if !eq(subjects(o), []string{"b", "z"}) || strings.Contains(o.Summary, "not counted") {
		t.Fatalf("subjects %v, summary %s", subjects(o), o.Summary)
	}
}

// Nothing is looked up when no package could be left out.
func TestSecurityUpdatesNoDependencyLookupWithoutNeed(t *testing.T) {
	for name, pkgs := range map[string][]string{
		"no new package":            {"a normal", "s security"},
		"a new package of -updates": {"a normal|:Depends: m", "m new-updates"},
		"a new kernel package only": {"a normal|:Depends: linux-image-1", "linux-image-1 new"},
	} {
		t.Run(name, func(t *testing.T) {
			var specs []depPkg
			for _, s := range pkgs {
				specs = append(specs, dep(s))
			}
			sim, policy, _, upgraded, _ := depSimulation(specs)
			r := depRunner(sim, policy, upgraded)
			execAt(updatesProbe(t, nil), r, lists(time.Hour), t0)
			for _, c := range r.Calls() {
				if strings.Contains(strings.Join(c.Argv, " "), " show ") {
					t.Fatalf("looked up: %v", c.Argv)
				}
			}
			if len(r.Calls()) != 2 {
				t.Fatalf("calls %+v", r.Calls())
			}
		})
	}
}
