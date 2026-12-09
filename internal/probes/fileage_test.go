package probes_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/probes"
	"github.com/LanNguyenSi/keepwatch/internal/probes/probestest"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

const backupGlob = "/home/deploy/backups/app-*.dump"

func ageProbe(t *testing.T, params map[string]any) probes.Probe {
	return prepare(t, "file_age", params)
}

// backups is a host with one backup file of the given age (and an older one).
func backups(age time.Duration) probestest.FakeFS {
	return probestest.FakeFS{Times: map[string]time.Time{
		"/home/deploy/backups/app-new.dump": t0.Add(-age),
		"/home/deploy/backups/app-old.dump": t0.Add(-age - 100*time.Hour),
	}}
}

func execAge(p probes.Probe, files probes.FS) probes.Outcome {
	return execAt(p, fake.New(nil), files, t0)
}

func TestFileAgeThresholds(t *testing.T) {
	h := time.Hour
	cases := []struct {
		name string
		age  time.Duration
		want result.Status
	}{
		{"fresh", 3 * h, result.Pass},
		{"brand new", 0, result.Pass},
		{"just below warn", 26*h - time.Second, result.Pass},
		{"at warn", 26 * h, result.Warn},
		{"between", 40 * h, result.Warn},
		{"just below fail", 50*h - time.Second, result.Warn},
		{"at fail", 50 * h, result.Fail},
		{"far above fail", 400 * h, result.Fail},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := ageProbe(t, map[string]any{"globs": []any{backupGlob}})
			o := execAge(p, backups(c.age))
			wantStatus(t, o, c.want)
			if c.want == result.Pass {
				if len(o.Evidence) != 0 {
					t.Fatalf("a pass carries evidence: %+v", o.Evidence)
				}
				wantSummary(t, o, backupGlob)
				return
			}
			if len(o.Evidence) != 1 || o.Evidence[0].Subject != backupGlob {
				t.Fatalf("evidence = %+v", o.Evidence)
			}
			d := o.Evidence[0].Detail
			if !strings.Contains(d, "/home/deploy/backups/app-new.dump") || strings.Contains(d, "app-old") {
				t.Fatalf("the detail does not name the newest file: %q", d)
			}
			if !strings.Contains(d, ageTextOf(c.age)+" old") {
				t.Fatalf("the detail does not name the age %s: %q", ageTextOf(c.age), d)
			}
		})
	}
}

func ageTextOf(d time.Duration) string {
	return fmt.Sprintf("%dh%02dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
}

func TestFileAgeCustomThresholds(t *testing.T) {
	p := ageProbe(t, map[string]any{"globs": []any{backupGlob}, "warn_hours": 2, "fail_hours": 3})
	wantStatus(t, execAge(p, backups(119*time.Minute)), result.Pass)
	wantStatus(t, execAge(p, backups(2*time.Hour)), result.Warn)
	wantStatus(t, execAge(p, backups(3*time.Hour)), result.Fail)
	// warn_hours equal to fail_hours: the fail takes the boundary
	p = ageProbe(t, map[string]any{"globs": []any{backupGlob}, "warn_hours": 5, "fail_hours": 5})
	wantStatus(t, execAge(p, backups(5*time.Hour-time.Second)), result.Pass)
	wantStatus(t, execAge(p, backups(5*time.Hour)), result.Fail)
}

func TestFileAgeNoGlobConfiguredIsSkipped(t *testing.T) {
	for name, params := range map[string]map[string]any{
		"nothing":    nil,
		"empty":      {},
		"empty list": {"globs": []any{}},
		"hours only": {"warn_hours": 1, "fail_hours": 2},
	} {
		t.Run(name, func(t *testing.T) {
			o := execAge(ageProbe(t, params), probestest.FakeFS{})
			wantStatus(t, o, result.Skipped)
			wantSummary(t, o, "no glob configured")
		})
	}
}

func TestFileAgeNewestFileDecides(t *testing.T) {
	// an old file next to a fresh one: the fresh one counts, whatever the names say
	fsys := probestest.FakeFS{Times: map[string]time.Time{
		"/b/z-old": t0.Add(-500 * time.Hour),
		"/b/a-new": t0.Add(-1 * time.Hour),
		"/b/m-mid": t0.Add(-100 * time.Hour),
	}}
	wantStatus(t, execAge(ageProbe(t, map[string]any{"globs": []any{"/b/*"}}), fsys), result.Pass)
	// two files with the same time: still a pass, one pattern, one item
	same := probestest.FakeFS{Times: map[string]time.Time{"/b/x": t0.Add(-60 * time.Hour), "/b/y": t0.Add(-60 * time.Hour)}}
	o := execAge(ageProbe(t, map[string]any{"globs": []any{"/b/*"}}), same)
	wantStatus(t, o, result.Fail)
	if len(o.Evidence) != 1 {
		t.Fatalf("evidence = %+v", o.Evidence)
	}
}

func TestFileAgeErrors(t *testing.T) {
	notRegular := func(p string) error { return fmt.Errorf("%w: %s is not a regular file", probes.ErrUnsafe, p) }
	cases := []struct {
		name string
		fs   probestest.FakeFS
		want string
	}{
		{"directory missing", probestest.FakeFS{Times: map[string]time.Time{"/elsewhere/x": t0}}, "directory /home/deploy/backups does not exist"},
		{"directory unreadable", probestest.FakeFS{Errs: map[string]error{"/home/deploy/backups": fs.ErrPermission}}, "directory /home/deploy/backups cannot be listed"},
		{"no match", probestest.FakeFS{Dirs: []string{"/home/deploy/backups"}, Times: map[string]time.Time{"/home/deploy/backups/other.txt": t0}}, "no regular file matches"},
		{"empty directory", probestest.FakeFS{Dirs: []string{"/home/deploy/backups"}}, "no regular file matches"},
		{"only a symlink", probestest.FakeFS{
			Times: map[string]time.Time{"/home/deploy/backups/app-link.dump": t0},
			Errs:  map[string]error{"/home/deploy/backups/app-link.dump": notRegular("/home/deploy/backups/app-link.dump")},
		}, "no regular file matches"},
		{"only a directory", probestest.FakeFS{
			Times: map[string]time.Time{"/home/deploy/backups/app-dir.dump": t0},
			Errs:  map[string]error{"/home/deploy/backups/app-dir.dump": notRegular("/home/deploy/backups/app-dir.dump")},
		}, "no regular file matches"},
		{"only a file that vanished", probestest.FakeFS{
			Times: map[string]time.Time{"/home/deploy/backups/app-gone.dump": t0},
			Errs:  map[string]error{"/home/deploy/backups/app-gone.dump": &fs.PathError{Op: "lstat", Path: "x", Err: fs.ErrNotExist}},
		}, "no regular file matches"},
		{"future mtime", probestest.FakeFS{Times: map[string]time.Time{"/home/deploy/backups/app-a.dump": t0.Add(time.Minute)}}, "modification time in the future"},
		{"future mtime next to a fresh file", probestest.FakeFS{Times: map[string]time.Time{
			"/home/deploy/backups/app-a.dump": t0.Add(24 * time.Hour),
			"/home/deploy/backups/app-b.dump": t0.Add(-time.Hour),
		}}, "app-a.dump has a modification time in the future"},
		{"glob failure", probestest.FakeFS{Dirs: []string{"/home/deploy/backups"}, GlobErr: errors.New("boom")}, "the pattern cannot be expanded: boom"},
		{"stat failure", probestest.FakeFS{
			Times: map[string]time.Time{"/home/deploy/backups/app-a.dump": t0},
			Errs:  map[string]error{"/home/deploy/backups/app-a.dump": errors.New("input/output error")},
		}, "app-a.dump: input/output error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := execAge(ageProbe(t, map[string]any{"globs": []any{backupGlob}}), c.fs)
			wantStatus(t, o, result.Error)
			wantSummary(t, o, backupGlob+": ")
			wantSummary(t, o, c.want)
		})
	}
}

// A future time is no age: now equal to the modification time is fine.
func TestFileAgeNowIsNotFuture(t *testing.T) {
	o := execAge(ageProbe(t, map[string]any{"globs": []any{backupGlob}}), probestest.FakeFS{Times: map[string]time.Time{"/home/deploy/backups/app-a.dump": t0}})
	wantStatus(t, o, result.Pass)
}

func TestFileAgeStaticDirectoryOfThePattern(t *testing.T) {
	cases := []struct{ glob, dir string }{
		{"/home/deploy/backups/app-*.dump", "/home/deploy/backups"},
		{"/data/*/dump.sql", "/data"},
		{"/data/db-?/dump", "/data"},
		{"/data/[ab]/dump", "/data"},
		{"/*.sql", "/"},
		{"/data/exact.sql", "/data"},
		{"/a/b*/c", "/a"},
	}
	for _, c := range cases {
		t.Run(c.glob, func(t *testing.T) {
			// nothing exists: the error names the directory the check looked at
			o := execAge(ageProbe(t, map[string]any{"globs": []any{c.glob}}), probestest.FakeFS{Errs: map[string]error{c.dir: fs.ErrNotExist}})
			wantStatus(t, o, result.Error)
			wantSummary(t, o, "directory "+c.dir+" does not exist")
		})
	}
}

func TestFileAgeSeveralGlobs(t *testing.T) {
	h := time.Hour
	fsys := probestest.FakeFS{Times: map[string]time.Time{
		"/b/db-1.dump":   t0.Add(-2 * h),   // pass
		"/c/files-1.tar": t0.Add(-30 * h),  // warn
		"/d/logs-1.tgz":  t0.Add(-100 * h), // fail
		"/e/more-1.tgz":  t0.Add(-60 * h),  // fail
	}}
	globs := func(g ...string) probes.Probe {
		a := make([]any, len(g))
		for i := range g {
			a[i] = g[i]
		}
		return ageProbe(t, map[string]any{"globs": a})
	}
	t.Run("pass and warn is warn", func(t *testing.T) {
		o := execAge(globs("/b/*", "/c/*"), fsys)
		wantStatus(t, o, result.Warn)
		if got := subjects(o); !eq(got, []string{"/c/*"}) {
			t.Fatalf("subjects = %v", got)
		}
	})
	t.Run("warn and fail is fail, evidence per failing glob, the warn carried", func(t *testing.T) {
		o := execAge(globs("/b/*", "/c/*", "/d/*", "/e/*"), fsys)
		wantStatus(t, o, result.Fail)
		if got := subjects(o); !eq(got, []string{"/d/*", "/e/*"}) {
			t.Fatalf("subjects = %v", got)
		}
		if len(o.Warnings) != 1 || o.Warnings[0].Subject != "/c/*" {
			t.Fatalf("warnings = %+v", o.Warnings)
		}
		wantSummary(t, o, "2 pattern(s)")
		wantSummary(t, o, "1 more older than 26 hour(s)")
	})
	t.Run("all pass", func(t *testing.T) {
		o := execAge(globs("/b/*"), fsys)
		wantStatus(t, o, result.Pass)
		o = execAge(globs("/b/*", "/b/db-*"), fsys)
		wantStatus(t, o, result.Pass)
		wantSummary(t, o, "2 pattern(s)")
	})
	t.Run("the pass names the glob with the oldest newest file", func(t *testing.T) {
		two := probestest.FakeFS{Times: map[string]time.Time{"/b/x": t0.Add(-2 * h), "/c/y": t0.Add(-10 * h), "/d/z": t0.Add(-5 * h)}}
		o := execAge(globs("/b/*", "/c/*", "/d/*"), two)
		wantStatus(t, o, result.Pass)
		wantSummary(t, o, "3 pattern(s)")
		wantSummary(t, o, "the oldest: /c/*, 10h00m old")
		o = execAge(globs("/c/*", "/b/*"), two)
		wantSummary(t, o, "the oldest: /c/*, 10h00m old")
	})
	t.Run("error beats fail, the failing glob is kept", func(t *testing.T) {
		o := execAge(globs("/d/*", "/missing/*", "/b/*"), fsys)
		wantStatus(t, o, result.Error)
		wantSummary(t, o, "/missing/*: directory /missing does not exist")
		wantSummary(t, o, "also found: /d/*")
		if got := subjects(o); !eq(got, []string{"/d/*"}) {
			t.Fatalf("subjects = %v", got)
		}
	})
	t.Run("error beats pass", func(t *testing.T) {
		o := execAge(globs("/b/*", "/missing/*"), fsys)
		wantStatus(t, o, result.Error)
		if len(o.Evidence) != 0 {
			t.Fatalf("evidence = %+v", o.Evidence)
		}
	})
	t.Run("every broken glob is named", func(t *testing.T) {
		o := execAge(globs("/x/*", "/y/*"), fsys)
		wantStatus(t, o, result.Error)
		wantSummary(t, o, "/x/*: directory /x does not exist")
		wantSummary(t, o, "/y/*: directory /y does not exist")
	})
}

func TestFileAgeParams(t *testing.T) {
	many := make([]any, 51)
	for i := range many {
		many[i] = fmt.Sprintf("/b/%d/*", i)
	}
	bad := map[string]map[string]any{
		"relative glob":           {"globs": []any{"backups/*.dump"}},
		"empty glob":              {"globs": []any{""}},
		"bad pattern":             {"globs": []any{"/b/[/x"}},
		"ends in a slash":         {"globs": []any{"/b/*/"}},
		"newline":                 {"globs": []any{"/b/*\n"}},
		"nul":                     {"globs": []any{"/b/\x00*"}},
		"too long":                {"globs": []any{"/" + strings.Repeat("a", 5000)}},
		"glob not a string":       {"globs": []any{1}},
		"globs not a list":        {"globs": "/b/*"},
		"twice":                   {"globs": []any{"/b/*", "/c/*", "/b/*"}},
		"too many":                {"globs": many},
		"warn above fail":         {"warn_hours": 30, "fail_hours": 20},
		"warn above default fail": {"warn_hours": 51},
		"fail below default warn": {"fail_hours": 25},
		"negative warn":           {"warn_hours": -1},
		"negative fail":           {"warn_hours": 0, "fail_hours": -1},
		"too many hours":          {"fail_hours": 87601},
		"hours string":            {"warn_hours": "26"},
		"hours float":             {"warn_hours": 26.5},
		"unknown key":             {"paths": []any{"/b/x"}},
	}
	for name, params := range bad {
		t.Run(name, func(t *testing.T) { prepareErr(t, "file_age", params) })
	}
	prepare(t, "file_age", map[string]any{"globs": []string{"/b/*"}})
	prepare(t, "file_age", map[string]any{"globs": []any{"/b/[ab]?", "/c/x"}, "warn_hours": 0, "fail_hours": 87600})
	prepare(t, "file_age", map[string]any{"warn_hours": 7, "fail_hours": 7})
	// the message names what is wrong
	err := prepareErr(t, "file_age", map[string]any{"warn_hours": 30, "fail_hours": 20})
	if !strings.Contains(err.Error(), "warn_hours (30) must not be higher than fail_hours (20)") {
		t.Fatalf("err = %v", err)
	}
	err = prepareErr(t, "file_age", map[string]any{"globs": []any{"backups/*"}})
	if !strings.Contains(err.Error(), "not an absolute pattern") {
		t.Fatalf("err = %v", err)
	}
}

func TestFileAgeNeverRunsAProgram(t *testing.T) {
	k, _ := probes.Lookup("file_age")
	if len(k.Programs()) != 0 {
		t.Fatalf("Programs = %v", k.Programs())
	}
	r := fake.New(nil)
	execAt(ageProbe(t, map[string]any{"globs": []any{backupGlob}}), r, backups(time.Hour), t0)
	if len(r.Calls()) != 0 {
		t.Fatalf("calls = %v", r.Calls())
	}
}

func TestFileAgeNeedsTheFileSystemOperations(t *testing.T) {
	// a file system without Glob, ModTime or CheckDir is an internal error, never a pass
	o := execAge(ageProbe(t, map[string]any{"globs": []any{backupGlob}}), probestest.MemFS{})
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "internal error")
}

func TestFileAgeTooManyMatches(t *testing.T) {
	times := map[string]time.Time{}
	for i := 0; i < 20001; i++ {
		times[fmt.Sprintf("/b/f%05d", i)] = t0
	}
	o := execAge(ageProbe(t, map[string]any{"globs": []any{"/b/*"}}), probestest.FakeFS{Times: times})
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "20001 entries match, more than the 20000")
	// exactly at the limit is examined
	delete(times, "/b/f00000")
	wantStatus(t, execAge(ageProbe(t, map[string]any{"globs": []any{"/b/*"}}), probestest.FakeFS{Times: times}), result.Pass)
}

func TestFileAgeStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := ageProbe(t, map[string]any{"globs": []any{backupGlob}})
	o := p.Run(ctx, &probes.Env{Runner: fake.New(nil), FS: backups(time.Hour), Now: func() time.Time { return t0 }})
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "stopped after 0 of 1")
}

func TestFileAgeManyFailingGlobsAreCut(t *testing.T) {
	times := map[string]time.Time{}
	g := make([]any, 0, 50)
	for i := 0; i < 50; i++ {
		d := fmt.Sprintf("/b%02d", i)
		times[d+"/f"] = t0.Add(-1000 * time.Hour)
		g = append(g, d+"/*")
	}
	o := execAge(ageProbe(t, map[string]any{"globs": g}), probestest.FakeFS{Times: times})
	wantStatus(t, o, result.Fail)
	if len(o.Evidence) != 50 {
		t.Fatalf("%d items", len(o.Evidence))
	}
}

// More broken patterns than maxPartialSubjects: the summary names the first
// five and counts the rest.
func TestFileAgeCausesAreCut(t *testing.T) {
	g := make([]any, 0, 7)
	for i := 0; i < 7; i++ {
		g = append(g, fmt.Sprintf("/m%d/*", i))
	}
	o := execAge(ageProbe(t, map[string]any{"globs": g}), probestest.FakeFS{})
	wantStatus(t, o, result.Error)
	for i := 0; i < 5; i++ {
		if !strings.Contains(o.Summary, fmt.Sprintf("/m%d/*", i)) {
			t.Errorf("pattern %d is not named: %s", i, o.Summary)
		}
	}
	if !strings.Contains(o.Summary, "and 2 more problems") {
		t.Errorf("no count of the rest: %s", o.Summary)
	}
	for _, hidden := range []string{"/m5/*", "/m6/*"} {
		if strings.Contains(o.Summary, hidden) {
			t.Errorf("%s is named: %s", hidden, o.Summary)
		}
	}
}

// A backup that is written while the check runs is newer than the clock reading
// at the start of the run. That is not a clock problem; only a time that is
// ahead of a reading taken after the file was examined is.
func TestFileAgeFileWrittenDuringTheRun(t *testing.T) {
	// run reads the clock from readings: the first value is the start of the
	// run, the next ones are taken after a file was examined.
	run := func(times map[string]time.Time, readings ...time.Time) probes.Outcome {
		n := 0
		env := &probes.Env{
			Runner: fake.New(nil),
			FS:     probestest.FakeFS{Times: times},
			Now: func() time.Time {
				r := readings[min(n, len(readings)-1)]
				n++
				return r
			},
		}
		return ageProbe(t, map[string]any{"globs": []any{backupGlob}}).Run(context.Background(), env)
	}
	one := func(mtime time.Time) map[string]time.Time {
		return map[string]time.Time{"/home/deploy/backups/app-a.dump": mtime}
	}
	t.Run("between the readings", func(t *testing.T) {
		o := run(one(t0.Add(5*time.Second)), t0, t0.Add(10*time.Second))
		wantStatus(t, o, result.Pass)
		wantSummary(t, o, "0h00m old")
	})
	t.Run("ahead of both readings", func(t *testing.T) {
		o := run(one(t0.Add(time.Minute)), t0, t0.Add(10*time.Second))
		wantStatus(t, o, result.Error)
		wantSummary(t, o, "modification time in the future")
	})
	// The clock can step backwards while the check runs. A file that is in the
	// past of the start of the run is judged by its age, whatever the later
	// reading says.
	t.Run("clock steps back", func(t *testing.T) {
		o := run(one(t0.Add(-30*time.Minute)), t0, t0.Add(-time.Hour))
		wantStatus(t, o, result.Pass)
		wantSummary(t, o, "0h30m old")
	})
	// A forward step of the clock lets a file that is ahead of the start of the
	// run through. It is zero seconds old, never a negative age.
	t.Run("clock steps forward", func(t *testing.T) {
		o := run(map[string]time.Time{
			"/home/deploy/backups/app-new.dump": t0.Add(24 * time.Hour),
			"/home/deploy/backups/app-old.dump": t0.Add(-100 * time.Hour),
		}, t0, t0.Add(48*time.Hour))
		wantStatus(t, o, result.Pass)
		wantSummary(t, o, "0h00m old")
		if strings.Contains(o.Summary, "-24h") {
			t.Errorf("a negative age is shown: %s", o.Summary)
		}
	})
}

// The real file system: the directory check, the regular-file filter and the
// glob work together as the check service sees them.
func TestFileAgeOnTheHostFileSystem(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	put := func(name string, age time.Duration) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(glob string) probes.Outcome {
		p := ageProbe(t, map[string]any{"globs": []any{glob}})
		return p.Run(context.Background(), &probes.Env{Runner: fake.New(nil), FS: probes.OSFS{}, Now: func() time.Time { return now }})
	}
	glob := filepath.Join(dir, "app-*.dump")

	o := run(filepath.Join(dir, "missing", "*.dump"))
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "does not exist")

	o = run(glob)
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "no regular file matches")

	// a directory and a link to a fresh file do not count
	if err := os.Mkdir(filepath.Join(dir, "app-dir.dump"), 0o700); err != nil {
		t.Fatal(err)
	}
	fresh := put("fresh.txt", time.Minute)
	if err := os.Symlink(fresh, filepath.Join(dir, "app-link.dump")); err != nil {
		t.Skipf("no symbolic links: %v", err)
	}
	o = run(glob)
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "no regular file matches")

	put("app-1.dump", 60*time.Hour)
	o = run(glob)
	wantStatus(t, o, result.Fail)
	if !strings.Contains(o.Evidence[0].Detail, filepath.Join(dir, "app-1.dump")) {
		t.Fatalf("detail = %q", o.Evidence[0].Detail)
	}
	put("app-2.dump", 30*time.Hour)
	wantStatus(t, run(glob), result.Warn)
	put("app-3.dump", time.Hour)
	wantStatus(t, run(glob), result.Pass)

	// a file as the directory of the pattern is no directory
	o = run(filepath.Join(fresh, "*.dump"))
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "cannot be listed")
}
