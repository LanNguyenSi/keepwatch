package install_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/install"
	"github.com/LanNguyenSi/keepwatch/internal/install/installtest"
	"github.com/LanNguyenSi/keepwatch/internal/redact"
)

const (
	unitDir  = "/etc/systemd/system"
	cfgPath  = "/etc/keepwatch/keepwatch.yaml"
	stateDir = "/var/lib/keepwatch"
)

type rig struct {
	fs   *installtest.MemFS
	sd   *installtest.Systemd
	out  *bytes.Buffer
	deps install.Deps
	uid  int
	// noConfig: the configuration file does not exist.
	noConfig bool
	// afterStart, when set, runs after systemd started (enable --now, start
	// or restart) the watch service: it sets the state the unit reaches.
	afterStart func()
}

// newRig is a host where install has everything it needs: the binary of
// NewMemFS and a root-owned configuration directory with the main file.
func newRig() *rig {
	r := &rig{fs: installtest.NewMemFS(), sd: installtest.NewSystemd(), out: &bytes.Buffer{}}
	r.fs.AddDir("/etc/keepwatch", 0o750, 0)
	r.fs.AddFile(cfgPath, 0o640, 0, "{}\n")
	// A start brings the watch service to a clean state: what a test set to
	// describe the state before the start is gone, and afterStart says what
	// the unit reads afterwards.
	inner := r.sd.Runner.Handler
	r.sd.Runner.Handler = func(argv []string) (execx.Result, error) {
		res, err := inner(argv)
		if len(argv) > 2 && (argv[1] == "enable" || argv[1] == "restart" || argv[1] == "start") && strings.Contains(strings.Join(argv, " "), install.WatchService) {
			delete(r.sd.Props, install.WatchService)
			if r.afterStart != nil {
				r.afterStart()
			}
		}
		return res, err
	}
	r.deps = install.Deps{FS: r.fs, Runner: r.sd.Runner, Geteuid: func() int { return r.uid }, Out: r.out,
		Wait: func(context.Context, time.Duration) error { return nil }}
	return r
}

func spec(t testing.TB) install.Spec {
	t.Helper()
	iv, err := install.ParseInterval("6h")
	if err != nil {
		t.Fatal(err)
	}
	wk, err := install.ParseWeekly("Mon 08:00")
	if err != nil {
		t.Fatal(err)
	}
	return install.Spec{Binary: "/usr/local/bin/keepwatch", ConfigPath: cfgPath, StateDir: stateDir, Interval: iv, Weekly: wk}
}

func (r *rig) install(t testing.TB, o install.InstallOptions) error {
	t.Helper()
	if o.Spec.Binary == "" {
		o.Spec = spec(t)
	}
	r.out.Reset()
	o.ConfigFound = !r.noConfig
	return install.Install(context.Background(), r.deps, o)
}

func (r *rig) uninstall(o install.UninstallOptions) error {
	r.out.Reset()
	if o.ConfigPath == "" {
		o.ConfigPath = cfgPath
	}
	if o.DefaultConfigPath == "" {
		o.DefaultConfigPath = cfgPath
	}
	if o.DefaultStateDir == "" {
		o.DefaultStateDir = stateDir
	}
	if o.StateDirOf == nil {
		o.StateDirOf = func(string) (string, bool, error) { return stateDir, true, nil }
	}
	return install.Uninstall(context.Background(), r.deps, o)
}

func wantLines(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s:\n got:\n  %s\nwant:\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func unitPath(name string) string { return unitDir + "/" + name }

// writes is the log without the entries of install's write probe (one file in
// state_dir, created and removed under a random name).
func writes(log []string) []string {
	var out []string
	for _, l := range log {
		if !strings.Contains(l, "/"+install.ProbePrefix) {
			out = append(out, l)
		}
	}
	return out
}

// probes counts the probe files the log shows created and removed.
func probes(log []string) (created, removed int) {
	for _, l := range log {
		switch {
		case strings.HasPrefix(l, "write ") && strings.Contains(l, "/"+install.ProbePrefix):
			created++
		case strings.HasPrefix(l, "remove ") && strings.Contains(l, "/"+install.ProbePrefix):
			removed++
		}
	}
	return
}

func TestFirstInstall(t *testing.T) {
	r := newRig()
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatalf("Install: %v\n%s", err, r.out)
	}
	wantLines(t, "writes", writes(r.fs.Log), []string{
		"mkdir /var/lib/keepwatch",
		"write " + unitPath(install.CheckService), "write " + unitPath(install.ReportService),
		"write " + unitPath(install.WatchService),
		"write " + unitPath(install.CheckTimer), "write " + unitPath(install.ReportTimer),
	})
	// watch.enabled is false (the zero Spec.Watch): the watch unit is written
	// and left alone, since systemd has it neither enabled nor running.
	wantLines(t, "systemctl", r.sd.Mutations(), []string{
		"systemctl daemon-reload",
		"systemctl enable --now keepwatch-check.timer keepwatch-report.timer",
	})
	if m := r.fs.Mode(stateDir); m != fs.ModeDir|0o700 {
		t.Errorf("state dir mode = %v, want 0700", m)
	}
	files, _ := install.Render(spec(t))
	for _, f := range files {
		got, ok := r.fs.Content(unitPath(f.Name))
		if !ok || got != string(f.Content) {
			t.Errorf("%s was not written as rendered", f.Name)
		}
		if m := r.fs.Mode(unitPath(f.Name)); m != 0o644 {
			t.Errorf("%s mode = %v, want 0644", f.Name, m)
		}
	}
	if !strings.Contains(r.out.String(), "installed:") {
		t.Errorf("output does not say it installed:\n%s", r.out)
	}
}

func TestSecondInstallChangesNothingAndSaysSo(t *testing.T) {
	r := newRig()
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	logs, calls := len(writes(r.fs.Log)), len(r.sd.Runner.Calls)
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatalf("second Install: %v", err)
	}
	if got := writes(r.fs.Log); len(got) != logs {
		t.Errorf("second run wrote: %v", got[logs:])
	}
	for _, l := range r.sd.Runner.Lines()[calls:] {
		if !strings.HasPrefix(l, "systemctl show ") {
			t.Errorf("second run ran %q, want only read-only queries", l)
		}
	}
	if !strings.Contains(r.out.String(), "already installed, nothing to change") {
		t.Errorf("second run does not say that nothing changed:\n%s", r.out)
	}
}

func TestInstallUpdatesAChangedScheduleAndRestartsTheTimer(t *testing.T) {
	r := newRig()
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.fs.Log = nil
	r.sd.Runner.Calls = nil
	s := spec(t)
	s.Interval, _ = install.ParseInterval("1h")
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	wantLines(t, "writes", writes(r.fs.Log), []string{"write " + unitPath(install.CheckTimer)})
	wantLines(t, "systemctl", r.sd.Mutations(), []string{
		"systemctl daemon-reload",
		"systemctl enable --now keepwatch-check.timer keepwatch-report.timer",
		"systemctl restart keepwatch-check.timer",
	})
	if got, _ := r.fs.Content(unitPath(install.CheckTimer)); !strings.Contains(got, "OnUnitActiveSec=1h\n") {
		t.Errorf("timer does not carry the new interval:\n%s", got)
	}
	if !strings.Contains(r.out.String(), "unchanged "+unitPath(install.CheckService)) {
		t.Errorf("an unchanged file is not reported as such:\n%s", r.out)
	}
}

func TestInstallEnablesTimersThatWereTurnedOff(t *testing.T) {
	cases := map[string]func(r *rig){
		"disabled but running": func(r *rig) { r.sd.Enabled[install.ReportTimer] = false },
		"enabled but stopped":  func(r *rig) { r.sd.Active[install.CheckTimer] = false },
		"query fails":          func(r *rig) { r.sd.Fail["show"] = execx.Result{ExitCode: 1, Stderr: []byte("no bus")} },
	}
	for name, off := range cases {
		r := newRig()
		if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
			t.Fatal(err)
		}
		r.fs.Log = nil
		r.sd.Runner.Calls = nil
		off(r)
		if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(writes(r.fs.Log)) != 0 {
			t.Errorf("%s: wrote %v", name, r.fs.Log)
		}
		want := []string{"systemctl enable --now keepwatch-check.timer keepwatch-report.timer"}
		if name == "query fails" {
			// The state of the watch service is unknown too, and watch.enabled
			// is false: it is stopped and disabled to be sure.
			want = append(want, "systemctl disable --now keepwatch-watch.service")
		}
		wantLines(t, name+": systemctl", r.sd.Mutations(), want)
		if strings.Contains(r.out.String(), "already installed") {
			t.Errorf("%s: says it is already installed:\n%s", name, r.out)
		}
	}
}

func TestInstallDryRunChangesNothing(t *testing.T) {
	r := newRig()
	if err := r.install(t, install.InstallOptions{DryRun: true, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	if len(r.fs.Log) != 0 {
		t.Errorf("dry run wrote: %v", r.fs.Log)
	}
	if m := r.sd.Mutations(); len(m) != 0 {
		t.Errorf("dry run ran: %v", m)
	}
	for _, want := range []string{
		"would create directory /var/lib/keepwatch (mode 0700)",
		"would create " + unitPath(install.CheckService), "would create " + unitPath(install.ReportTimer),
		"would run systemctl daemon-reload", "would run systemctl enable --now keepwatch-check.timer keepwatch-report.timer",
	} {
		if !strings.Contains(r.out.String(), want) {
			t.Errorf("dry run output lacks %q:\n%s", want, r.out)
		}
	}
	// Installed for real, a dry run is a no-op report.
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.fs.Log = nil
	if err := r.install(t, install.InstallOptions{DryRun: true, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	if len(r.fs.Log) != 0 || !strings.Contains(r.out.String(), "already installed") {
		t.Errorf("dry run after install: log %v\n%s", r.fs.Log, r.out)
	}
}

func TestInstallDryRunNeedsNoRoot(t *testing.T) {
	r := newRig()
	r.uid = 1000
	if err := r.install(t, install.InstallOptions{DryRun: true}); err != nil {
		t.Fatalf("dry run as a normal user: %v", err)
	}
	err := r.install(t, install.InstallOptions{})
	if !errors.Is(err, install.ErrRefused) || !strings.Contains(err.Error(), "as root") {
		t.Errorf("real install as a normal user: err = %v, want a refusal that says root", err)
	}
	if len(r.fs.Log) != 0 || len(r.sd.Mutations()) != 0 {
		t.Errorf("a refused install changed something: %v %v", r.fs.Log, r.sd.Mutations())
	}
}

// Without the configuration file every scheduled run would exit 3: install
// refuses, also as a dry run, and writes nothing.
func TestInstallRefusesWhenTheConfigurationIsMissing(t *testing.T) {
	for _, dry := range []bool{false, true} {
		r := newRig()
		r.noConfig = true
		err := r.install(t, install.InstallOptions{DryRun: dry})
		if !errors.Is(err, install.ErrRefused) {
			t.Fatalf("dry=%v: err = %v, want ErrRefused", dry, err)
		}
		for _, want := range []string{cfgPath, "does not exist", "keepwatch init", "install again"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("dry=%v: the message lacks %q: %v", dry, want, err)
			}
		}
		if len(r.fs.Log) != 0 || len(r.sd.Runner.Calls) != 0 {
			t.Errorf("dry=%v: a refused install did something: %v %v", dry, r.fs.Log, r.sd.Runner.Calls)
		}
	}
}

func TestInstallRefusesWhenSystemdIsNotRunning(t *testing.T) {
	r := newRig()
	r.fs.Remove("/run/systemd/system")
	err := r.install(t, install.InstallOptions{})
	if !errors.Is(err, install.ErrRefused) || !strings.Contains(err.Error(), "systemd is not running") {
		t.Fatalf("err = %v", err)
	}
	if len(r.fs.Log) != 0 {
		t.Errorf("wrote %v", r.fs.Log)
	}
	if err := r.install(t, install.InstallOptions{DryRun: true}); err != nil {
		t.Errorf("a dry run should still list the plan: %v", err)
	}
	if !strings.Contains(r.out.String(), "systemd is not running") {
		t.Errorf("dry run does not mention it:\n%s", r.out)
	}
}

// A file in the way that keepwatch did not write is never overwritten, and the
// refusal comes before the first write: the other files are not created either.
func TestInstallDoesNotOverwriteAFileWithoutTheMarker(t *testing.T) {
	r := newRig()
	const foreign = "[Unit]\nDescription=somebody else's\n"
	r.fs.AddFile(unitPath(install.ReportService), 0o644, 0, foreign)
	err := r.install(t, install.InstallOptions{ConfigFound: true})
	if !errors.Is(err, install.ErrRefused) {
		t.Fatalf("err = %v, want ErrRefused", err)
	}
	for _, want := range []string{unitPath(install.ReportService), "not written by keepwatch", "refusing to overwrite"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message lacks %q: %v", want, err)
		}
	}
	if got, _ := r.fs.Content(unitPath(install.ReportService)); got != foreign {
		t.Errorf("the foreign file was changed: %q", got)
	}
	if len(r.fs.Log) != 0 {
		t.Errorf("a refused install wrote %v", r.fs.Log)
	}
	if len(r.sd.Mutations()) != 0 {
		t.Errorf("a refused install ran %v", r.sd.Mutations())
	}
}

func TestInstallRefusesASymlinkedTarget(t *testing.T) {
	r := newRig()
	const victim = "/etc/important.conf"
	r.fs.AddFile(victim, 0o644, 0, "keep me")
	r.fs.AddSymlink(unitPath(install.CheckTimer), victim)
	err := r.install(t, install.InstallOptions{ConfigFound: true})
	if !errors.Is(err, install.ErrRefused) || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err = %v, want a refusal that names the symlink", err)
	}
	if got, _ := r.fs.Content(victim); got != "keep me" {
		t.Errorf("the link target was written: %q", got)
	}
	if len(r.fs.Log) != 0 {
		t.Errorf("wrote %v", r.fs.Log)
	}
	// A dangling link is refused as well.
	r.fs.AddSymlink(unitPath(install.CheckTimer), "/nonexistent/target")
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); !errors.Is(err, install.ErrRefused) {
		t.Errorf("dangling link: err = %v", err)
	}
}

func TestInstallRefusesWhatIsNotARegularFile(t *testing.T) {
	r := newRig()
	r.fs.AddDir(unitPath(install.CheckService), 0o755, 0)
	err := r.install(t, install.InstallOptions{})
	if !errors.Is(err, install.ErrRefused) || !strings.Contains(err.Error(), "exists and is not a regular file, refusing to replace it") {
		t.Fatalf("err = %v", err)
	}
}

func TestInstallRefusesAnUntrustedUnitDirectory(t *testing.T) {
	cases := map[string]func(r *rig){
		"symlink": func(r *rig) {
			r.fs.Remove(unitDir)
			r.fs.AddSymlink(unitDir, "/tmp/elsewhere")
		},
		"group writable": func(r *rig) { r.fs.AddDir(unitDir, 0o775, 0) },
		"foreign owner":  func(r *rig) { r.fs.AddDir(unitDir, 0o755, 1000) },
		"missing":        func(r *rig) { r.fs.Remove(unitDir) },
	}
	for name, mutate := range cases {
		r := newRig()
		mutate(r)
		err := r.install(t, install.InstallOptions{})
		if !errors.Is(err, install.ErrRefused) {
			t.Errorf("%s: err = %v, want ErrRefused", name, err)
		}
		if len(r.fs.Log) != 0 {
			t.Errorf("%s: wrote %v", name, r.fs.Log)
		}
	}
}

// While state_dir is missing only its parent can be checked. The directory
// install has just created is checked itself before anything depends on it:
// whatever is at the name then (here, what somebody put there in between) must
// pass the placement check, or the install stops before a unit is written.
func TestInstallChecksTheDirectoriesItCreated(t *testing.T) {
	swaps := map[string]struct {
		swap func(r *rig, p string)
		want string
	}{
		"owned by a user":   {func(r *rig, p string) { r.fs.AddDir(p, 0o700, 1000) }, "owned by uid 1000"},
		"writable by group": {func(r *rig, p string) { r.fs.AddDir(p, 0o770, 0) }, "writable by group or other"},
		"a symbolic link":   {func(r *rig, p string) { r.fs.AddSymlink(p, "/etc") }, "symbolic link"},
	}
	for name, c := range swaps {
		r := newRig()
		r.fs.AfterMkdir = func(p string) { c.swap(r, p) }
		err := r.install(t, install.InstallOptions{ConfigFound: true})
		if !errors.Is(err, install.ErrFailed) || !strings.Contains(err.Error(), "after creating "+stateDir) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want ErrFailed naming %q", name, err, c.want)
		}
		if len(r.sd.Mutations()) != 0 {
			t.Errorf("%s: systemctl ran after the failure: %v", name, r.sd.Mutations())
		}
		for _, n := range install.UnitNames {
			if r.fs.Exists(unitPath(n)) {
				t.Errorf("%s: %s was written although the directory it needs cannot be trusted", name, n)
			}
		}
	}
	// The directory as install makes it passes, and is created exactly once.
	r := newRig()
	made := 0
	r.fs.AfterMkdir = func(string) { made++ }
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil || made != 1 {
		t.Errorf("err = %v, %d directories created, want none and 1", err, made)
	}
}

func TestInstallChecksTheDirectoriesItDoesNotCreate(t *testing.T) {
	cases := map[string]func(r *rig){
		"config dir is a symlink": func(r *rig) { r.fs.AddSymlink("/etc/keepwatch", "/tmp/x") },
		"config dir writable":     func(r *rig) { r.fs.AddDir("/etc/keepwatch", 0o777, 0) },
		"state dir is a symlink":  func(r *rig) { r.fs.AddSymlink(stateDir, "/etc") },
		"state dir group writable": func(r *rig) {
			r.fs.AddDir(stateDir, 0o770, 0)
		},
		"state dir foreign owner": func(r *rig) { r.fs.AddDir(stateDir, 0o700, 1000) },
		"state dir parent missing": func(r *rig) {
			r.fs.Remove("/var/lib")
		},
	}
	for name, mutate := range cases {
		r := newRig()
		mutate(r)
		err := r.install(t, install.InstallOptions{ConfigFound: true})
		if !errors.Is(err, install.ErrRefused) {
			t.Errorf("%s: err = %v, want ErrRefused", name, err)
		}
		if len(r.fs.Log) != 0 || len(r.sd.Mutations()) != 0 {
			t.Errorf("%s: a refused install changed something: %v %v", name, r.fs.Log, r.sd.Mutations())
		}
	}
	// Existing, trusted directories are left as they are.
	r := newRig()
	r.fs.AddDir("/etc/keepwatch", 0o755, 0)
	r.fs.AddDir(stateDir, 0o755, 0)
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	if r.fs.Mode("/etc/keepwatch") != fs.ModeDir|0o755 || r.fs.Mode(stateDir) != fs.ModeDir|0o755 {
		t.Error("an existing directory was changed")
	}
}

func TestInstallRefusesAnInvalidSpecWithoutTouchingAnything(t *testing.T) {
	r := newRig()
	s := spec(t)
	s.StateDir = "/var/lib/kw\nReadWritePaths=/"
	err := r.install(t, install.InstallOptions{Spec: s})
	if !errors.Is(err, install.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(r.fs.Log) != 0 || len(r.sd.Runner.Calls) != 0 {
		t.Errorf("touched the host: %v %v", r.fs.Log, r.sd.Runner.Calls)
	}
}

func TestInstallReportsSystemctlFailures(t *testing.T) {
	for _, sub := range []string{"daemon-reload", "enable"} {
		r := newRig()
		r.sd.Fail[sub] = execx.Result{ExitCode: 1, Stderr: []byte("Failed to connect to bus\nsecond line")}
		err := r.install(t, install.InstallOptions{ConfigFound: true})
		if !errors.Is(err, install.ErrFailed) || !strings.Contains(err.Error(), "Failed to connect to bus") || strings.Contains(err.Error(), "second line") {
			t.Errorf("%s: err = %v", sub, err)
		}
	}
	r := newRig()
	r.sd.Runner.Handler = func([]string) (execx.Result, error) { return execx.Result{}, execx.ErrNotFound }
	if err := r.install(t, install.InstallOptions{}); !errors.Is(err, install.ErrFailed) {
		t.Errorf("systemctl missing: err = %v", err)
	}
}

func TestInstallReportsAFailedWriteAndLeavesTheRestToTheNextRun(t *testing.T) {
	r := newRig()
	r.fs.FailWrite[unitPath(install.CheckTimer)] = errors.New("disk full")
	err := r.install(t, install.InstallOptions{ConfigFound: true})
	if !errors.Is(err, install.ErrFailed) || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("err = %v", err)
	}
	if len(r.sd.Mutations()) != 0 {
		t.Errorf("systemctl ran after a failed write: %v", r.sd.Mutations())
	}
	delete(r.fs.FailWrite, unitPath(install.CheckTimer))
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatalf("the next run: %v", err)
	}
	if !r.sd.Enabled[install.CheckTimer] {
		t.Error("the next run did not finish the install")
	}
}

func TestInstallOverwritesItsOwnOlderFile(t *testing.T) {
	r := newRig()
	r.fs.AddFile(unitPath(install.CheckService), 0o644, 0, "# keepwatch-managed-unit: an older version\n[Service]\nExecStart=/old\n")
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.fs.Content(unitPath(install.CheckService)); strings.Contains(got, "/old") {
		t.Errorf("the older file was kept:\n%s", got)
	}
	if !strings.Contains(r.out.String(), "update "+unitPath(install.CheckService)) {
		t.Errorf("output does not say update:\n%s", r.out)
	}
}

func TestUninstallRemovesOnlyItsOwnFiles(t *testing.T) {
	r := newRig()
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	const foreignName = "other.service"
	r.fs.AddFile(unitPath(foreignName), 0o644, 0, "[Unit]\n")
	r.fs.Log, r.sd.Runner.Calls = nil, nil
	if err := r.uninstall(install.UninstallOptions{}); err != nil {
		t.Fatalf("Uninstall: %v\n%s", err, r.out)
	}
	wantLines(t, "systemctl", r.sd.Mutations(), []string{
		"systemctl disable --now keepwatch-check.timer", "systemctl disable --now keepwatch-report.timer",
		"systemctl disable --now keepwatch-watch.service",
		"systemctl stop keepwatch-check.service", "systemctl stop keepwatch-report.service",
		"systemctl daemon-reload",
	})
	for _, n := range install.UnitNames {
		if r.fs.Exists(unitPath(n)) {
			t.Errorf("%s is still there", n)
		}
	}
	if !r.fs.Exists(unitPath(foreignName)) {
		t.Error("a file that is not keepwatch's was removed")
	}
	for _, p := range []string{"/etc/keepwatch", stateDir} {
		if !r.fs.Exists(p) {
			t.Errorf("%s was removed without --purge", p)
		}
	}
	if !strings.Contains(r.out.String(), "kept") {
		t.Errorf("no word about config and state:\n%s", r.out)
	}
}

func TestUninstallLeavesFilesThatAreNotKeepwatchs(t *testing.T) {
	r := newRig()
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	// Somebody replaced the check service and made the report timer a link.
	const foreign = "[Service]\nExecStart=/bin/true\n"
	r.fs.AddFile(unitPath(install.CheckService), 0o644, 0, foreign)
	r.fs.AddFile("/etc/other-target", 0o644, 0, "target")
	r.fs.AddSymlink(unitPath(install.ReportTimer), "/etc/other-target")
	r.fs.Log, r.sd.Runner.Calls = nil, nil
	if err := r.uninstall(install.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if got, ok := r.fs.Content(unitPath(install.CheckService)); !ok || got != foreign {
		t.Error("the foreign service file was changed or removed")
	}
	if !r.fs.Exists(unitPath(install.ReportTimer)) {
		t.Error("the symlink was removed")
	}
	if got, _ := r.fs.Content("/etc/other-target"); got != "target" {
		t.Error("the symlink target was touched")
	}
	for _, n := range []string{install.CheckTimer, install.ReportService} {
		if r.fs.Exists(unitPath(n)) {
			t.Errorf("%s (keepwatch's) should be gone", n)
		}
	}
	for _, l := range r.sd.Mutations() {
		if strings.Contains(l, install.ReportTimer) || strings.Contains(l, install.CheckService) {
			t.Errorf("systemctl was run for a unit that is not keepwatch's: %q", l)
		}
	}
	for _, want := range []string{"left " + unitPath(install.CheckService) + ": not written by keepwatch", "left " + unitPath(install.ReportTimer) + ": it is a symlink"} {
		if !strings.Contains(r.out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
}

func TestUninstallWhenNothingIsInstalled(t *testing.T) {
	r := newRig()
	if err := r.uninstall(install.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(r.sd.Runner.Calls) != 0 || len(r.fs.Log) != 0 {
		t.Errorf("did something: %v %v", r.sd.Runner.Calls, r.fs.Log)
	}
	if !strings.Contains(r.out.String(), "nothing to remove") {
		t.Errorf("output:\n%s", r.out)
	}
}

func TestUninstallDryRun(t *testing.T) {
	r := newRig()
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.fs.Log, r.sd.Runner.Calls = nil, nil
	if err := r.uninstall(install.UninstallOptions{DryRun: true, Purge: true}); err != nil {
		t.Fatal(err)
	}
	if len(r.fs.Log) != 0 || len(r.sd.Runner.Calls) != 0 {
		t.Errorf("dry run changed or ran something: %v %v", r.fs.Log, r.sd.Runner.Calls)
	}
	if !strings.Contains(r.out.String(), "would remove "+unitPath(install.CheckService)) {
		t.Errorf("output:\n%s", r.out)
	}
}

func TestUninstallStopsWhenDisableFails(t *testing.T) {
	r := newRig()
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.fs.Log = nil
	r.sd.Fail["disable"] = execx.Result{ExitCode: 1, Stderr: []byte("boom")}
	err := r.uninstall(install.UninstallOptions{})
	if !errors.Is(err, install.ErrFailed) {
		t.Fatalf("err = %v", err)
	}
	if len(r.fs.Log) != 0 {
		t.Errorf("files were removed although the timer is still enabled: %v", r.fs.Log)
	}
}

func TestUninstallNeedsRoot(t *testing.T) {
	r := newRig()
	r.uid = 1000
	if err := r.uninstall(install.UninstallOptions{}); !errors.Is(err, install.ErrRefused) {
		t.Errorf("err = %v", err)
	}
	if err := r.uninstall(install.UninstallOptions{DryRun: true}); err != nil {
		t.Errorf("dry run: %v", err)
	}
}

func TestPurge(t *testing.T) {
	setup := func() *rig {
		r := newRig()
		if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
			t.Fatal(err)
		}
		r.fs.AddFile(cfgPath, 0o644, 0, "state_dir: "+stateDir+"\n")
		r.fs.AddDir("/etc/keepwatch/conf.d", 0o755, 0)
		r.fs.AddFile("/etc/keepwatch/conf.d/10-site.yaml", 0o644, 0, "{}\n")
		r.fs.AddFile(stateDir+"/state.json", 0o600, 0, "{}")
		r.fs.AddFile(stateDir+"/.state.json.tmp-0123456789abcdef", 0o600, 0, "x")
		return r
	}
	t.Run("removes keepwatch's own files and the directories that are then empty", func(t *testing.T) {
		r := setup()
		// Outside the two directories: untouched.
		r.fs.AddDir("/var/lib/other", 0o755, 0)
		r.fs.AddFile("/var/lib/other/state.json", 0o600, 0, "{}")
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		for _, p := range []string{cfgPath, "/etc/keepwatch/conf.d/10-site.yaml", "/etc/keepwatch/conf.d", "/etc/keepwatch", stateDir + "/state.json", stateDir} {
			if r.fs.Exists(p) {
				t.Errorf("%s is still there", p)
			}
		}
		if !r.fs.Exists("/var/lib/other/state.json") || !r.fs.Exists("/etc") {
			t.Error("purge went outside keepwatch's directories")
		}
	})
	t.Run("keeps what is not keepwatch's and the directory that holds it", func(t *testing.T) {
		r := setup()
		r.fs.AddFile("/etc/keepwatch/ntfy.token", 0o600, 0, "secret")
		r.fs.AddFile("/etc/keepwatch/conf.d/notes.txt", 0o644, 0, "mine")
		r.fs.AddFile(stateDir+"/backup.tar", 0o600, 0, "mine")
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		for _, p := range []string{"/etc/keepwatch/ntfy.token", "/etc/keepwatch/conf.d/notes.txt", stateDir + "/backup.tar", "/etc/keepwatch", "/etc/keepwatch/conf.d", stateDir} {
			if !r.fs.Exists(p) {
				t.Errorf("%s was removed", p)
			}
		}
		for _, p := range []string{cfgPath, "/etc/keepwatch/conf.d/10-site.yaml", stateDir + "/state.json", stateDir + "/.state.json.tmp-0123456789abcdef"} {
			if r.fs.Exists(p) {
				t.Errorf("%s is still there", p)
			}
		}
		if !strings.Contains(r.out.String(), "left /etc/keepwatch:") {
			t.Errorf("no word about what was left:\n%s", r.out)
		}
	})
	t.Run("never follows a link", func(t *testing.T) {
		r := setup()
		r.fs.AddFile("/etc/secret-target", 0o600, 0, "keep")
		r.fs.Remove(stateDir + "/state.json")
		r.fs.AddSymlink(stateDir+"/state.json", "/etc/secret-target")
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		if got, _ := r.fs.Content("/etc/secret-target"); got != "keep" {
			t.Error("the link target was removed")
		}
		if !r.fs.Exists(stateDir + "/state.json") {
			t.Error("a symlink named state.json was removed as if it were keepwatch's file")
		}
	})
	t.Run("refuses a state directory that is a symlink", func(t *testing.T) {
		r := setup()
		r.fs.Remove(stateDir + "/state.json")
		r.fs.Remove(stateDir + "/.state.json.tmp-0123456789abcdef")
		r.fs.Remove(stateDir)
		r.fs.AddDir("/srv", 0o755, 0)
		r.fs.AddDir("/srv/real", 0o755, 0)
		r.fs.AddFile("/srv/real/state.json", 0o600, 0, "{}")
		r.fs.AddSymlink(stateDir, "/srv/real")
		err := r.uninstall(install.UninstallOptions{Purge: true})
		if !errors.Is(err, install.ErrFailed) {
			t.Fatalf("err = %v", err)
		}
		if !r.fs.Exists("/srv/real/state.json") {
			t.Error("the file behind the link was removed")
		}
	})
	t.Run("without --purge nothing of it is touched", func(t *testing.T) {
		r := setup()
		if err := r.uninstall(install.UninstallOptions{}); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{cfgPath, "/etc/keepwatch/conf.d/10-site.yaml", stateDir + "/state.json"} {
			if !r.fs.Exists(p) {
				t.Errorf("%s was removed without --purge", p)
			}
		}
	})
	t.Run("history.json and its temporary files are keepwatch's own", func(t *testing.T) {
		r := setup()
		r.fs.AddFile(stateDir+"/history.json", 0o600, 0, "{}")
		r.fs.AddFile(stateDir+"/.history.json.tmp-0123456789abcdef", 0o600, 0, "x")
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		if r.fs.Exists(stateDir) {
			t.Errorf("the state directory stays because of the history:\n%s", r.out)
		}
	})
	t.Run("a probe file or temporary file left by a crash is keepwatch's own", func(t *testing.T) {
		r := setup()
		r.fs.AddFile(stateDir+"/"+install.ProbePrefix+"0123456789abcdef", 0o600, 0, "x")
		r.fs.AddFile(stateDir+"/.keepwatch-tmp-0123456789abcdef", 0o600, 0, "x")
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		if r.fs.Exists(stateDir) {
			t.Errorf("the state directory stays because of its own leftovers:\n%s", r.out)
		}
	})
}

// The configuration side of --purge is for a path that is provably keepwatch's:
// the default path, or the --config recorded in an installed unit. That a file
// loads as a keepwatch configuration proves nothing (an empty YAML file does).
func TestPurgeLeavesAConfigurationThatIsNotProvablyKeepwatchs(t *testing.T) {
	foreignFiles := func(r *rig) {
		r.fs.AddDir("/etc/otherapp", 0o755, 0)
		r.fs.AddFile("/etc/otherapp/otherapp.yaml", 0o644, 0, "a: 1\n")
		r.fs.AddFile("/etc/otherapp/empty.yaml", 0o644, 0, "")
		r.fs.AddFile("/etc/otherapp/daemon.json", 0o644, 0, "{}")
		r.fs.AddDir("/etc/otherapp/conf.d", 0o755, 0)
		r.fs.AddFile("/etc/otherapp/conf.d/10-site.yaml", 0o644, 0, "b: 2\n")
		r.fs.AddFile("/etc/otherapp/notes.txt", 0o644, 0, "mine")
	}
	untouched := func(t *testing.T, r *rig) {
		t.Helper()
		for _, p := range []string{"/etc/otherapp/otherapp.yaml", "/etc/otherapp/empty.yaml", "/etc/otherapp/daemon.json", "/etc/otherapp/conf.d", "/etc/otherapp/conf.d/10-site.yaml", "/etc/otherapp/notes.txt", "/etc/otherapp"} {
			if !r.fs.Exists(p) {
				t.Errorf("%s was removed", p)
			}
		}
	}
	noLoad := func(t *testing.T) func(string) (string, bool, error) {
		return func(p string) (string, bool, error) {
			t.Errorf("the configuration %s was consulted although it is not keepwatch's", p)
			return "/etc/otherapp", true, nil
		}
	}
	for _, foreign := range []string{"/etc/otherapp/otherapp.yaml", "/etc/otherapp/empty.yaml", "/etc/otherapp/daemon.json"} {
		t.Run("foreign "+foreign, func(t *testing.T) {
			r := newRig()
			if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
				t.Fatal(err)
			}
			foreignFiles(r)
			r.fs.AddFile(stateDir+"/state.json", 0o600, 0, "{}")
			err := r.uninstall(install.UninstallOptions{Purge: true, ConfigPath: foreign, ConfigExplicit: true, StateDirOf: noLoad(t)})
			if !errors.Is(err, install.ErrRefused) || !strings.Contains(err.Error(), "remove it and its conf.d by hand") {
				t.Fatalf("err = %v, want a refusal that says to remove it by hand", err)
			}
			untouched(t, r)
			if !strings.Contains(r.out.String(), "left "+foreign) {
				t.Errorf("the output does not list the file left:\n%s", r.out)
			}
			// What can be proven is still done: the units, and the state directory
			// the units recorded.
			for _, n := range install.UnitNames {
				if r.fs.Exists(unitPath(n)) {
					t.Errorf("%s was not removed", n)
				}
			}
			if r.fs.Exists(stateDir + "/state.json") {
				t.Errorf("the recorded state was not purged:\n%s", r.out)
			}
		})
	}
	t.Run("without an installed unit nothing is known: remove by hand", func(t *testing.T) {
		r := newRig()
		foreignFiles(r)
		err := r.uninstall(install.UninstallOptions{Purge: true, ConfigPath: "/etc/otherapp/otherapp.yaml", ConfigExplicit: true, StateDirOf: noLoad(t)})
		if !errors.Is(err, install.ErrRefused) || !strings.Contains(err.Error(), "by hand") {
			t.Fatalf("err = %v", err)
		}
		untouched(t, r)
		if !strings.Contains(r.out.String(), "no installed unit records a state directory") {
			t.Errorf("no word about the state directory:\n%s", r.out)
		}
	})
	t.Run("after a plain uninstall a custom --config is refused, the default path still purges", func(t *testing.T) {
		r := newRig()
		if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
			t.Fatal(err)
		}
		foreignFiles(r)
		r.fs.AddFile(cfgPath, 0o644, 0, "{}\n")
		if err := r.uninstall(install.UninstallOptions{}); err != nil {
			t.Fatal(err)
		}
		err := r.uninstall(install.UninstallOptions{Purge: true, ConfigPath: "/etc/otherapp/otherapp.yaml", ConfigExplicit: true, StateDirOf: noLoad(t)})
		if !errors.Is(err, install.ErrRefused) {
			t.Fatalf("err = %v", err)
		}
		untouched(t, r)
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("purge of the default path: %v\n%s", err, r.out)
		}
		if r.fs.Exists(cfgPath) || r.fs.Exists("/etc/keepwatch") {
			t.Errorf("the default configuration is still there:\n%s", r.out)
		}
	})
	t.Run("a unit file without the marker records nothing", func(t *testing.T) {
		r := newRig()
		foreignFiles(r)
		r.fs.AddFile(unitPath(install.CheckService), 0o644, 0, "[Service]\nExecStart=/usr/bin/x check --config /etc/otherapp/otherapp.yaml\nReadWritePaths=/etc/otherapp\n")
		err := r.uninstall(install.UninstallOptions{Purge: true, ConfigPath: "/etc/otherapp/otherapp.yaml", ConfigExplicit: true, StateDirOf: noLoad(t)})
		if !errors.Is(err, install.ErrRefused) {
			t.Fatalf("err = %v", err)
		}
		untouched(t, r)
		if !r.fs.Exists(unitPath(install.CheckService)) {
			t.Error("the foreign unit file was removed")
		}
	})
	t.Run("conf.d that is a regular file is left alone", func(t *testing.T) {
		r := newRig()
		r.fs.AddDir("/etc/keepwatch", 0o750, 0)
		r.fs.AddFile(cfgPath, 0o644, 0, "{}\n")
		r.fs.AddFile("/etc/keepwatch/conf.d", 0o644, 0, "not a directory")
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		if got, ok := r.fs.Content("/etc/keepwatch/conf.d"); !ok || got != "not a directory" {
			t.Error("the file named conf.d was removed or changed")
		}
		if !strings.Contains(r.out.String(), "left /etc/keepwatch/conf.d: not a directory") || r.fs.Exists(cfgPath) {
			t.Errorf("\n%s", r.out)
		}
		if !r.fs.Exists("/etc/keepwatch") {
			t.Error("the configuration directory was removed with a foreign entry in it")
		}
	})
	t.Run("an empty configuration path is never trusted", func(t *testing.T) {
		r := newRig()
		r.fs.AddFile(unitPath(install.CheckService), 0o644, 0, "# keepwatch-managed-unit: x\n[Service]\nExecStart=/usr/local/bin/keepwatch check\n")
		err := install.Uninstall(context.Background(), r.deps, install.UninstallOptions{Purge: true, ConfigPath: "", ConfigExplicit: true,
			DefaultConfigPath: cfgPath, DefaultStateDir: stateDir, StateDirOf: noLoad(t)})
		if !errors.Is(err, install.ErrRefused) {
			t.Errorf("a unit without --config and an empty path: err = %v", err)
		}
	})
	t.Run("dry run refuses the same and removes nothing", func(t *testing.T) {
		r := newRig()
		if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
			t.Fatal(err)
		}
		foreignFiles(r)
		r.fs.Log = nil
		err := r.uninstall(install.UninstallOptions{DryRun: true, Purge: true, ConfigPath: "/etc/otherapp/otherapp.yaml", ConfigExplicit: true, StateDirOf: noLoad(t)})
		if !errors.Is(err, install.ErrRefused) || len(r.fs.Log) != 0 {
			t.Errorf("err = %v, log = %v", err, r.fs.Log)
		}
	})
}

func TestPurgeFollowsTheConfigurationRecordedInTheUnits(t *testing.T) {
	setup := func() *rig {
		r := newRig()
		r.fs.AddDir("/srv", 0o755, 0)
		r.fs.AddDir("/srv/kw", 0o755, 0)
		r.fs.AddFile("/srv/kw/main.yaml", 0o644, 0, "{}\n")
		s := spec(t)
		s.ConfigPath, s.StateDir = "/srv/kw/main.yaml", "/srv/kw/state"
		if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
			t.Fatal(err)
		}
		r.fs.AddDir("/srv/kw/conf.d", 0o755, 0)
		r.fs.AddFile("/srv/kw/conf.d/10-site.yaml", 0o644, 0, "{}\n")
		r.fs.AddFile("/srv/kw/state/state.json", 0o600, 0, "{}")
		r.fs.AddFile("/srv/kw/other.yaml", 0o644, 0, "{}")
		// Another configuration, at the default path, is not what the units use.
		r.fs.AddDir("/etc/keepwatch", 0o750, 0)
		r.fs.AddFile(cfgPath, 0o644, 0, "{}\n")
		return r
	}
	read := func(t *testing.T) func(string) (string, bool, error) {
		return func(p string) (string, bool, error) {
			if p != "/srv/kw/main.yaml" {
				t.Errorf("the configuration %s was consulted", p)
			}
			return "/srv/kw/state", true, nil
		}
	}
	for name, explicit := range map[string]bool{"without --config": false, "with the recorded --config": true} {
		t.Run(name, func(t *testing.T) {
			r := setup()
			o := install.UninstallOptions{Purge: true, StateDirOf: read(t)}
			if explicit {
				o.ConfigPath, o.ConfigExplicit = "/srv/kw/main.yaml", true
			}
			if err := r.uninstall(o); err != nil {
				t.Fatalf("%v\n%s", err, r.out)
			}
			for _, p := range []string{"/srv/kw/main.yaml", "/srv/kw/conf.d", "/srv/kw/conf.d/10-site.yaml", "/srv/kw/state/state.json", "/srv/kw/state"} {
				if r.fs.Exists(p) {
					t.Errorf("%s is still there", p)
				}
			}
			for _, p := range []string{"/srv/kw/other.yaml", "/srv/kw", cfgPath, "/etc/keepwatch"} {
				if !r.fs.Exists(p) {
					t.Errorf("%s was removed", p)
				}
			}
		})
	}
	t.Run("of two services with different paths the check service's count", func(t *testing.T) {
		r := newRig()
		if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
			t.Fatal(err)
		}
		r.fs.AddDir("/srv", 0o755, 0)
		for unit, dir := range map[string]string{install.CheckService: "/srv/a", install.ReportService: "/srv/b", install.WatchService: "/srv/b"} {
			text, _ := r.fs.Content(unitPath(unit))
			text = strings.Replace(text, "--config "+cfgPath+"\n", "--config "+dir+"/main.yaml\n", 1)
			text = strings.Replace(text, "ReadWritePaths="+stateDir+"\n", "ReadWritePaths="+dir+"/state\n", 1)
			r.fs.AddFile(unitPath(unit), 0o644, 0, text)
		}
		for _, dir := range []string{"/srv/a", "/srv/b"} {
			r.fs.AddDir(dir, 0o755, 0)
			r.fs.AddFile(dir+"/main.yaml", 0o644, 0, "{}\n")
			r.fs.AddDir(dir+"/state", 0o700, 0)
			r.fs.AddFile(dir+"/state/state.json", 0o600, 0, "{}")
		}
		err := r.uninstall(install.UninstallOptions{Purge: true,
			StateDirOf: func(string) (string, bool, error) { return "", false, nil }})
		if err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		for _, p := range []string{"/srv/a/main.yaml", "/srv/a/state/state.json"} {
			if r.fs.Exists(p) {
				t.Errorf("%s is still there", p)
			}
		}
		for _, p := range []string{"/srv/b/main.yaml", "/srv/b/state/state.json"} {
			if !r.fs.Exists(p) {
				t.Errorf("%s was removed", p)
			}
		}
	})
	t.Run("the default path is trusted too, next to a recorded one", func(t *testing.T) {
		r := setup()
		err := r.uninstall(install.UninstallOptions{Purge: true, ConfigPath: cfgPath, ConfigExplicit: true,
			StateDirOf: func(string) (string, bool, error) { return stateDir, true, nil }})
		if err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		if r.fs.Exists(cfgPath) || !r.fs.Exists("/srv/kw/main.yaml") {
			t.Error("purge went to the wrong configuration")
		}
	})
	t.Run("an unreadable configuration falls back to what the unit recorded", func(t *testing.T) {
		r := setup()
		err := r.uninstall(install.UninstallOptions{Purge: true,
			StateDirOf: func(string) (string, bool, error) { return "", true, errors.New("bad yaml") }})
		if err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		if r.fs.Exists("/srv/kw/state/state.json") || !strings.Contains(r.out.String(), "warning: the configuration /srv/kw/main.yaml cannot be read") {
			t.Errorf("\n%s", r.out)
		}
	})
	t.Run("no configuration, no unit: the default state directory", func(t *testing.T) {
		r := newRig()
		r.fs.AddDir(stateDir, 0o700, 0)
		r.fs.AddFile(stateDir+"/state.json", 0o600, 0, "{}")
		err := r.uninstall(install.UninstallOptions{Purge: true,
			StateDirOf: func(string) (string, bool, error) { return "", false, nil }})
		if err != nil || r.fs.Exists(stateDir) || !strings.Contains(r.out.String(), "purging the default") {
			t.Errorf("err = %v\n%s", err, r.out)
		}
	})
}

// --purge acts only on paths install could have written. A recorded --config or
// ReadWritePaths outside the unit grammar, and a state_dir of the configuration
// that is not clean or is "/", are refused before anything is stopped or
// removed, at the recorded paths and at the default ones alike.
func TestPurgeRefusesAPathInstallCannotWrite(t *testing.T) {
	const config, state = "--config", "ReadWritePaths"
	for _, c := range []struct {
		name string
		// unit is the file that records value as what; empty means value is
		// the state_dir of the configuration.
		unit, what, value string
		shown             string // value as the message has it, when it differs
		explicit          bool   // --config names the default path
	}{
		{name: "relative --config", unit: install.CheckService, what: config, value: "srv/kw.yaml"},
		{name: "relative --config, --config given", unit: install.CheckService, what: config, value: "srv/kw.yaml", explicit: true},
		{name: "unclean --config", unit: install.CheckService, what: config, value: "/srv/../etc/keepwatch/keepwatch.yaml"},
		{name: "--config outside the character set", unit: install.CheckService, what: config, value: "/etc/keepwatch/$x.yaml"},
		{name: "--config with a control character", unit: install.CheckService, what: config, value: "/etc/kw\x1b.yaml", shown: `/etc/kw\x1b.yaml`},
		{name: "--config is /", unit: install.CheckService, what: config, value: "/"},
		{name: "bad --config in the report service only", unit: install.ReportService, what: config, value: "kw.yaml"},
		{name: "relative ReadWritePaths", unit: install.CheckService, what: state, value: "var/lib/keepwatch"},
		{name: "unclean ReadWritePaths", unit: install.CheckService, what: state, value: "/var/lib/keepwatch/"},
		{name: "two ReadWritePaths on one line", unit: install.CheckService, what: state, value: "/var/lib/keepwatch /srv"},
		{name: "ReadWritePaths is /", unit: install.CheckService, what: state, value: "/"},
		{name: "bad ReadWritePaths in the watch service only", unit: install.WatchService, what: state, value: "/"},
		{name: "state_dir is /", value: "/"},
		{name: "unclean state_dir", value: "/var/lib/keepwatch/.."},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig()
			if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
				t.Fatal(err)
			}
			r.fs.AddFile(stateDir+"/state.json", 0o600, 0, "{}")
			o := install.UninstallOptions{Purge: true, ConfigExplicit: c.explicit}
			named := "the configuration " + cfgPath + " sets state_dir"
			if c.unit == "" {
				o.StateDirOf = func(string) (string, bool, error) { return c.value, true, nil }
			} else {
				old := "ReadWritePaths=" + stateDir + "\n"
				now := "ReadWritePaths=" + c.value + "\n"
				if c.what == config {
					old, now = "--config "+cfgPath+"\n", "--config "+c.value+"\n"
				}
				unit, _ := r.fs.Content(unitPath(c.unit))
				if !strings.Contains(unit, old) {
					t.Fatalf("%s lacks %q", c.unit, old)
				}
				r.fs.AddFile(unitPath(c.unit), 0o644, 0, strings.Replace(unit, old, now, 1))
				named = c.unit + " records " + c.what
			}
			shown := c.value
			if c.shown != "" {
				shown = c.shown
			}
			for _, dry := range []bool{false, true} {
				r.fs.Log, r.sd.Runner.Calls = nil, nil
				o.DryRun = dry
				err := r.uninstall(o)
				if !errors.Is(err, install.ErrRefused) {
					t.Fatalf("dry run %v: err = %v, want a refusal\n%s", dry, err, r.out)
				}
				for _, want := range []string{named + ` "` + shown + `"`, `"keepwatch uninstall" without --purge removes the units`} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("dry run %v: the message lacks %q: %v", dry, want, err)
					}
				}
				if len(r.fs.Log) != 0 || len(r.sd.Runner.Calls) != 0 {
					t.Errorf("dry run %v: a refused purge did something: %v %v", dry, r.fs.Log, r.sd.Runner.Calls)
				}
			}
			// Without --purge the rule does not apply.
			o.Purge, o.DryRun = false, false
			if err := r.uninstall(o); err != nil {
				t.Fatalf("uninstall without --purge: %v\n%s", err, r.out)
			}
			for _, n := range install.UnitNames {
				if r.fs.Exists(unitPath(n)) {
					t.Errorf("%s is still there", n)
				}
			}
		})
	}
}

type failingResolver struct{ err error }

func (f failingResolver) Resolve(string) (string, error) { return "", f.err }

// wantEscaped fails when a line of text holds a character redact.Escape would
// change.
func wantEscaped(t *testing.T, text string) {
	t.Helper()
	for _, l := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if redact.Escape(l) != l {
			t.Errorf("a line holds control characters: %q", l)
		}
	}
}

// Names, values and command output reach the lines and errors of install and
// uninstall with their control characters escaped; only the line breaks between
// two problems are real.
func TestInstallAndUninstallEscapeControlCharacters(t *testing.T) {
	wantError := func(t *testing.T, err, kind error, want string) {
		t.Helper()
		if !errors.Is(err, kind) || err.Error() != want {
			t.Errorf("err = %q\nwant  %q", err, want)
		}
	}
	installed := func(t *testing.T) *rig {
		t.Helper()
		r := newRig()
		if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	t.Run("file names in the lines of purge", func(t *testing.T) {
		r := installed(t)
		r.fs.AddFile(stateDir+"/.kwtmp-a\nb", 0o600, 0, "x")
		r.fs.AddFile(stateDir+"/x\x1b[2J\u202e\u009b\x7f\ny", 0o600, 0, "mine")
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		wantEscaped(t, r.out.String())
		for _, want := range []string{
			"\nremove " + stateDir + `/.kwtmp-a\nb` + "\n",
			"\nleft " + stateDir + `: it holds entries that are not keepwatch's own (x\x1b[2J\u202e\u009b\x7f\ny)` + "\n",
		} {
			if !strings.Contains(r.out.String(), want) {
				t.Errorf("output lacks %q:\n%q", want, r.out)
			}
		}
	})
	t.Run("several problems of purge keep one line each", func(t *testing.T) {
		r := installed(t)
		r.fs.AddDir("/etc/keepwatch/conf.d", 0o755, 0)
		r.fs.FailOpenDir["/srv/a\nb"] = errors.New("boom\x1b")
		r.fs.FailOpenDir["/etc/keepwatch/conf.d"] = errors.New("no\r")
		err := r.uninstall(install.UninstallOptions{Purge: true,
			StateDirOf: func(string) (string, bool, error) { return "/srv/a\nb", true, nil }})
		wantError(t, err, install.ErrFailed, "failed: "+`/srv/a\nb: boom\x1b`+"\n"+`/etc/keepwatch/conf.d: no\r`)
	})
	t.Run("the refusal of another --config", func(t *testing.T) {
		r := installed(t)
		err := r.uninstall(install.UninstallOptions{Purge: true, ConfigPath: "/etc/o/a\nb.yaml", ConfigExplicit: true})
		if !errors.Is(err, install.ErrRefused) || !strings.Contains(err.Error(), `/etc/o/a\nb.yaml is neither`) {
			t.Errorf("err = %q", err)
		}
		wantEscaped(t, err.Error())
		if strings.Contains(err.Error(), "\n") {
			t.Errorf("one name made two lines: %q", err)
		}
		wantEscaped(t, r.out.String())
	})
	t.Run("what systemctl says", func(t *testing.T) {
		r := installed(t)
		r.sd.Fail["disable"] = execx.Result{ExitCode: 1, Stderr: []byte("a\x1b[31mb\u202e\u0085\t\nsecond")}
		err := r.uninstall(install.UninstallOptions{})
		wantError(t, err, install.ErrFailed, "failed: systemctl disable --now keepwatch-check.timer exited with status 1: "+`a\x1b[31mb\u202e\u0085\t`)
		// A long line is cut.
		r.sd.Fail["disable"] = execx.Result{ExitCode: 1, Stderr: []byte(strings.Repeat("e", 400))}
		err = r.uninstall(install.UninstallOptions{})
		wantError(t, err, install.ErrFailed, "failed: systemctl disable --now keepwatch-check.timer exited with status 1: "+strings.Repeat("e", 300)+"...")
	})
	t.Run("the state systemd reports for the watch service", func(t *testing.T) {
		r := newRig()
		r.afterStart = func() { r.sd.Props[install.WatchService] = map[string]string{"SubState": "run\x1bning"} }
		s := spec(t)
		s.Watch = true
		if err := r.install(t, install.InstallOptions{Spec: s}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		wantEscaped(t, r.out.String())
		if !strings.Contains(r.out.String(), `SubState=run\x1bning`) {
			t.Errorf("output:\n%q", r.out)
		}
	})
	t.Run("several conflicts of install keep one line each", func(t *testing.T) {
		r := newRig()
		const dir = "/etc/sys\nd"
		r.deps.UnitDir = dir
		r.fs.AddDir(dir, 0o755, 0)
		r.fs.AddFile(dir+"/"+install.CheckService, 0o644, 0, "[Unit]\n")
		r.fs.AddFile(dir+"/"+install.ReportService, 0o644, 0, "[Unit]\n")
		err := r.install(t, install.InstallOptions{})
		if !errors.Is(err, install.ErrRefused) {
			t.Fatalf("err = %v", err)
		}
		wantEscaped(t, err.Error())
		if lines := strings.Split(err.Error(), "\n"); len(lines) != 2 || !strings.Contains(lines[1], `/etc/sys\nd/`+install.ReportService) {
			t.Errorf("want one line per conflict: %q", err)
		}
	})
	t.Run("a value the unit grammar refuses", func(t *testing.T) {
		r := newRig()
		s := spec(t)
		s.StateDir = "/var/lib/a\ab"
		err := r.install(t, install.InstallOptions{Spec: s})
		wantError(t, err, install.ErrRefused, "refused: "+`state_dir "/var/lib/a\x07b": contains "\x07", only letters, digits and . _ - + @ / are allowed`)
		// A character that is not a control character stays written as before.
		s.StateDir = `/var/lib/a\b`
		err = r.install(t, install.InstallOptions{Spec: s})
		wantError(t, err, install.ErrRefused, "refused: "+`state_dir "/var/lib/a\\b": contains "\\", only letters, digits and . _ - + @ / are allowed`)
	})
	t.Run("why journalctl is refused", func(t *testing.T) {
		err := install.CheckWatchJournalctl(failingResolver{errors.New("a\nb\x1b")}, true)
		if !errors.Is(err, install.ErrRefused) || !strings.Contains(err.Error(), `(a\nb\x1b)`) {
			t.Errorf("err = %q", err)
		}
		wantEscaped(t, err.Error())
	})
}
