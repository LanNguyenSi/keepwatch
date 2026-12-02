package install_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/install"
)

const watchUnit = install.WatchService

// watchRuns are the mutating systemctl runs that name the watch service.
func watchRuns(r *rig) []string {
	var out []string
	for _, l := range r.sd.Mutations() {
		if strings.Contains(l, watchUnit) {
			out = append(out, l)
		}
	}
	return out
}

// The watch unit file is written on every install; watch.enabled (Spec.Watch)
// decides whether the service runs, and it wins over the state systemd had
// before. Every combination of the two inputs is its own case.
func TestInstallManagesTheWatchService(t *testing.T) {
	enable, disable := "systemctl enable --now "+watchUnit, "systemctl disable --now "+watchUnit
	reset := "systemctl reset-failed " + watchUnit
	before := map[string]func(r *rig){
		// No earlier install: the unit file is new and systemd does not know
		// the service.
		"absent": nil,
		"disabled and stopped": func(r *rig) {
			r.sd.Loaded[watchUnit], r.sd.Enabled[watchUnit], r.sd.Active[watchUnit] = true, false, false
		},
		"enabled and active": func(r *rig) {
			r.sd.Loaded[watchUnit], r.sd.Enabled[watchUnit], r.sd.Active[watchUnit] = true, true, true
		},
		"active but not enabled": func(r *rig) {
			r.sd.Loaded[watchUnit], r.sd.Enabled[watchUnit], r.sd.Active[watchUnit] = true, false, true
		},
		"enabled but stopped": func(r *rig) {
			r.sd.Loaded[watchUnit], r.sd.Enabled[watchUnit], r.sd.Active[watchUnit] = true, true, false
		},
		// systemd cannot be asked: the state is unknown, the step is taken.
		"query fails": func(r *rig) { r.sd.Fail["show"] = execx.Result{ExitCode: 1, Stderr: []byte("no bus")} },
		// Not enabled, in a transitional state: activating is also the wait
		// of Restart=on-failure before the next start, so all three count as
		// running. failed does not start by itself.
		"activating, not enabled":   transitional("activating"),
		"deactivating, not enabled": transitional("deactivating"),
		"reloading, not enabled":    transitional("reloading"),
		"failed, not enabled":       transitional("failed"),
	}
	want := map[string]map[bool][]string{
		"absent":                    {true: {enable}, false: nil},
		"disabled and stopped":      {true: {enable}, false: nil},
		"enabled and active":        {true: nil, false: {disable}},
		"active but not enabled":    {true: {enable}, false: {disable}},
		"enabled but stopped":       {true: {enable}, false: {disable}},
		"query fails":               {true: {enable}, false: {disable}},
		"activating, not enabled":   {true: {enable}, false: {disable}},
		"deactivating, not enabled": {true: {enable}, false: {disable}},
		"reloading, not enabled":    {true: {enable}, false: {disable}},
		// A failed unit is reset first: the start limit refuses every start of it.
		"failed, not enabled": {true: {reset, enable}, false: nil},
	}
	for name, set := range before {
		for _, watch := range []bool{true, false} {
			r := newRig()
			s := spec(t)
			s.Watch = watch
			if set != nil {
				// Installed before with the same unit files; only the state of
				// the service in systemd differs.
				if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
					t.Fatal(err)
				}
				r.fs.Log, r.sd.Runner.Calls = nil, nil
				set(r)
			}
			err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true})
			if name == "query fails" && watch {
				// The start ran, but its result cannot be read: not "running".
				if !errors.Is(err, install.ErrFailed) || !strings.Contains(err.Error(), "unknown") {
					t.Errorf("%s, watch %v: err = %v, want an unknown-state failure", name, watch, err)
				}
				wantLines(t, name+", watch "+boolWord(watch), watchRuns(r), want[name][watch])
				continue
			}
			if err != nil {
				t.Fatalf("%s, watch %v: %v\n%s", name, watch, err, r.out)
			}
			wantLines(t, name+", watch "+boolWord(watch), watchRuns(r), want[name][watch])
			if set == nil {
				if c, ok := r.fs.Content(unitPath(watchUnit)); !ok || !install.HasMarker([]byte(c)) {
					t.Errorf("%s, watch %v: the watch unit file was not written", name, watch)
				}
			}
			delete(r.sd.Fail, "show")
			if got := r.sd.Enabled[watchUnit] && r.sd.Active[watchUnit]; got != watch {
				t.Errorf("%s, watch %v: afterwards enabled and active = %v, want watch.enabled to win", name, watch, got)
			}
			if !watch && (r.sd.Enabled[watchUnit] || r.sd.Active[watchUnit]) {
				t.Errorf("%s, watch false: the service is still enabled (%v) or active (%v)", name, r.sd.Enabled[watchUnit], r.sd.Active[watchUnit])
			}
			if !strings.Contains(r.out.String(), watchUnit) || !strings.Contains(r.out.String(), "watch.enabled is "+boolWord(watch)) {
				t.Errorf("%s, watch %v: the output does not say the state of the watch service:\n%s", name, watch, r.out)
			}
			nothing := len(want[name][watch]) == 0
			if set != nil && name != "query fails" && strings.Contains(r.out.String(), "already installed, nothing to change") != nothing {
				t.Errorf("%s, watch %v: says it is already installed = %v, want %v:\n%s", name, watch, !nothing, nothing, r.out)
			}
		}
	}
}

// transitional sets the watch service to loaded, not enabled, with the
// ActiveState systemd reports, until a run changes it.
func transitional(state string) func(r *rig) {
	return func(r *rig) {
		r.sd.Loaded[watchUnit], r.sd.Enabled[watchUnit], r.sd.Active[watchUnit] = true, false, false
		r.sd.Props[watchUnit] = map[string]string{"ActiveState": state}
	}
}

func boolWord(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// A first install with watch.enabled starts the watch service after systemd
// read the new file.
func TestFirstInstallWithWatchEnabled(t *testing.T) {
	r := newRig()
	s := spec(t)
	s.Watch = true
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	wantLines(t, "systemctl", r.sd.Mutations(), []string{
		"systemctl daemon-reload",
		"systemctl enable --now keepwatch-check.timer keepwatch-report.timer",
		"systemctl enable --now " + watchUnit,
	})
	if !strings.Contains(r.out.String(), "the watch service "+watchUnit+" is enabled and running") {
		t.Errorf("output:\n%s", r.out)
	}
}

// A running watch service keeps its old unit file (a new ExecStart, a new
// binary path) until it starts again: install restarts it after an update.
func TestInstallRestartsAnUpdatedWatchService(t *testing.T) {
	type update struct {
		name   string
		change func(s *install.Spec)
	}
	updates := []update{
		{"the binary path changed", func(s *install.Spec) { s.Binary = "/usr/local/bin/keepwatch2" }},
		{"--notify was added", func(s *install.Spec) { s.Notify = true }},
	}
	states := map[string]struct {
		set  func(r *rig)
		want []string
	}{
		"enabled and active": {func(r *rig) {}, []string{"systemctl restart " + watchUnit}},
		// It was not running: enable --now starts it from the new file, a
		// restart would only start it twice.
		"disabled and stopped": {func(r *rig) { r.sd.Enabled[watchUnit], r.sd.Active[watchUnit] = false, false }, []string{"systemctl enable --now " + watchUnit}},
		"active but not enabled": {func(r *rig) { r.sd.Enabled[watchUnit] = false }, []string{
			"systemctl enable --now " + watchUnit, "systemctl restart " + watchUnit}},
		"query fails": {func(r *rig) { r.sd.Fail["show"] = execx.Result{ExitCode: 1, Stderr: []byte("no bus")} }, []string{
			"systemctl enable --now " + watchUnit, "systemctl restart " + watchUnit}},
	}
	for _, u := range updates {
		for name, st := range states {
			r := newRig()
			r.fs.AddFile("/usr/local/bin/keepwatch2", 0o755, 0, "")
			s := spec(t)
			s.Watch = true
			if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
				t.Fatal(err)
			}
			r.fs.Log, r.sd.Runner.Calls = nil, nil
			st.set(r)
			u.change(&s)
			err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true})
			if name == "query fails" {
				if !errors.Is(err, install.ErrFailed) || !strings.Contains(err.Error(), "unknown") {
					t.Errorf("%s, %s: err = %v, want an unknown-state failure", u.name, name, err)
				}
			} else if err != nil {
				t.Fatalf("%s, %s: %v\n%s", u.name, name, err, r.out)
			}
			wantLines(t, u.name+", "+name+": writes", writes(r.fs.Log), []string{
				"write " + unitPath(install.CheckService), "write " + unitPath(install.ReportService), "write " + unitPath(watchUnit),
			})
			wantLines(t, u.name+", "+name+": watch runs", watchRuns(r), st.want)
			if m := r.sd.Mutations(); len(m) == 0 || m[0] != "systemctl daemon-reload" {
				t.Errorf("%s, %s: systemd was not reloaded first: %v", u.name, name, m)
			}
		}
	}
	// A unit file removed by hand while the service ran: install writes it
	// again, and the running service restarts on it.
	r0 := newRig()
	s0 := spec(t)
	s0.Watch = true
	if err := r0.install(t, install.InstallOptions{Spec: s0, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r0.fs.Remove(unitPath(watchUnit))
	r0.sd.Runner.Calls = nil
	if err := r0.install(t, install.InstallOptions{Spec: s0, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	wantLines(t, "recreated while running", watchRuns(r0), []string{"systemctl restart " + watchUnit})

	// With watch.enabled false an updated file is written and the service is
	// stopped, not restarted.
	r := newRig()
	s := spec(t)
	s.Watch = true
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.sd.Runner.Calls = nil
	s.Watch, s.Notify = false, true
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	wantLines(t, "watch false after an update", watchRuns(r), []string{"systemctl disable --now " + watchUnit})
	if r.sd.Restarts[watchUnit] != 0 {
		t.Errorf("a watch service that watch.enabled turned off was restarted")
	}
}

// A failure of systemctl for the watch service fails the install, with the
// command in the error.
func TestInstallReportsAWatchServiceFailure(t *testing.T) {
	r := newRig()
	s := spec(t)
	s.Watch = true
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.sd.Fail["restart"] = execx.Result{ExitCode: 1, Stderr: []byte("Job failed")}
	s.Notify = true
	err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true})
	if !errors.Is(err, install.ErrFailed) || !strings.Contains(err.Error(), "restart "+watchUnit) {
		t.Errorf("err = %v", err)
	}
	// With nothing to write: the stop of a service that watch.enabled turned
	// off fails the install too.
	delete(r.sd.Fail, "restart")
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.sd.Fail["disable"] = execx.Result{ExitCode: 1, Stderr: []byte("Access denied")}
	s.Watch = false
	err = r.install(t, install.InstallOptions{Spec: s, ConfigFound: true})
	if !errors.Is(err, install.ErrFailed) || !strings.Contains(err.Error(), "disable --now "+watchUnit) {
		t.Errorf("unchanged files: err = %v", err)
	}
	if strings.Contains(r.out.String(), "already installed") {
		t.Errorf("a failed stop says it is installed:\n%s", r.out)
	}
}

// A dry run asks systemd and only says what it would run.
func TestInstallDryRunWithWatchEnabled(t *testing.T) {
	r := newRig()
	s := spec(t)
	s.Watch = true
	if err := r.install(t, install.InstallOptions{Spec: s, DryRun: true, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	if m := r.sd.Mutations(); len(m) != 0 || len(r.fs.Log) != 0 {
		t.Errorf("dry run changed something: %v %v", m, r.fs.Log)
	}
	for _, want := range []string{"would create " + unitPath(watchUnit), "would run systemctl enable --now " + watchUnit} {
		if !strings.Contains(r.out.String(), want) {
			t.Errorf("dry run output lacks %q:\n%s", want, r.out)
		}
	}
}

// uninstall stops and disables the watch service while its file is still
// there, and only then removes the file.
func TestUninstallStopsTheWatchServiceBeforeRemovingIt(t *testing.T) {
	r := newRig()
	s := spec(t)
	s.Watch = true
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.fs.Log, r.sd.Runner.Calls = nil, nil
	fileThere := false
	handle := r.sd.Runner.Handler
	r.sd.Runner.Handler = func(argv []string) (execx.Result, error) {
		if strings.Join(argv, " ") == "systemctl disable --now "+watchUnit {
			fileThere = r.fs.Exists(unitPath(watchUnit))
		}
		return handle(argv)
	}
	if err := r.uninstall(install.UninstallOptions{}); err != nil {
		t.Fatalf("%v\n%s", err, r.out)
	}
	wantLines(t, "watch runs", watchRuns(r), []string{"systemctl disable --now " + watchUnit})
	if !fileThere {
		t.Error("the watch service was disabled after its file was removed, or not at all")
	}
	if r.sd.Enabled[watchUnit] || r.sd.Active[watchUnit] {
		t.Error("the watch service is still enabled or running")
	}
	if r.fs.Exists(unitPath(watchUnit)) {
		t.Error("the watch unit file is still there")
	}

	// A failure to disable it stops the removal, so a second run finishes.
	r = newRig()
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.sd.Runner.Handler = func(argv []string) (execx.Result, error) {
		if strings.Join(argv, " ") == "systemctl disable --now "+watchUnit {
			return execx.Result{ExitCode: 1, Stderr: []byte("no bus")}, nil
		}
		return execx.Result{}, nil
	}
	r.fs.Log = nil
	if err := r.uninstall(install.UninstallOptions{}); !errors.Is(err, install.ErrFailed) {
		t.Errorf("err = %v", err)
	}
	for _, l := range r.fs.Log {
		if strings.HasPrefix(l, "remove ") {
			t.Errorf("removed a file after the watch service could not be disabled: %v", r.fs.Log)
		}
	}

	// A watch unit file that is not keepwatch's is neither stopped nor removed.
	r = newRig()
	if err := r.install(t, install.InstallOptions{ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.fs.AddFile(unitPath(watchUnit), 0o644, 0, "[Service]\nExecStart=/bin/true\n")
	r.sd.Runner.Calls = nil
	if err := r.uninstall(install.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := watchRuns(r); len(got) != 0 {
		t.Errorf("a foreign watch unit was acted on: %v", got)
	}
	if !r.fs.Exists(unitPath(watchUnit)) {
		t.Error("a foreign watch unit file was removed")
	}

	// A dry run says it.
	r = newRig()
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.sd.Runner.Calls = nil
	if err := r.uninstall(install.UninstallOptions{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.out.String(), "would run systemctl disable --now "+watchUnit) || len(r.sd.Mutations()) != 0 {
		t.Errorf("dry run: %v\n%s", r.sd.Mutations(), r.out)
	}
}

// --purge removes the files of the watch daemon in state_dir as well: the
// incidents, the audit log, the journal cursor, the login baseline (and the
// copy set aside), the lock, the requests spool and the temporary files of
// the atomic writer.
func TestPurgeRemovesTheFilesOfTheWatchDaemon(t *testing.T) {
	const req = "req-01234567890123456789-0123456789abcdef0123456789abcdef"
	setup := func() *rig {
		r := newRig()
		s := spec(t)
		s.Watch = true
		if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
			t.Fatal(err)
		}
		r.fs.AddFile(cfgPath, 0o644, 0, "state_dir: "+stateDir+"\n")
		for _, n := range []string{"incidents.json", "audit.jsonl", "cursor", "login-baseline.json", "login-baseline.json.bad", "watch.lock", ".kwtmp-0123456789abcdef"} {
			r.fs.AddFile(stateDir+"/"+n, 0o600, 0, "x")
		}
		r.fs.AddDir(stateDir+"/requests", 0o700, 0)
		r.fs.AddFile(stateDir+"/requests/"+req, 0o600, 0, "{}")
		r.fs.AddFile(stateDir+"/requests/.kwtmp-0123456789abcdef", 0o600, 0, "x")
		return r
	}
	t.Run("all of it, and the directories", func(t *testing.T) {
		r := setup()
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		if r.fs.Exists(stateDir) {
			t.Errorf("the state directory stays:\n%s", r.out)
		}
		if !strings.Contains(r.out.String(), "remove directory "+stateDir+"/requests (requests)") {
			t.Errorf("output:\n%s", r.out)
		}
	})
	t.Run("a foreign file in the spool keeps the spool and state_dir", func(t *testing.T) {
		r := setup()
		r.fs.AddFile(stateDir+"/requests/notes.txt", 0o600, 0, "mine")
		r.fs.AddFile(stateDir+"/requests/req-1", 0o600, 0, "not a request name")
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		for _, p := range []string{stateDir + "/requests/notes.txt", stateDir + "/requests/req-1", stateDir + "/requests", stateDir} {
			if !r.fs.Exists(p) {
				t.Errorf("%s was removed", p)
			}
		}
		for _, p := range []string{stateDir + "/requests/" + req, stateDir + "/cursor", stateDir + "/incidents.json"} {
			if r.fs.Exists(p) {
				t.Errorf("%s is still there", p)
			}
		}
	})
	t.Run("a spool that is a link is not followed", func(t *testing.T) {
		r := setup()
		r.fs.Remove(stateDir + "/requests/" + req)
		r.fs.Remove(stateDir + "/requests/.kwtmp-0123456789abcdef")
		r.fs.Remove(stateDir + "/requests")
		r.fs.AddDir("/srv", 0o755, 0)
		r.fs.AddDir("/srv/real", 0o700, 0)
		r.fs.AddFile("/srv/real/"+req, 0o600, 0, "{}")
		r.fs.AddSymlink(stateDir+"/requests", "/srv/real")
		if err := r.uninstall(install.UninstallOptions{Purge: true}); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		if !r.fs.Exists("/srv/real/"+req) || !r.fs.Exists(stateDir+"/requests") {
			t.Error("the link or what is behind it was removed")
		}
		if !strings.Contains(r.out.String(), "left "+stateDir+"/requests: not a directory") {
			t.Errorf("output:\n%s", r.out)
		}
	})
}
