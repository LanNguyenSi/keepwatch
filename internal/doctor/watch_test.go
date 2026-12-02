package doctor_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LanNguyenSi/keepwatch/internal/config"
	"github.com/LanNguyenSi/keepwatch/internal/doctor"
	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/install"
)

// watchProps sets what "systemctl show" says of the watch service, on top of a
// loaded, enabled, running unit that has never failed.
func watchProps(r *rig, kv ...string) {
	r.sd.Loaded[install.WatchService] = true
	m := map[string]string{
		"UnitFileState": "enabled", "ActiveState": "active", "SubState": "running",
		"Result": "success", "ExecMainStatus": "0", "NRestarts": "0",
	}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	r.sd.Props[install.WatchService] = m
}

// watchConfig is how a configuration says what the watcher should do.
type watchConfig struct {
	name string
	set  func(t *testing.T, r *rig)
}

// absentSection is a configuration the real loader read from a file that does
// not mention watch at all.
func absentSection(t *testing.T, r *rig) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "keepwatch.yaml")
	if err := os.WriteFile(p, []byte("state_dir: "+stateDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p, config.WithOwnerOf(func(os.FileInfo) (int, error) { return 0, nil }))
	if err != nil {
		t.Skipf("the loader refuses a file in a temporary directory here: %v", err)
	}
	if cfg.Watch.Enabled {
		t.Fatal("a configuration without a watch section has watch.enabled true")
	}
	// The rest of the configuration is the rig's.
	cfg.Sources, cfg.Notify, cfg.StateDir = r.cfg.Sources, r.cfg.Notify, r.cfg.StateDir
	r.cfg = cfg
}

var watchConfigs = []watchConfig{
	{"enabled true", func(t *testing.T, r *rig) { r.cfg.Watch.Enabled = true }},
	{"enabled false", func(t *testing.T, r *rig) { r.cfg.Watch.Enabled = false }},
	{"section absent", absentSection},
}

// watchCase is one state of the watch service and what doctor says of it for
// a configuration that turns the watcher on and for one that does not.
type watchCase struct {
	name  string
	setup func(r *rig)
	// on: watch.enabled true.
	onLevel doctor.Level
	onPart  string
	// off: watch.enabled false or no section; the configuration wins over
	// the host.
	offLevel doctor.Level
	offPart  string
	// units is the number of problems of area units that the state brings
	// with it, whatever the configuration says.
	units int
}

var watchCases = []watchCase{
	{"unit file absent", func(r *rig) { r.fs.Remove(unitFile(install.WatchService)) },
		doctor.Problem, "is not installed", doctor.OK, "is not installed", 1},
	{"unit file there, not loaded", func(r *rig) { r.sd.Loaded[install.WatchService] = false },
		doctor.Problem, `has not loaded keepwatch-watch.service (load state "not-found")`, doctor.OK, "is not loaded", 0},
	{"inactive, enabled", func(r *rig) { watchProps(r, "ActiveState", "inactive", "SubState", "dead") },
		doctor.Problem, "is inactive, not active", doctor.Warn, "enabled and inactive", 0},
	{"inactive, not enabled", func(r *rig) {
		watchProps(r, "UnitFileState", "disabled", "ActiveState", "inactive", "SubState", "dead")
	},
		doctor.Problem, "is disabled, not enabled", doctor.OK, "stopped and disabled", 0},
	{"active, not enabled", func(r *rig) { watchProps(r, "UnitFileState", "disabled") },
		doctor.Problem, "is disabled, not enabled", doctor.Warn, "disabled and active", 0},
	{"active, enabled", func(r *rig) { watchProps(r) },
		doctor.OK, "is enabled and running", doctor.Warn, "enabled and active", 0},
	{"failed", func(r *rig) {
		watchProps(r, "ActiveState", "failed", "SubState", "failed", "Result", "exit-code", "ExecMainStatus", "1", "NRestarts", "4")
	}, doctor.Problem, "failed (result exit-code, exit status 1", doctor.Warn, "enabled and failed", 0},
	{"failed, not enabled", func(r *rig) {
		watchProps(r, "UnitFileState", "disabled", "ActiveState", "failed", "SubState", "failed", "Result", "exit-code", "ExecMainStatus", "1")
	}, doctor.Problem, "is disabled, not enabled", doctor.OK, "stopped and disabled", 0},
	{"activating, auto-restart", func(r *rig) {
		watchProps(r, "ActiveState", "activating", "SubState", "auto-restart", "Result", "exit-code", "ExecMainStatus", "1", "NRestarts", "2")
	}, doctor.Problem, "it is activating/auto-restart (result exit-code, 2 restarts)", doctor.Warn, "enabled and activating", 0},
	{"reads active, sub state auto-restart only", func(r *rig) { watchProps(r, "SubState", "auto-restart") },
		doctor.Problem, "reads active but is active/auto-restart with result success", doctor.Warn, "enabled and active", 0},
	{"reads active, result exit-code only", func(r *rig) { watchProps(r, "Result", "exit-code") },
		doctor.Problem, "reads active but is active/running with result exit-code", doctor.Warn, "enabled and active", 0},
	{"reads active between failures", func(r *rig) {
		watchProps(r, "SubState", "auto-restart", "Result", "exit-code")
	}, doctor.Problem, "reads active but is active/auto-restart with result exit-code", doctor.Warn, "enabled and active", 0},
}

// Every combination of what the configuration says and the state of the watch
// service is a case of its own. The configuration wins over the host: with
// watch.enabled true the service must be there, enabled and running, and with
// watch.enabled false or no watch section it must be stopped and disabled,
// whatever it was before; a disagreement is told, as a problem for the first
// and as a warning for the second.
func TestWatchServiceAgainstTheConfiguration(t *testing.T) {
	for _, wc := range watchConfigs {
		for _, c := range watchCases {
			t.Run(wc.name+"/"+c.name, func(t *testing.T) {
				r := newRig(t)
				wc.set(t, r)
				c.setup(r)
				on := r.cfg.Watch.Enabled
				rep := r.run()
				level, part := c.offLevel, c.offPart
				if on {
					level, part = c.onLevel, c.onPart
				}
				if !has(rep, level, "watch", install.WatchService, part) {
					t.Errorf("want a %v finding of area watch with %q:\n%s", level, part, dump(rep))
				}
				wantProblems, wantWarnings := c.units, 0
				switch level {
				case doctor.Problem:
					wantProblems++
				case doctor.Warn:
					wantWarnings++
				}
				if rep.Problems() != wantProblems || rep.Warnings() != wantWarnings {
					t.Errorf("want %d problem(s) and %d warning(s):\n%s", wantProblems, wantWarnings, dump(rep))
				}
			})
		}
	}
}

// The watch service has no last run: a running daemon with no start timestamp
// the oneshot rule could read is healthy, and its judgement never says that
// it has not run since the host booted.
func TestWatchServiceIsNotJudgedLikeAOneshot(t *testing.T) {
	r := newRig(t)
	r.cfg.Watch.Enabled = true
	watchProps(r, "ExecMainStartTimestamp", "")
	rep := r.run()
	if rep.Problems() != 0 || rep.Warnings() != 0 {
		t.Fatalf("an active daemon:\n%s", dump(rep))
	}
	if !has(rep, doctor.OK, "watch", install.WatchService, "is enabled and running") {
		t.Errorf("no ok line:\n%s", dump(rep))
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Message, "has not run since the host booted") && strings.Contains(f.Message, install.WatchService) {
			t.Errorf("the oneshot rule is applied to the watch service: %+v", f)
		}
	}
	// The check service keeps its rule.
	r.sd.Props[install.CheckService] = map[string]string{"ExecMainStartTimestamp": ""}
	if rep := r.run(); !has(rep, doctor.Warn, "last run", install.CheckService, "has not run since the host booted") {
		t.Errorf("the check service lost its rule:\n%s", dump(rep))
	}
}

// NRestarts is judged next to the state: up to the threshold nothing is said,
// above it a warning, and a count that is not a number is a warning too.
func TestWatchServiceRestarts(t *testing.T) {
	for _, tc := range []struct {
		n     string
		warn  bool
		parts []string
	}{
		{"0", false, nil},
		{"", false, nil}, // a systemd that does not report it
		{"5", false, nil},
		{"6", true, []string{"restarted 6 times", "since the service was last started or reset", "more than 5"}},
		{"400", true, []string{"restarted 400 times"}},
		{"many", true, []string{"cannot read the number of restarts", `"many"`}},
	} {
		t.Run("NRestarts "+tc.n, func(t *testing.T) {
			r := newRig(t)
			r.cfg.Watch.Enabled = true
			watchProps(r, "NRestarts", tc.n)
			rep := r.run()
			if rep.Problems() != 0 {
				t.Fatalf("a running daemon is not a problem:\n%s", dump(rep))
			}
			if got := has(rep, doctor.Warn, "watch", append([]string{install.WatchService}, tc.parts...)...); got != tc.warn {
				t.Errorf("warning = %v, want %v:\n%s", got, tc.warn, dump(rep))
			}
			if !tc.warn && rep.Warnings() != 0 {
				t.Errorf("no warning wanted:\n%s", dump(rep))
			}
			if !has(rep, doctor.OK, "watch", "is enabled and running") {
				t.Errorf("the state itself is ok:\n%s", dump(rep))
			}
		})
	}
}

// systemd that cannot be asked about the watch service: with the watcher
// turned on it is a problem, with it turned off a warning, and with the file
// missing nothing beyond "not installed" is said.
func TestWatchServiceCannotBeAsked(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		r := newRig(t)
		r.cfg.Watch.Enabled = true
		r.sd.Fail["show"] = execx.Result{ExitCode: 1, Stderr: []byte("boom")}
		rep := r.run()
		if !has(rep, doctor.Problem, "watch", "watch.enabled is true", "cannot ask systemd about "+install.WatchService, "boom") {
			t.Errorf("\n%s", dump(rep))
		}
	})
	t.Run("disabled", func(t *testing.T) {
		r := newRig(t)
		r.sd.Fail["show"] = execx.Result{ExitCode: 1, Stderr: []byte("boom")}
		rep := r.run()
		if !has(rep, doctor.Warn, "watch", "watch.enabled is false", "cannot tell whether the watcher runs", "boom") {
			t.Errorf("\n%s", dump(rep))
		}
	})
}

// A watch service that systemd loaded from another file, or merged with a
// drop-in, is judged like the other services.
func TestWatchServiceLoadedUnitIsJudged(t *testing.T) {
	r := newRig(t)
	r.cfg.Watch.Enabled = true
	watchProps(r, "NeedDaemonReload", "yes")
	if rep := r.run(); !has(rep, doctor.Problem, "units", install.WatchService, "has not reloaded") {
		t.Errorf("\n%s", dump(rep))
	}
}

func TestJournalctlIsCheckedWhenWatchIsEnabled(t *testing.T) {
	t.Run("found", func(t *testing.T) {
		r := newRig(t)
		r.cfg.Watch.Enabled = true
		watchProps(r)
		rep := r.run()
		if !has(rep, doctor.OK, "programs", "journalctl is found (/usr/bin/journalctl)") || rep.Problems() != 0 {
			t.Errorf("\n%s", dump(rep))
		}
	})
	t.Run("missing", func(t *testing.T) {
		r := newRig(t)
		r.cfg.Watch.Enabled = true
		watchProps(r)
		r.missing["journalctl"] = fmt.Errorf("%w: journalctl", execx.ErrNotFound)
		rep := r.run()
		if !has(rep, doctor.Problem, "programs", "watch.enabled is true", "journalctl is not installed") || rep.Problems() != 1 {
			t.Errorf("\n%s", dump(rep))
		}
	})
	t.Run("refused", func(t *testing.T) {
		d := newWatchResolverRig(t, resolver{"journalctl": fmt.Errorf("%w: journalctl (resolves to /tmp/x)", execx.ErrNotAllowed)})
		if rep := d.run(); !has(rep, doctor.Problem, "programs", "the execution layer refuses journalctl", "resolves to /tmp/x") || rep.Problems() != 1 {
			t.Errorf("\n%s", dump(rep))
		}
	})
	// The resolver of the checks does not allow journalctl (as in production):
	// the resolver of the daemon answers, and both of its answers are pinned.
	t.Run("not allowed by the resolver of the checks: the daemon resolver finds it", func(t *testing.T) {
		defer doctor.SetDaemonResolver(resolver{})()
		r := newRig(t)
		r.cfg.Watch.Enabled = true
		watchProps(r)
		r.missing["journalctl"] = fmt.Errorf("%w: journalctl", execx.ErrNotAllowed)
		rep := r.run()
		if !has(rep, doctor.OK, "programs", "journalctl is found (/usr/bin/journalctl)") || rep.Problems() != 0 {
			t.Errorf("\n%s", dump(rep))
		}
	})
	t.Run("not allowed by the resolver of the checks: the daemon resolver does not find it", func(t *testing.T) {
		defer doctor.SetDaemonResolver(resolver{"journalctl": fmt.Errorf("%w: journalctl", execx.ErrNotFound)})()
		r := newRig(t)
		r.cfg.Watch.Enabled = true
		watchProps(r)
		r.missing["journalctl"] = fmt.Errorf("%w: journalctl", execx.ErrNotAllowed)
		rep := r.run()
		if !has(rep, doctor.Problem, "programs", "watch.enabled is true", "journalctl is not installed") || rep.Problems() != 1 {
			t.Errorf("\n%s", dump(rep))
		}
	})
	for _, wc := range []watchConfig{watchConfigs[1], watchConfigs[2]} {
		t.Run("not asked with "+wc.name, func(t *testing.T) {
			r := newRig(t)
			wc.set(t, r)
			r.missing["journalctl"] = fmt.Errorf("%w: journalctl", execx.ErrNotFound)
			rep := r.run()
			for _, f := range rep.Findings {
				if strings.Contains(f.Message, "journalctl") && f.Area == "programs" {
					t.Errorf("journalctl is judged without the watcher: %+v", f)
				}
			}
			if rep.Problems() != 0 {
				t.Errorf("\n%s", dump(rep))
			}
		})
	}
}

// newWatchResolverRig is a healthy host with the watcher on, whose watch
// resolver answers as given.
func newWatchResolverRig(t *testing.T, w resolver) *watchRig {
	t.Helper()
	r := newRig(t)
	r.cfg.Watch.Enabled = true
	watchProps(r)
	return &watchRig{r, w}
}

type watchRig struct {
	*rig
	w resolver
}

func (w *watchRig) run() doctor.Report {
	return doctor.Run(context.Background(), doctor.Deps{
		ConfigPath: w.configPath, LoadConfig: w.load, Resolver: w.missing, WatchResolver: w.w, Runner: w.sd.Runner,
		FS: w.fs, Geteuid: func() int { return w.uid }, State: func(string) doctor.StateStatus { return w.state },
	})
}

// The notify drift check covers the watch unit, with the words of a daemon.
func TestWatchUnitNotifyDrift(t *testing.T) {
	t.Run("configured, unit without --notify", func(t *testing.T) {
		r := newRig(t)
		editUnit(r, install.WatchService, " --notify", "")
		rep := r.run()
		if !has(rep, doctor.Problem, "units", "notify.ntfy is configured", install.WatchService, "without --notify", "records incidents and nobody is told") {
			t.Errorf("\n%s", dump(rep))
		}
	})
	t.Run("not configured, unit with --notify", func(t *testing.T) {
		r := newRig(t)
		r.cfg.Notify.Ntfy = nil
		rep := r.run()
		if !has(rep, doctor.Problem, "units", install.WatchService, "runs with --notify, but notify.ntfy is not configured", "exits 3 at start", "until the start limit", "ends failed") {
			t.Errorf("\n%s", dump(rep))
		}
	})
}
