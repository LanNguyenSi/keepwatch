package install_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/install"
)

// installAfterStart installs with watch.enabled w on a host where the watch
// service was installed before and is now stopped (so the run starts it), or
// whose watch unit file changed (updated), and where the unit reads post after
// the start. post nil means the query of the state fails.
func installAfterStart(t *testing.T, w, updated bool, post map[string]string, queryFails bool) (*rig, error) {
	t.Helper()
	r := newRig()
	s := spec(t)
	s.Watch = true
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.sd.Runner.Calls = nil
	s.Watch = w
	if updated {
		// A new unit file for a service that runs: install restarts it.
		s.Notify = true
	} else {
		r.sd.Enabled[watchUnit], r.sd.Active[watchUnit] = false, false
	}
	if !w && post != nil {
		// Nothing is started: what the unit reads is what it read all along.
		r.sd.Props[watchUnit] = post
	}
	r.afterStart = func() {
		if post != nil {
			r.sd.Props[watchUnit] = post
		}
		if queryFails {
			r.sd.Fail["show"] = execx.Result{ExitCode: 1, Stderr: []byte("no bus")}
		}
	}
	return r, r.install(t, install.InstallOptions{Spec: s, ConfigFound: true})
}

func state(active, sub, result, restarts string) map[string]string {
	return map[string]string{"ActiveState": active, "SubState": sub, "Result": result, "NRestarts": restarts}
}

// After the start install says what systemd reports, and "running" only for
// ActiveState active. watch.enabled false never judges the state, so it wins
// over what the unit reads. Every post-start state is crossed with a changed
// unit file (restart) and an unchanged one (enable --now).
func TestInstallJudgesTheWatchServiceAfterTheStart(t *testing.T) {
	cases := []struct {
		name string
		post map[string]string
		// errHas is empty when the install must succeed.
		errHas []string
	}{
		{"active", state("active", "running", "success", "0"), nil},
		{"failed after the start limit", state("failed", "failed", "exit-code", "5"),
			[]string{"is not running: it is failed", "ActiveState=failed", "Result=exit-code", "NRestarts=5", "systemctl status " + watchUnit, "journalctl -u " + watchUnit}},
		{"inactive", state("inactive", "dead", "success", "0"),
			[]string{"is not running: it is inactive", "ActiveState=inactive", "systemctl status " + watchUnit, "journalctl -u " + watchUnit}},
		{"activating in the restart wait", state("activating", "auto-restart", "exit-code", "1"),
			[]string{"is not running yet", "waits to start it again", "ActiveState=activating", "SubState=auto-restart", "journalctl -u " + watchUnit}},
		{"deactivating", state("deactivating", "stop-sigterm", "success", "0"), []string{"is not running (ActiveState=deactivating"}},
		{"no ActiveState at all", map[string]string{"ActiveState": ""}, []string{"is not running (ActiveState=,"}},
	}
	for _, c := range cases {
		for _, updated := range []bool{false, true} {
			for _, w := range []bool{true, false} {
				name := c.name + ", file updated " + boolWord(updated) + ", watch " + boolWord(w)
				r, err := installAfterStart(t, w, updated, c.post, false)
				out := r.out.String()
				if !w || len(c.errHas) == 0 {
					if err != nil {
						t.Errorf("%s: %v", name, err)
						continue
					}
				}
				if !w {
					if !strings.Contains(out, "is installed but stopped and disabled: watch.enabled is false") || strings.Contains(out, "running (") {
						t.Errorf("%s: watch.enabled false summary changed:\n%s", name, out)
					}
					continue
				}
				if len(c.errHas) == 0 {
					if want := "is enabled and running (ActiveState=active, SubState=running, Result=success, NRestarts=0): watch.enabled is true"; !strings.Contains(out, want) {
						t.Errorf("%s: summary lacks %q:\n%s", name, want, out)
					}
					continue
				}
				if !errors.Is(err, install.ErrFailed) {
					t.Errorf("%s: err = %v, want ErrFailed", name, err)
					continue
				}
				for _, h := range c.errHas {
					if !strings.Contains(err.Error(), h) {
						t.Errorf("%s: error lacks %q: %v", name, h, err)
					}
				}
				// The steps that happened are named, and the run stays written.
				if !strings.Contains(err.Error(), "already done") || !strings.Contains(err.Error(), "timers are enabled and started") {
					t.Errorf("%s: error does not say what was done: %v", name, err)
				}
				if strings.Contains(out, "enabled and running") || strings.Contains(out, "installed:") {
					t.Errorf("%s: a failed start is reported as done:\n%s", name, out)
				}
				if _, ok := r.fs.Content(unitPath(watchUnit)); !ok {
					t.Errorf("%s: the unit file is gone", name)
				}
			}
		}
	}
}

// A state that cannot be read after the start is unknown, never running: the
// install fails. With watch.enabled false nothing is asked after the stop.
func TestInstallFailsClosedWhenTheStateCannotBeRead(t *testing.T) {
	for _, updated := range []bool{false, true} {
		r, err := installAfterStart(t, true, updated, nil, true)
		if !errors.Is(err, install.ErrFailed) || !strings.Contains(err.Error(), "unknown") || !strings.Contains(err.Error(), "journalctl -u "+watchUnit) {
			t.Errorf("updated %v: err = %v", updated, err)
		}
		if strings.Contains(r.out.String(), "enabled and running") {
			t.Errorf("updated %v: says running:\n%s", updated, r.out)
		}
		_, err = installAfterStart(t, false, updated, nil, true)
		if err != nil {
			t.Errorf("updated %v, watch false: a query failure after the stop failed the install: %v", updated, err)
		}
	}
}

// A unit that reads active right after the start and is then found
// activating (it exited, systemd waits to start it again) is judged by the last
// reading, and a unit that is still activating at first but runs after a wait
// is running: install follows the state for a bounded time.
func TestInstallFollowsTheStateForABoundedTime(t *testing.T) {
	run := func(readings ...map[string]string) (*rig, int, error) {
		r := newRig()
		s := spec(t)
		s.Watch = true
		waits := 0
		r.afterStart = func() { r.sd.Props[watchUnit] = readings[0] }
		r.deps.Wait = func(_ context.Context, d time.Duration) error {
			waits++
			if waits < len(readings) {
				r.sd.Props[watchUnit] = readings[waits]
			}
			return nil
		}
		err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true})
		return r, waits, err
	}
	running := state("active", "running", "success", "0")
	crash := state("activating", "auto-restart", "exit-code", "0")
	failed := state("failed", "failed", "exit-code", "5")

	if _, _, err := run(state("activating", "start", "success", "0"), running); err != nil {
		t.Errorf("activating that becomes active: %v", err)
	}
	if _, waits, err := run(running, crash); err == nil || !strings.Contains(err.Error(), "not running yet") || waits == 0 {
		t.Errorf("active at first, activating a moment later: err = %v after %d waits", err, waits)
	}
	// failed ends the wait at once.
	if _, waits, err := run(failed, running); err == nil || waits != 0 {
		t.Errorf("failed at the first reading: err = %v after %d waits, want an error without waiting", err, waits)
	}
	// A unit that stays activating is given up on after a bounded number of waits.
	if _, waits, err := run(crash); err == nil || waits < 2 || waits > 50 {
		t.Errorf("activating throughout: err = %v after %d waits", err, waits)
	}
	// A cancelled context ends the wait with an error, not with "running".
	r := newRig()
	s := spec(t)
	s.Watch = true
	r.afterStart = func() { r.sd.Props[watchUnit] = crash }
	r.deps.Wait = func(context.Context, time.Duration) error { return context.Canceled }
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); !errors.Is(err, install.ErrFailed) {
		t.Errorf("cancelled wait: err = %v", err)
	}
}

// A watch service that failed (its start limit was reached) is reset before
// the start: systemd refuses every start of it otherwise (enable --now exits 0
// and leaves it failed). Only for the watch unit and only with watch.enabled
// true; reset-failed comes before the start.
func TestInstallResetsAFailedWatchServiceBeforeTheStart(t *testing.T) {
	reset := "systemctl reset-failed " + watchUnit
	enable := "systemctl enable --now " + watchUnit
	for _, watch := range []bool{true, false} {
		for _, pre := range []string{"failed", "inactive", "active", "activating"} {
			r := newRig()
			s := spec(t)
			s.Watch = true
			if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
				t.Fatal(err)
			}
			r.sd.Runner.Calls = nil
			r.sd.Enabled[watchUnit], r.sd.Active[watchUnit] = false, false
			r.sd.Props[watchUnit] = map[string]string{"ActiveState": pre}
			s.Watch = watch
			if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
				t.Fatalf("%s, watch %v: %v", pre, watch, err)
			}
			var got []string
			for _, l := range r.sd.Mutations() {
				if strings.Contains(l, "reset-failed") {
					got = append(got, l)
				}
			}
			want := []string(nil)
			if pre == "failed" && watch {
				want = []string{reset}
			}
			wantLines(t, pre+", watch "+boolWord(watch)+": reset-failed", got, want)
			if pre == "failed" && watch {
				m := r.sd.Mutations()
				ri, ei := indexOf(m, reset), indexOf(m, enable)
				if ri < 0 || ei < 0 || ri > ei {
					t.Errorf("reset-failed does not come before the start: %v", m)
				}
			}
		}
	}
	// The state is unknown: nothing is reset (systemd would refuse it for a
	// unit it does not know), and the start is judged afterwards.
	r := newRig()
	s := spec(t)
	s.Watch = true
	r.sd.Fail["show"] = execx.Result{ExitCode: 1, Stderr: []byte("no bus")}
	_ = r.install(t, install.InstallOptions{Spec: s, ConfigFound: true})
	for _, l := range r.sd.Mutations() {
		if strings.Contains(l, "reset-failed") {
			t.Errorf("unknown state: %s", l)
		}
	}
	// A failure of reset-failed fails the install before the start.
	r = newRig()
	s.Watch = true
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	r.sd.Runner.Calls = nil
	r.sd.Enabled[watchUnit], r.sd.Active[watchUnit] = false, false
	r.sd.Props[watchUnit] = map[string]string{"ActiveState": "failed"}
	r.sd.Fail["reset-failed"] = execx.Result{ExitCode: 1, Stderr: []byte("denied")}
	err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true})
	if !errors.Is(err, install.ErrFailed) || !strings.Contains(err.Error(), "reset-failed "+watchUnit) {
		t.Errorf("err = %v", err)
	}
	if indexOf(r.sd.Mutations(), enable) >= 0 {
		t.Errorf("the service was started after a failed reset: %v", r.sd.Mutations())
	}
}

func indexOf(lines []string, l string) int {
	for i, x := range lines {
		if x == l {
			return i
		}
	}
	return -1
}

// A dry run starts nothing and judges nothing: the state the unit reads is not
// an error.
func TestInstallDryRunDoesNotJudgeTheWatchService(t *testing.T) {
	r := newRig()
	s := spec(t)
	s.Watch = true
	r.sd.Loaded[watchUnit], r.sd.Props[watchUnit] = true, map[string]string{"ActiveState": "failed"}
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true, DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.out.String(), "would run systemctl reset-failed "+watchUnit) {
		t.Errorf("a dry run does not say it would reset the failed unit:\n%s", r.out)
	}
}

// Nothing to write and the service runs: install reads the state once and
// reports it.
func TestInstallWithUpToDateFilesReportsTheState(t *testing.T) {
	r := newRig()
	s := spec(t)
	s.Watch = true
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	waits := 0
	r.deps.Wait = func(context.Context, time.Duration) error { waits++; return nil }
	if err := r.install(t, install.InstallOptions{Spec: s, ConfigFound: true}); err != nil {
		t.Fatal(err)
	}
	if waits != 0 {
		t.Errorf("a service that was running and not started was waited for %d times", waits)
	}
	if !strings.Contains(r.out.String(), "already installed, nothing to change") || !strings.Contains(r.out.String(), "is enabled and running (ActiveState=") {
		t.Errorf("output:\n%s", r.out)
	}
}
