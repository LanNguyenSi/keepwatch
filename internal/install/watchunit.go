package install

import (
	"context"
	"fmt"
	"time"
)

// watchUnit brings the watch service to the state Spec.Watch asks for, after
// its unit file was written and systemd reloaded. It returns whether it ran
// (or, with a dry run, would run) a command. run is Install's runner, so a
// dry run only reports.
//
// The unit file is written on every install; what watch.enabled decides is
// whether the service runs:
//
//   - want true: a service that systemd reports as failed is reset first
//     (reset-failed): a unit that the start limit stopped is refused by every
//     start until its failed state is cleared, and the new file or the
//     configuration may be the repair. A service that is not both enabled and
//     active is enabled and started (enable --now). A service whose unit file this run wrote
//     (created or updated) is restarted when it was running, because a running
//     service keeps the old file (a new ExecStart, a new binary path) until it
//     starts again. One that was not running starts from the new file.
//   - want false: a service that is enabled, or whose ActiveState is anything
//     but inactive or failed, is stopped and disabled (disable --now). A
//     transitional state counts as running: activating is also the wait of
//     Restart=on-failure before the next start, deactivating and reloading
//     belong to a unit that is up. watch.enabled wins over what systemd had
//     before.
//
// When systemd cannot be asked, the state is unknown and the step is taken
// anyway: with want true enable --now (and a restart after an update), with
// want false disable --now. Both are harmless on a service that is already in
// that state, and the alternative would leave a watcher running that the
// configuration turned off.
func (d Deps) watchUnit(ctx context.Context, run func(args ...string) error, want, updated bool) (bool, error) {
	st, qerr := d.QueryTimer(ctx, WatchService)
	known := qerr == nil
	acted := false
	if !want {
		// A failed query leaves an empty ActiveState, which stopped does not
		// accept, so an unknown state is stopped and disabled too.
		if !st.Enabled() && stopped(st.ActiveState) {
			return false, nil
		}
		return true, run("disable", "--now", WatchService)
	}
	// A failed query leaves the zero state, which is neither enabled nor
	// active, so an unknown state is enabled and started here too.
	if !st.Enabled() || !st.Active() {
		acted = true
		// Only for a state systemd reports as failed, and only for this unit.
		// An unknown state skips it: reset-failed on a unit systemd does not
		// know is an error, and the check after the start catches a unit that
		// is still stopped.
		if known && st.ActiveState == "failed" {
			if err := run("reset-failed", WatchService); err != nil {
				return acted, err
			}
		}
		if err := run("enable", "--now", WatchService); err != nil {
			return acted, err
		}
	}
	if updated && (!known || st.Active()) {
		acted = true
		if err := run("restart", WatchService); err != nil {
			return acted, err
		}
	}
	return acted, nil
}

// stopped reports whether an ActiveState means the unit does not run and will
// not start by itself: inactive or failed. Every other state (active,
// activating, deactivating, reloading, an unknown or empty value) counts as
// running.
func stopped(activeState string) bool {
	return activeState == "inactive" || activeState == "failed"
}

// WatchState is what systemd says about the watch service.
type WatchState struct {
	ActiveState string
	SubState    string
	Result      string
	NRestarts   string
}

// Running reports whether the service runs: ActiveState active, and nothing
// else (activating includes the wait before an automatic restart, and is-active
// can read active during it).
func (s WatchState) Running() bool { return s.ActiveState == "active" }

func (s WatchState) String() string {
	return fmt.Sprintf("ActiveState=%s, SubState=%s, Result=%s, NRestarts=%s", s.ActiveState, s.SubState, s.Result, s.NRestarts)
}

// QueryWatch asks systemd (read-only) about the watch service.
func (d Deps) QueryWatch(ctx context.Context) (WatchState, error) {
	v, err := Show(ctx, d.Runner, WatchService, "ActiveState", "SubState", "Result", "NRestarts")
	if err != nil {
		return WatchState{}, err
	}
	return WatchState{ActiveState: v["ActiveState"], SubState: v["SubState"], Result: v["Result"], NRestarts: v["NRestarts"]}, nil
}

// The wait after a start. systemctl enable --now and restart return once the
// process is forked (Type=simple), and a watcher that cannot start (an invalid
// configuration, a state_dir it cannot use) exits within milliseconds: it then
// reads activating (auto-restart) for the 10 seconds of RestartSec, and failed
// when the start limit was reached. Install follows the state for
// watchSettle, polling every watchPoll, and judges the last reading; a service
// that reads failed or inactive ends the wait at once, so an install that
// starts the watch service always takes the full two seconds when it works.
// Two seconds is long enough for the first exit to show. A crash later than that is not install's to catch: the service
// restarts itself and doctor reports it.
const (
	watchSettle = 2 * time.Second
	watchPoll   = 200 * time.Millisecond
)

func (d Deps) wait(ctx context.Context, t time.Duration) error {
	if d.Wait != nil {
		return d.Wait(ctx, t)
	}
	timer := time.NewTimer(t)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// settleWatch reads the state of the watch service after install started or
// restarted it (settle true) or found it running (settle false), and returns
// an error unless the service runs. It fails closed: a state that cannot be
// read is an error, never "running". Every state but active is an error,
// activating included: with Type=simple the process was forked already, so a
// unit still activating after the wait has exited and waits to be started
// again, which is a service that crashes, not one that is about to run; an
// exit status of 0 would tell a script that the watcher works.
func (d Deps) settleWatch(ctx context.Context, settle bool) (WatchState, error) {
	var st WatchState
	for waited := time.Duration(0); ; waited += watchPoll {
		var err error
		st, err = d.QueryWatch(ctx)
		if err != nil {
			return st, failed("the state of the watch service %s is unknown after the start (%v); check it with \"systemctl status %s\" and \"journalctl -u %s\"", WatchService, err, WatchService, WatchService)
		}
		if !settle || waited >= watchSettle || st.ActiveState == "failed" || st.ActiveState == "inactive" {
			break
		}
		if err := d.wait(ctx, watchPoll); err != nil {
			return st, failed("waiting for the watch service %s: %v", WatchService, err)
		}
	}
	if st.Running() {
		return st, nil
	}
	hint := fmt.Sprintf("see \"systemctl status %s\" and \"journalctl -u %s\" for the reason", WatchService, WatchService)
	switch st.ActiveState {
	case "activating":
		return st, failed("the watch service %s is not running yet: it exited and systemd waits to start it again (%s); %s", WatchService, st, hint)
	case "failed", "inactive":
		return st, failed("the watch service %s is not running: it is %s (%s); %s; after fixing the cause run \"keepwatch install\" again (it clears a failed state first)", WatchService, st.ActiveState, st, hint)
	}
	return st, failed("the watch service %s is not running (%s); %s", WatchService, st, hint)
}

// watchSummary is the line install ends with about the watch service; st is
// what systemd said after the start, and only a service that runs is
// summarised as running.
func watchSummary(want bool, st WatchState) string {
	if want {
		return "the watch service " + WatchService + " is enabled and running (" + st.String() + "): watch.enabled is true"
	}
	return "the watch service " + WatchService + " is installed but stopped and disabled: watch.enabled is false; set it to true and run \"keepwatch install\" again to start it"
}
