package install

import "context"

// watchUnit brings the watch service to the state Spec.Watch asks for, after
// its unit file was written and systemd reloaded. It returns whether it ran
// (or, with a dry run, would run) a command. run is Install's runner, so a
// dry run only reports.
//
// The unit file is written on every install; what watch.enabled decides is
// whether the service runs:
//
//   - want true: a service that is not both enabled and active is enabled and
//     started (enable --now). A service whose unit file this run wrote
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

// watchSummary is the line install ends with about the watch service.
func watchSummary(want bool) string {
	if want {
		return "the watch service " + WatchService + " is enabled and running: watch.enabled is true"
	}
	return "the watch service " + WatchService + " is installed but stopped and disabled: watch.enabled is false; set it to true and run \"keepwatch install\" again to start it"
}
