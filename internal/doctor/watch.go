package doctor

import (
	"context"
	"errors"
	"strconv"

	"github.com/LanNguyenSi/keepwatch/internal/config"
	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/install"
)

// watchRestartsWarn is the number of restarts systemd counts for the watch
// service (NRestarts) above which doctor warns. The unit restarts after a
// failure only (Restart=on-failure, RestartSec=10s), a clean stop is never
// counted, and the counter is the number systemd has counted since the service was last
// started or reset (not measured more closely). A daemon that needed more
// than five restarts in that time is
// not stable, even while it runs at the moment: it has stopped on an error
// (the journal could not be followed again, a file of state_dir could not be
// used) more often than a passing hiccup explains. The value is in
// docs/install.md, with the doctor table.
const watchRestartsWarn = 5

// journalProgram is the one program the watch daemon runs (install holds it).
const journalProgram = install.JournalProgram

// daemonResolver is the resolver the watch daemon is built with: journalctl is
// its whole allowlist. A variable so that a test can fix what the host has.
var daemonResolver = func() Resolver { return execx.NewReal(install.WatchPrograms) }

// journalctl reports whether the watch daemon can find journalctl, which is
// the only program it runs, the way it will: through the execution layer.
// WatchResolver answers when it is set. Otherwise the resolver of the checks
// does, unless its allowlist does not name journalctl (execx.ErrNotAllowed:
// the checks never run it), and then the resolver the daemon itself is built
// with, which allows journalctl and nothing else, with the same trust rules.
func (d Deps) journalctl(out reporter) {
	var p string
	var err error
	switch {
	case d.WatchResolver != nil:
		p, err = d.WatchResolver.Resolve(journalProgram)
	default:
		p, err = d.Resolver.Resolve(journalProgram)
		if errors.Is(err, execx.ErrNotAllowed) {
			p, err = daemonResolver().Resolve(journalProgram)
		}
	}
	switch {
	case err == nil:
		out.add(OK, "programs", "%s is found (%s), which the watch service needs to follow the journal", journalProgram, p)
	case errors.Is(err, execx.ErrNotFound):
		out.add(Problem, "programs", "watch.enabled is true, but %s is not installed: the watch service cannot follow the journal and stops on an error. It is part of systemd; install it (package systemd) or set watch.enabled to false", journalProgram)
	default:
		out.add(Problem, "programs", "watch.enabled is true, but the execution layer refuses %s (%v): the watch service cannot follow the journal", journalProgram, err)
	}
}

// watchService judges the long-running watch service against the
// configuration that was examined. It is not a oneshot unit: it has no "last
// run", so the rule about a service that has not run since the host booted
// does not apply, and "did not succeed" means something else (a daemon that
// is up has no exit status). Judged together, never by one of them alone: the
// ActiveState, the SubState, the Result and NRestarts. During the RestartSec
// wait after a failure systemd reports ActiveState activating with SubState
// auto-restart (measured on systemd 249 and 255), "systemctl is-active" may
// read active or activating then, and after the start limit tripped the unit
// is failed with a Result of exit-code, not start-limit-hit.
//
// The configuration decides what the service must be, as it does for
// "keepwatch install":
//
//	watch.enabled true:  loaded, enabled, active and running, with a Result of
//	                     success, else a problem; more than watchRestartsWarn
//	                     restarts is a warning.
//	watch.enabled false: (or no watch section) enabled or running is a warning,
//	                     config and host disagree; otherwise one ok line.
//
// cfg is nil when the configuration did not load, which is a problem of its
// own; nothing is said about the service then. fileMissing is true when the
// unit file is not there, which units reported already.
func (d Deps) watchService(ctx context.Context, out reporter, cfg *config.Config, fileMissing bool) {
	if cfg == nil {
		return
	}
	const s = install.WatchService
	want := cfg.Watch.Enabled
	v, err := install.Show(ctx, d.Runner, s, "LoadState", "UnitFileState", "ActiveState", "SubState", "Result", "ExecMainStatus", "NRestarts", "DropInPaths", "FragmentPath", "NeedDaemonReload")
	if !want {
		d.watchDisabled(out, v, err, fileMissing)
		return
	}
	switch {
	case fileMissing:
		out.add(Problem, "watch", "watch.enabled is true, but %s is not installed; run \"keepwatch install\"", s)
		return
	case err != nil:
		out.add(Problem, "watch", "watch.enabled is true, but doctor cannot ask systemd about %s: %s", s, err.Error())
		return
	case v["LoadState"] != "loaded":
		out.add(Problem, "watch", "watch.enabled is true, but systemd has not loaded %s (load state %q); run \"keepwatch install\" and look at \"systemctl status %s\"", s, v["LoadState"], s)
		return
	}
	d.loadedUnit(out, s, v)

	restarts, rerr := parseRestarts(v["NRestarts"])
	state := v["ActiveState"] + "/" + v["SubState"]
	switch {
	case v["UnitFileState"] != "enabled":
		out.add(Problem, "watch", "watch.enabled is true, but %s is %s, not enabled, so it does not start at boot; run \"keepwatch install\"", s, v["UnitFileState"])
	case v["ActiveState"] == "failed":
		out.add(Problem, "watch", "%s failed (result %s, exit status %s%s, %d restarts): systemd gave up restarting it, so nothing watches the journal; see \"journalctl -u %s\", then run \"systemctl reset-failed %s\" and \"systemctl start %s\"", s, v["Result"], v["ExecMainStatus"], exitMeaning(v["ExecMainStatus"]), restarts, s, s, s)
	case v["ActiveState"] == "activating":
		out.add(Problem, "watch", "%s is not running, it is %s (result %s, %d restarts): it keeps stopping on an error and systemd starts it again, so the journal is not followed reliably; see \"journalctl -u %s\"", s, state, v["Result"], restarts, s)
	case v["ActiveState"] != "active":
		out.add(Problem, "watch", "watch.enabled is true, but %s is %s, not active; run \"keepwatch install\" or \"systemctl start %s\"", s, v["ActiveState"], s)
	case (v["SubState"] != "" && v["SubState"] != "running") || (v["Result"] != "" && v["Result"] != "success"):
		out.add(Problem, "watch", "%s reads active but is %s with result %s (%d restarts): it is between failures; see \"journalctl -u %s\"", s, state, v["Result"], restarts, s)
	default:
		out.add(OK, "watch", "%s is enabled and running (watch.enabled is true)", s)
	}
	switch {
	case rerr != nil:
		out.add(Warn, "watch", "%s: doctor cannot read the number of restarts systemd counted (%q)", s, v["NRestarts"])
	case restarts > watchRestartsWarn:
		out.add(Warn, "watch", "%s was restarted %d times since the service was last started or reset (more than %d): it stops on an error again and again; see \"journalctl -u %s\"", s, restarts, watchRestartsWarn, s)
	}
}

// watchDisabled judges the watch service when the configuration does not turn
// the watcher on, which is also what a configuration without a watch section
// says. An enabled or running service disagrees with it.
func (d Deps) watchDisabled(out reporter, v map[string]string, err error, fileMissing bool) {
	const s = install.WatchService
	switch {
	case fileMissing:
		out.add(OK, "watch", "watch.enabled is false and %s is not installed", s)
	case err != nil:
		out.add(Warn, "watch", "watch.enabled is false, but doctor cannot ask systemd about %s, so it cannot tell whether the watcher runs: %s", s, err.Error())
	case v["LoadState"] != "loaded":
		out.add(OK, "watch", "watch.enabled is false and %s is not loaded", s)
	case v["UnitFileState"] == "enabled" || running(v["ActiveState"]):
		out.add(Warn, "watch", "watch.enabled is false, but %s is %s and %s: the configuration and the host disagree; run \"keepwatch install\", which stops and disables it, or set watch.enabled to true", s, v["UnitFileState"], v["ActiveState"])
	default:
		out.add(OK, "watch", "watch.enabled is false and %s is stopped and disabled", s)
	}
}

// running reports whether an ActiveState means the unit runs or will start by
// itself: everything but inactive and failed, as install counts it (a state
// that is not known counts as running there too).
func running(activeState string) bool {
	return activeState != "inactive" && activeState != "failed"
}

// parseRestarts reads NRestarts. An absent value is zero (a systemd that does
// not report it, or an answer without the property); one that is not a number
// is an error.
func parseRestarts(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.Atoi(s)
}
