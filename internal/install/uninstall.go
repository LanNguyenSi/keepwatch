package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/LanNguyenSi/keepwatch/internal/audit"
	"github.com/LanNguyenSi/keepwatch/internal/history"
	"github.com/LanNguyenSi/keepwatch/internal/incident"
	"github.com/LanNguyenSi/keepwatch/internal/requests"
	"github.com/LanNguyenSi/keepwatch/internal/securefile"
	"github.com/LanNguyenSi/keepwatch/internal/state"
	"github.com/LanNguyenSi/keepwatch/internal/watch"
)

// The names keepwatch owns inside the state directory come from the packages
// that write them (state, history, and the watch daemon's incident, audit,
// watch, lockfile and requests), so a name is written in one place. A test
// scans state and history for any other file name literal. The daemon's names
// are the exported constants of incident, audit, watch and securefile, except
// two that their packages do not export (lockFileName, requestName); a second
// test runs those two writers (lockfile.Acquire and requests.Submit) and checks
// that their files are owned. A new file name in incident, audit or watch is
// not caught by a test: it must be added here.
var (
	ownedStateNames = []string{
		state.FileName, history.FileName,
		incident.FileName, audit.FileName,
		watch.CursorFile, watch.BaselineFile, watch.BaselineAsideFile,
		lockFileName,
	}
	ownedStatePrefixes = []string{state.TempPrefix, history.TempPrefix, ProbePrefix, tmpWritePrefix, securefile.TempPrefix}
)

// lockFileName is the lock file of the watch daemon (package lockfile, which
// does not export the name). A test acquires the real lock and checks that
// its file has this name.
const lockFileName = "watch.lock"

// requestName is the name of a request file in the requests directory of
// state_dir (package requests, which does not export the pattern). A test
// submits a real request and checks that its name matches.
var requestName = regexp.MustCompile(`^req-[0-9]{20}-[0-9a-f]{32}$`)

// ownedInRequestsDir reports whether name is a file keepwatch writes in the
// requests directory: a request, or the temporary file of a submit that was
// killed before its rename.
func ownedInRequestsDir(name string) bool {
	return requestName.MatchString(name) || strings.HasPrefix(name, securefile.TempPrefix)
}

// ownedInStateDir reports whether name is a file keepwatch writes in state_dir.
func ownedInStateDir(name string) bool {
	for _, n := range ownedStateNames {
		if name == n {
			return true
		}
	}
	for _, p := range ownedStatePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// ProbePrefix starts the name of the file WriteProbe (run by `keepwatch
// install` and `keepwatch doctor`) creates inside state_dir to prove it is
// writable; the value keeps its old name so purge still recognises it; one left behind by a crash is keepwatch's
// own. tmpWritePrefix starts the temporary names of Dir.WriteFile.
const (
	ProbePrefix    = ".keepwatch-doctor-probe-"
	tmpWritePrefix = ".keepwatch-tmp-"
)

// UninstallOptions are the inputs of Uninstall.
type UninstallOptions struct {
	DryRun bool
	// Purge also removes keepwatch's configuration and state.
	Purge bool
	// ConfigPath is the main configuration file as the command line gave it
	// (or the default), ConfigExplicit says whether it was given.
	ConfigPath     string
	ConfigExplicit bool
	// DefaultConfigPath is the default path of the configuration file;
	// DefaultStateDir the default state directory.
	DefaultConfigPath string
	DefaultStateDir   string
	// StateDirOf returns the state_dir of the configuration file at the path
	// (found is false when the file does not exist).
	StateDirOf func(configPath string) (dir string, found bool, err error)
}

// Uninstall stops and disables the timers and the watch service, stops the
// other services, removes the unit files that carry the marker, and reloads
// systemd. A file with the name of a unit that does
// not carry the marker (or that is a link) is left alone and reported. With
// Purge it then removes keepwatch's own state files, and its configuration
// files if the configuration provably is keepwatch's, and the directories that
// are empty afterwards; see docs/install.md for the list.
//
// A configuration file is proven to be keepwatch's only by its path: the
// default path, or the --config recorded in an installed unit that carries the
// marker (read before the units are removed). That a file loads as a keepwatch
// configuration proves nothing: an empty YAML file loads. Anything else is
// left alone and reported, and the result is ErrRefused.
//
// With Purge, a recorded path or a state_dir that install could not have
// written is refused before anything is stopped or removed (see planPurge).
func Uninstall(ctx context.Context, d Deps, o UninstallOptions) error {
	say := d.say
	would := ""
	if o.DryRun {
		would = "would "
	}
	if !o.DryRun && d.Geteuid() != 0 {
		return refuse("uninstall removes files below /etc and runs systemctl, run it as root (or use --dry-run)")
	}

	unitDir := d.unitDir()
	ours := map[string]bool{}
	var units []unitRecord // what the installed units say, read before they are removed
	ud, err := d.FS.OpenDir(unitDir)
	switch {
	case err == nil:
		defer ud.Close()
		for _, name := range UnitNames {
			p := filepath.Join(unitDir, name)
			info, lerr := ud.Lstat(name)
			switch {
			case errors.Is(lerr, fs.ErrNotExist):
			case lerr != nil:
				return failed("%s: %v", p, lerr)
			case info.IsSymlink():
				say("left %s: it is a symlink", p)
			case !info.IsRegular():
				say("left %s: it is not a regular file", p)
			default:
				cur, rerr := ud.ReadFile(name, maxUnitSize)
				switch {
				case rerr != nil:
					say("left %s: %v", p, rerr)
				case !HasMarker(cur):
					say("left %s: not written by keepwatch (no marker comment)", p)
				default:
					ours[name] = true
					if strings.HasSuffix(name, ".service") {
						units = append(units, unitRecord{name, Inspect(cur)})
					}
				}
			}
		}
	case errors.Is(err, fs.ErrNotExist):
		say("%s does not exist, no unit files to remove", unitDir)
	default:
		return refuse("unit directory: %v", err)
	}

	// Every path purge acts on is decided and checked here, so that a refusal
	// leaves the host as it was.
	var plan purgePlan
	if o.Purge {
		if plan, err = planPurge(o, units); err != nil {
			return err
		}
	}

	run := func(args ...string) error {
		say("%srun systemctl %s", would, strings.Join(args, " "))
		if o.DryRun {
			return nil
		}
		return d.systemctl(ctx, args...)
	}
	// Timers first, so nothing starts the services again; a failure here
	// stops the removal so the next run can finish it.
	for _, t := range Timers {
		if ours[t] {
			if err := run("disable", "--now", t); err != nil {
				return err
			}
		}
	}
	// The watch service runs on its own, not from a timer: it is stopped
	// and disabled before its file goes, so systemd keeps no running unit
	// without a file and no enablement link to a removed file.
	if ours[WatchService] {
		if err := run("disable", "--now", WatchService); err != nil {
			return err
		}
	}
	for _, s := range []string{CheckService, ReportService} {
		if ours[s] {
			if err := run("stop", s); err != nil {
				return err
			}
		}
	}
	removed := 0
	for _, name := range UnitNames {
		if !ours[name] {
			continue
		}
		removed++
		say("%sremove %s", would, filepath.Join(unitDir, name))
		if !o.DryRun {
			if err := ud.Remove(name); err != nil {
				return failed("remove %s: %v", filepath.Join(unitDir, name), err)
			}
		}
	}
	if removed > 0 {
		if err := run("daemon-reload"); err != nil {
			return err
		}
	} else {
		say("no keepwatch unit files found, nothing to remove")
	}

	if o.Purge {
		return d.purge(o, plan, say, would)
	}
	say("configuration and state are kept; --purge removes them")
	return nil
}

// unitRecord is what one installed service file says about itself.
type unitRecord struct {
	name string
	in   Installed
}

// purgePlan is what --purge acts on.
type purgePlan struct {
	cfgPath string
	// trusted: cfgPath is provably keepwatch's (see Uninstall).
	trusted bool
	// stateDir is empty when nothing says where the state is.
	stateDir string
	// notes are printed when the purge starts.
	notes []string
}

// belowRoot accepts a path purge may work in: absolute, clean and not "/".
func belowRoot(p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p {
		return errors.New("must be a clean absolute path")
	}
	if p == "/" {
		return errors.New("must not be /")
	}
	return nil
}

// planPurge decides which configuration and state directory --purge acts on,
// and refuses a value that install could not have written: every --config and
// ReadWritePaths the installed units record must be a path of the unit grammar
// (safePath) other than "/", and a state_dir read from the configuration must
// be clean and not "/". A refused value is never replaced by another one or by
// a default. It only reads.
func planPurge(o UninstallOptions, units []unitRecord) (purgePlan, error) {
	var p purgePlan
	refused := func(what, value string, why error) error {
		return refuse("--purge is refused: %s \"%s\", which %v; nothing was stopped or removed. \"keepwatch uninstall\" without --purge removes the units; remove the configuration and state by hand", what, value, why)
	}
	var rec Installed
	for _, u := range units {
		for _, v := range []struct{ what, value string }{{"--config", u.in.ConfigPath}, {"ReadWritePaths", u.in.ReadWritePaths}} {
			if v.value == "" {
				continue
			}
			err := safePath(v.value)
			if err == nil {
				err = belowRoot(v.value)
			}
			if err != nil {
				return p, refused(u.name+" records "+v.what, v.value, err)
			}
		}
		if rec.ConfigPath == "" {
			rec.ConfigPath = u.in.ConfigPath
		}
		if rec.ReadWritePaths == "" {
			rec.ReadWritePaths = u.in.ReadWritePaths
		}
	}

	p.cfgPath = o.ConfigPath
	if !o.ConfigExplicit && rec.ConfigPath != "" {
		p.cfgPath = rec.ConfigPath
	}
	p.trusted = p.cfgPath == o.DefaultConfigPath || (rec.ConfigPath != "" && p.cfgPath == rec.ConfigPath)

	// The state directory: from a configuration that is keepwatch's, else from
	// what the units recorded, else not at all.
	if p.trusted && o.StateDirOf != nil {
		dir, found, err := o.StateDirOf(p.cfgPath)
		switch {
		case err != nil:
			p.notes = append(p.notes, fmt.Sprintf("warning: the configuration %s cannot be read (%v)", p.cfgPath, firstLine(err.Error())))
		case found:
			if berr := belowRoot(dir); berr != nil {
				// A path that is only not clean has a form to write instead.
				if c := path.Clean(dir); path.IsAbs(dir) && c != "/" {
					berr = fmt.Errorf("%w (write it as \"%s\")", berr, c)
				}
				return p, refused("the configuration "+p.cfgPath+" sets state_dir", dir, berr)
			}
			p.stateDir = dir
		}
	}
	if p.stateDir == "" {
		p.stateDir = rec.ReadWritePaths
	}
	if p.stateDir == "" && p.trusted {
		p.stateDir = o.DefaultStateDir
		p.notes = append(p.notes, "the state directory is not known from a configuration or an installed unit, purging the default "+p.stateDir)
	}
	return p, nil
}

// purge removes keepwatch's files from the state directory and the
// configuration directory, and each directory if nothing else is in it. It
// never removes a directory with content it does not own, never follows a link
// and never goes outside the two directories (and conf.d below the second).
// The configuration side is only for a path that is provably keepwatch's (see
// Uninstall); plan is what planPurge accepted.
func (d Deps) purge(o UninstallOptions, plan purgePlan, say func(string, ...any), would string) error {
	cfgPath, trusted, stateDir := plan.cfgPath, plan.trusted, plan.stateDir
	for _, n := range plan.notes {
		say("%s", n)
	}

	var problems []string
	var refusals []string
	if !trusted {
		m := fmt.Sprintf("%s is neither the default configuration path (%s) nor the --config of an installed keepwatch unit, so it is not provably keepwatch's: remove it and its conf.d by hand", cfgPath, o.DefaultConfigPath)
		say("left %s: %s", cfgPath, m)
		refusals = append(refusals, m)
	}
	if stateDir == "" {
		m := "no installed unit records a state directory for that configuration: remove its state by hand"
		say("left the state directory: %s", m)
		refusals = append(refusals, m)
	}
	do := func(dir, label string, owned func(name string) bool) {
		od, err := d.FS.OpenDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			say("%s does not exist, nothing to purge", dir)
			return
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", dir, err))
			return
		}
		names, err := od.Names()
		if err != nil {
			od.Close()
			problems = append(problems, fmt.Sprintf("%s: %v", dir, err))
			return
		}
		left := []string{}
		for _, n := range names {
			p := filepath.Join(dir, n)
			info, lerr := od.Lstat(n)
			if lerr != nil || !owned(n) || !info.IsRegular() {
				left = append(left, n)
				continue
			}
			say("%sremove %s", would, p)
			if !o.DryRun {
				if rerr := od.Remove(n); rerr != nil {
					problems = append(problems, fmt.Sprintf("remove %s: %v", p, rerr))
					left = append(left, n)
				}
			}
		}
		od.Close()
		if len(left) > 0 {
			say("left %s: it holds entries that are not keepwatch's own (%s)", dir, strings.Join(left, ", "))
			return
		}
		say("%sremove directory %s (%s)", would, dir, label)
		if !o.DryRun {
			if rerr := d.FS.Rmdir(dir); rerr != nil {
				problems = append(problems, fmt.Sprintf("remove directory %s: %v", dir, rerr))
			}
		}
	}
	if stateDir != "" {
		// The requests spool first, like conf.d below: once it is empty and
		// gone, the state directory can be empty too.
		reqDir := filepath.Join(stateDir, requests.DirName)
		if info, err := d.FS.Lstat(reqDir); err == nil {
			if info.IsDir() {
				do(reqDir, "requests", ownedInRequestsDir)
			} else {
				say("left %s: not a directory", reqDir)
			}
		}
		do(stateDir, "state", ownedInStateDir)
	}

	if trusted {
		cfgDir := filepath.Dir(cfgPath)
		confd := filepath.Join(cfgDir, "conf.d")
		if info, err := d.FS.Lstat(confd); err == nil {
			if info.IsDir() {
				do(confd, "drop-ins", func(n string) bool { return strings.HasSuffix(n, ".yaml") && !strings.HasPrefix(n, ".") })
			} else {
				say("left %s: not a directory", confd)
			}
		}
		mainName := filepath.Base(cfgPath)
		do(cfgDir, "configuration", func(n string) bool { return n == mainName })
	}

	if len(problems) > 0 {
		return failedLines(problems)
	}
	if len(refusals) > 0 {
		return refuse("%s", strings.Join(refusals, "; "))
	}
	return nil
}
