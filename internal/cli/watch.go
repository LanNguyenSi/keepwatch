package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/LanNguyenSi/keepwatch/internal/config"
	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/install"
	"github.com/LanNguyenSi/keepwatch/internal/lockfile"
	"github.com/LanNguyenSi/keepwatch/internal/notify"
	"github.com/LanNguyenSi/keepwatch/internal/redact"
	"github.com/LanNguyenSi/keepwatch/internal/watch"
)

// watchPrograms is the whole allowlist of the watch daemon: it runs
// journalctl and nothing else, the name taken from install.WatchPrograms.
var watchPrograms = install.WatchPrograms

// journalStreamer is the streamer of the real command; tests pass options.
func journalStreamer(opts ...execx.Option) *execx.Real {
	return execx.NewReal(watchPrograms, opts...)
}

// Seams of the watch command for its tests: they wrap the assembly and its
// close. Production code never changes them.
var (
	assembleWatch = watch.Assemble
	closeAssembly = (*watch.Assembly).Close
)

// watchHelp is printed after the flags by `keepwatch watch -h`.
const watchHelp = `
Follows the journal until SIGTERM or SIGINT and keeps incidents, the audit
log and, with --notify, notifications. watch.enabled must be true.

Exit codes:
  0  stopped by SIGTERM or SIGINT after a clean shutdown
  1  another keepwatch watch holds the lock of state_dir, the daemon stopped
     on an error (the journal could not be followed again), or closing the
     audit log or the state directory failed
  2  usage error
  3  the configuration, state_dir, a file in it or the audit log cannot be
     used (also watch.enabled false and --notify without notify.ntfy)
`

// runWatch implements `keepwatch watch`. The order is the point: the lock of
// state_dir is held before watch.Assemble runs, because the audit log is
// opened (and a torn tail of it repaired) there, which a second instance must
// never do. Then the daemon runs until the context of the environment ends
// (SIGTERM or SIGINT in the real command), and the assembly is closed on
// every path before the lock is released.
func runWatch(e env, args []string, stdout, stderr io.Writer) int {
	e = e.withDefaults()
	var cfgPath string
	var doNotify bool
	if code, done := parse("watch", args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&cfgPath, "config", "", "main configuration file (default "+config.DefaultPath+")")
		fs.BoolVar(&doNotify, "notify", false, "send notifications to the configured ntfy topic")
	}); done {
		if code == ExitOK {
			fmt.Fprint(stdout, watchHelp)
		}
		return code
	}

	red := redact.Default()
	say := func(format string, a ...any) {
		fmt.Fprintf(stderr, "keepwatch watch: %s\n", red.Clean(fmt.Sprintf(format, a...)))
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		var errs config.Errors
		if errors.As(err, &errs) {
			for _, ce := range errs {
				fmt.Fprintln(stderr, red.Clean(ce.Error()))
			}
		} else {
			say("%v", err)
		}
		return ExitInternal
	}
	if red, err = redact.New(cfg.Redact.Patterns); err != nil {
		say("%v", err)
		return ExitInternal
	}
	if !cfg.Watch.Enabled {
		say("watch is not enabled in %s: set watch.enabled: true to run it", cfg.Sources.Main)
		return ExitInternal
	}
	// A nil interface, never an interface holding a nil pointer: Assemble
	// refuses the second, and the daemon runs without a worker on the first.
	var ntf notify.Notifier
	if doNotify {
		if ntf, err = e.newNotifier(cfg); err != nil {
			say("--notify: %v", err)
			return ExitInternal
		}
	}

	lock, err := lockfile.Acquire(cfg.StateDir)
	if errors.Is(err, lockfile.ErrLocked) {
		say("another keepwatch watch is running: %v", err)
		return ExitError
	} else if err != nil {
		say("cannot lock the state directory: %v", err)
		return ExitInternal
	}
	// The flock goes with the process anyway; Release only tidies up.
	defer lock.Release()

	st := e.streamer
	if st == nil {
		st = journalStreamer()
	}
	// Every refusal of Assemble this command can meet is about the
	// configuration, state_dir, a file in it or the audit log: the streamer
	// is never nil, the notifier is a nil interface or a working one, and
	// the worker and the daemon cannot refuse after Assemble's own checks.
	a, err := assembleWatch(cfg, cfg.StateDir, watch.Injections{Streamer: st, Notifier: ntf, Clock: e.now})
	if err != nil {
		say("cannot start: %v", err)
		return ExitInternal
	}
	for _, d := range a.Dropped {
		fmt.Fprintf(stderr, "keepwatch watch: warning: %s\n", redact.Escape(d))
	}

	code := ExitOK
	// Run returns nil only after the context was cancelled; any error is a
	// failed run, so the service manager starts the daemon again. In the
	// real command the context is the signal context of prodEnv, which keeps
	// catching SIGTERM and SIGINT until Run (the package function) returns,
	// so a second signal cannot cut the close below short.
	if err := a.Daemon.Run(e.ctx); err != nil {
		say("stopped: %v", err)
		code = ExitError
	}
	if err := closeAssembly(a); err != nil {
		say("closing: %v", err)
		if code == ExitOK {
			code = ExitError
		}
	}
	return code
}
