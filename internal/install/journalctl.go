package install

import (
	"errors"

	"github.com/LanNguyenSi/keepwatch/internal/execx"
)

// JournalProgram is the one program the watch daemon runs. It is the name
// written once for the daemon's allowlist: the daemon's streamer, doctor's
// program row and install's refusal all take it from here, so the allowlist
// the daemon runs under and what install checks before it writes cannot drift
// apart. The claim is about the allowlist only: the watch daemon's own default
// Program, in internal/watch's daemon.go, repeats the name on its own as the
// program to run under that allowlist. The name is the whole allowlist,
// journalctl and nothing else; it is not the allowlist of the checks (that is
// engine.Programs, without journalctl).
const JournalProgram = "journalctl"

// WatchPrograms is the whole allowlist of the watch daemon: it runs
// JournalProgram and nothing else.
var WatchPrograms = []string{JournalProgram}

// Resolver finds out which file the execution layer would run for a program,
// with the same allowlist and trust rules the watch daemon resolves journalctl
// with. *execx.Real implements it; a test injects one to fix what the host has.
type Resolver interface {
	Resolve(name string) (string, error)
}

// CheckWatchJournalctl refuses, before install writes anything, when the
// watcher is enabled but the watch daemon cannot find journalctl the way it
// will run it: the same judgement doctor's programs row makes, so install and
// doctor agree. When the watcher is off it looks for nothing and returns nil,
// because the scheduled runs never run journalctl. res is never nil: the
// caller passes the resolver the watch daemon builds its streamer with, or a
// test's resolver that fixes what the host has. The refusal is an ErrRefused,
// so the caller exits 2; the message names the cause and the remedy.
func CheckWatchJournalctl(res Resolver, watch bool) error {
	if !watch {
		return nil
	}
	_, err := res.Resolve(JournalProgram)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, execx.ErrNotFound):
		return refuse("watch.enabled is true, but %s is not installed, so the watch service could not follow the journal and would stop on an error: it is part of systemd, install it (package systemd) or set watch.enabled to false, then run \"keepwatch install\" again", JournalProgram)
	default:
		return refuse("watch.enabled is true, but the execution layer refuses %s (%v), so the watch service could not follow the journal: %s must be the real file in /usr/sbin, /usr/bin, /sbin or /bin, for example reinstalled from the package systemd, or set watch.enabled to false, then run \"keepwatch install\" again", JournalProgram, err, JournalProgram)
	}
}
