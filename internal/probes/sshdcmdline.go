package probes

import (
	"path"
	"strings"

	"github.com/LanNguyenSi/keepwatch/internal/result"
)

const (
	sshdCmdlineSubject = "sshd_command_line"
	// maxSSHDCmdline is above the 6 MiB that the kernel gives the arguments
	// and the environment of a program together.
	maxSSHDCmdline = 8 << 20
	// sshdValueFlags are the single letter options of sshd 8.9 and 9.6 that
	// take a value: the rest of the group of letters, or the next argument.
	sshdValueFlags = "CEbcghkpu"
)

// sshdCommandLine looks at the command line of the running sshd listeners of
// the host. "sshd -T" reads the configuration files as they are on disk: an
// option given to the daemon with -o, and another configuration file given
// with -f, are in effect in the daemon and not in that output. When a listener
// was started with one of the two, it returns the failing item for the checks
// that rest on "sshd -T" and the clause for their summaries, both naming the
// option letters and never a value; ok is false otherwise.
//
// Which process: every process with the command name sshd that root owns, that
// runs a program named sshd (the name and the owner do not say which program
// runs; see runsProgram) and that shares the pid namespace, the network namespace
// and the root directory with process 1, so that the daemon of a container is
// not taken for the one of the host. The mount namespace is not compared: a
// hardened ssh.service has its own. Every such listener counts, not only the
// one that the pid file names (PidFile can be none or another path, and a
// second instance has its own).
//
// Its command line has one of two forms. The listener overwrites its arguments
// with the title "sshd: <arguments joined by blanks> [listener] N of A-B
// startups"; a session process has a title of the form "sshd: user [priv]" or
// "sshd: user@pts/0". When the arguments are too long for a title (about 1 KiB)
// they stay as they were, separated by NUL bytes.
//
// The title has lost the quoting, so a value cannot be told from an option:
// every word that starts with "-" is read as a group of single letter options.
// A value that holds such a word (-o 'Banner=/x -f') is therefore reported as
// that option too. -f is reported also when it names the default file.
//
// Known limits: nothing is found, and the checks keep what "sshd -T" says,
// when no listener runs (socket activation before the first connection), when
// the caller may not examine the process (not root, or without
// CAP_SYS_PTRACE), and for a per connection "sshd -i" (the ssh.socket of
// Ubuntu 22.04). A title is cut when the daemon was started with almost no
// environment. For a daemon started by an absolute path the cut hides no more
// than the last few characters of the arguments, and an option there is not
// seen. A long value with characters that sshd escapes can also make the title
// longer than about 1 KiB; everything behind that cut is not seen. A daemon
// started otherwise is known by the " [listener] " in its title alone, so a
// title of it that is cut before the end of that mark is not read. A daemon
// whose sshd is a link to a program with another file name is not found.
func sshdCommandLine(env *Env) (item result.Evidence, clause string, ok bool) {
	procs, err := processesNamed(env, "sshd")
	if err != nil {
		return result.Evidence{}, "", false
	}
	var o, f bool
	for _, proc := range procs {
		// A process that cannot be read, or is gone by now, is left out.
		if uid, err := env.owner(proc); err != nil || uid != 0 {
			continue
		}
		raw, err := env.FS.ReadFile(proc+"/cmdline", maxSSHDCmdline)
		if err != nil {
			continue
		}
		po, pf := listenerOptions(string(raw))
		if !po && !pf {
			continue
		}
		runs, rerr := runsProgram(env, proc, "sshd")
		here, herr := onHost(env, proc)
		if rerr == nil && herr == nil && runs && here {
			o, f = o || po, f || pf
		}
	}
	var seen []string
	if o {
		seen = append(seen, "-o")
	}
	if f {
		seen = append(seen, "-f")
	}
	if len(seen) == 0 {
		return result.Evidence{}, "", false
	}
	with := strings.Join(seen, " and ")
	return result.Evidence{
		Subject: sshdCmdlineSubject,
		Detail:  "the running sshd listener was started with " + with + ` on its command line, which "sshd -T" does not see: the configuration in effect can differ from the one checked`,
	}, "the running sshd was started with " + with, true
}

// listenerOptions reports whether cmdline, the content of
// /proc/<pid>/cmdline of a process named sshd, is that of a listener with -o
// or with -f.
func listenerOptions(cmdline string) (o, f bool) {
	cmdline = strings.TrimRight(cmdline, "\x00")
	var args []string
	title, isTitle := strings.CutPrefix(cmdline, "sshd: ")
	if isTitle {
		// The listener's title starts with the path it was started by (a
		// relative one only without re-exec); a session's starts with a user
		// name or "[".
		if !strings.HasPrefix(title, "/") && !strings.Contains(title, " [listener] ") {
			return false, false
		}
		args = strings.Fields(title)
	} else {
		args = strings.Split(cmdline, "\x00")
		if path.Base(args[0]) != "sshd" {
			return false, false
		}
	}
	// test is set by the switches -t, -T and -G; value says that the argument
	// is the value of the letter that ended the one before it.
	var test, value bool
	for _, a := range args[1:] {
		isValue := value
		value = false
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		for i, c := range a[1:] {
			o = o || c == 'o'
			f = f || c == 'f'
			test = test || !isValue && (c == 't' || c == 'T' || c == 'G')
			// The rest of the group is the value of this letter; when nothing
			// is left, the next argument is.
			if c == 'o' || c == 'f' || strings.ContainsRune(sshdValueFlags, c) {
				value = !isValue && i == len(a)-2
				break
			}
		}
	}
	// -t, -T and -G make sshd test its configuration and exit: such a run
	// (ExecReload of ssh.service, keepwatch's own) is not the daemon. It keeps
	// its arguments, so this does not apply to a title.
	if test && !isTitle {
		return false, false
	}
	return o, f
}

// processesNamed returns the /proc/<pid> directory of every process whose
// command name is name. A process whose name cannot be read, or that is gone by
// now, is left out: without the name it cannot be told apart from any other.
func processesNamed(env *Env, name string) ([]string, error) {
	comms, err := env.glob("/proc/[0-9]*/comm")
	if err != nil {
		return nil, err
	}
	var procs []string
	for _, c := range comms {
		if got, err := env.FS.ReadFile(c, 64); err == nil && string(got) == name+"\n" {
			procs = append(procs, path.Dir(c))
		}
	}
	return procs, nil
}

// runsProgram reports whether the program of the process at proc (/proc/<pid>)
// is named name. The kernel adds " (deleted)" to the link of a program that was
// replaced or removed since it started, as a package update does to the running
// daemon.
func runsProgram(env *Env, proc, name string) (bool, error) {
	program, err := env.readLink(proc + "/exe")
	if err != nil {
		return false, err
	}
	return path.Base(strings.TrimSuffix(program, " (deleted)")) == name, nil
}

// onHost reports whether the process at proc (/proc/<pid>) lives where
// process 1 does: the same pid and network namespace and root directory.
func onHost(env *Env, proc string) (bool, error) {
	for _, what := range []string{"/ns/pid", "/ns/net", "/root"} {
		if same, err := env.sameFile(proc+what, "/proc/1"+what); err != nil || !same {
			return false, err
		}
	}
	return true, nil
}

// withSSHDCommandLine adds the finding of sshdCommandLine to the outcome of a
// check that rests on "sshd -T": a pass becomes a fail, a fail gets one more
// failing item, and an error keeps the item as a confirmed finding.
func withSSHDCommandLine(env *Env, o Outcome) Outcome {
	item, clause, ok := sshdCommandLine(env)
	if !ok {
		return o
	}
	switch o.Status {
	case result.Error:
		return partialError([]string{o.Summary}, []result.Evidence{item})
	case result.Fail:
		o.Summary += "; also " + clause
	default:
		o.Summary += ` according to "sshd -T", but ` + clause
	}
	o.Status = result.Fail
	o.Evidence = append(o.Evidence, item)
	return o
}
