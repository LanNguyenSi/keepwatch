package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/config"
	"github.com/LanNguyenSi/keepwatch/internal/doctor"
	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/install"
	"github.com/LanNguyenSi/keepwatch/internal/install/installtest"
	"github.com/LanNguyenSi/keepwatch/internal/notify"
)

// hostRig is a fake host for the commands that act on it. Tests never touch
// the real host: opsFor is replaced for the length of the test.
type hostRig struct {
	fs       *installtest.MemFS
	sd       *installtest.Systemd
	uid      int
	exe      string
	cfg      *config.Config
	cfgErr   error
	resolver map[string]error
	state    doctor.StateStatus
	// production leaves hostOps.resolver nil, so the command builds the
	// resolver the watch daemon builds its streamer with, searching only
	// searchDirs (an executable journalctl there is found).
	production bool
	searchDirs []string
	// cfgs and cfgErrs are the configurations by path; a path in neither
	// loads cfg (or fails with cfgErr).
	cfgs    map[string]*config.Config
	cfgErrs map[string]error
}

func (h *hostRig) load(p string) (*config.Config, error) {
	if err, ok := h.cfgErrs[p]; ok {
		return nil, err
	}
	if c, ok := h.cfgs[p]; ok {
		return c, nil
	}
	return h.cfg, h.cfgErr
}

type missingResolver map[string]error

func (m missingResolver) Resolve(n string) (string, error) {
	if err, ok := m[n]; ok {
		return "", err
	}
	return "/usr/bin/" + n, nil
}

func newHost(t *testing.T) *hostRig {
	t.Helper()
	h := &hostRig{fs: installtest.NewMemFS(), sd: installtest.NewSystemd(), exe: "/usr/local/bin/keepwatch", resolver: map[string]error{},
		cfgs: map[string]*config.Config{}, cfgErrs: map[string]error{}}
	h.cfg = &config.Config{Sources: config.Sources{Main: "/etc/keepwatch/keepwatch.yaml"}, StateDir: "/var/lib/keepwatch", Checks: map[string]config.Check{}}
	h.state = doctor.StateStatus{Exists: true}
	h.fs.AddDir("/run/sshd", 0o755, 0)
	old := opsFor
	opsFor = func(env) hostOps {
		o := hostOps{
			fs: h.fs, runner: h.sd.Runner, geteuid: func() int { return h.uid }, exe: func() (string, error) { return h.exe, nil },
			loadConfig: h.load,
			state:      func(string) doctor.StateStatus { return h.state }, resolver: missingResolver(h.resolver),
		}
		if h.production {
			o.resolver, o.searchDirs = nil, h.searchDirs
		}
		return o
	}
	t.Cleanup(func() { opsFor = old })
	return h
}

// withConfigFile adds the default configuration file in a root-owned
// directory, as "keepwatch init" run by root leaves it.
func (h *hostRig) withConfigFile() {
	h.fs.AddDir("/etc/keepwatch", 0o750, 0)
	h.fs.AddFile("/etc/keepwatch/keepwatch.yaml", 0o640, 0, "{}\n")
}

func runCmd(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	e := env{ctx: context.Background()}
	return dispatch(e, args, &out, &errb), out.String(), errb.String()
}

func TestInstallFlagValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"interval too short", []string{"--interval", "1m"}, "--interval"},
		{"interval with a newline", []string{"--interval", "6h\nExecStartPre=/bin/sh"}, "--interval"},
		{"interval with a percent", []string{"--interval", "6%h"}, "--interval"},
		{"interval compound", []string{"--interval", "1h30m"}, "--interval"},
		{"interval empty", []string{"--interval", ""}, "--interval"},
		{"interval as long as the message shows", []string{"--interval", strings.Repeat("9", 60)}, `interval "` + strings.Repeat("9", 60) + `":`},
		{"interval longer than the message shows", []string{"--interval", strings.Repeat("9", 61)}, `interval "` + strings.Repeat("9", 60) + `..."`},
		{"weekly with a newline", []string{"--weekly-report", "Mon 08:00\nExecStart=/bin/sh"}, "--weekly-report"},
		{"weekly lower case", []string{"--weekly-report", "mon 08:00"}, "--weekly-report"},
		{"weekly unquoted: the time is an extra argument", []string{"--weekly-report", "Mon", "08:00"}, `unexpected argument "08:00"`},
		{"weekly out of range", []string{"--weekly-report", "Mon 25:00"}, "--weekly-report"},
		{"unknown flag", []string{"--bogus"}, "bogus"},
		{"extra argument", []string{"now"}, "unexpected argument"},
	}
	for _, c := range cases {
		for _, extra := range [][]string{nil, {"--print"}, {"--dry-run"}} {
			h := newHost(t)
			code, stdout, stderr := runCmd(append([]string{"install"}, append(append([]string{}, c.args...), extra...)...)...)
			if code != ExitUsage || !strings.Contains(stderr, c.want) {
				t.Errorf("%s %v: exit = %d stderr = %q, want 2 mentioning %q", c.name, extra, code, stderr, c.want)
			}
			if stdout != "" || len(h.fs.Log) != 0 || len(h.sd.Runner.Calls) != 0 {
				t.Errorf("%s: a rejected command did something: stdout %q log %v calls %v", c.name, stdout, h.fs.Log, h.sd.Runner.Calls)
			}
		}
	}
}

func TestInstallPrint(t *testing.T) {
	h := newHost(t)
	h.uid = 1000 // printing needs no privileges
	h.withConfigFile()
	h.cfg.StateDir = "/srv/kw/state" // missing: --print names it and does not create it
	h.fs.AddDir("/srv", 0o755, 0)
	h.fs.AddDir("/srv/kw", 0o755, 0)
	code, stdout, stderr := runCmd("install", "--print", "--interval", "30m", "--weekly-report", "Sun 23:59")
	if code != ExitOK || stderr != "" {
		t.Fatalf("exit = %d stderr = %q", code, stderr)
	}
	if h.fs.Exists("/srv/kw/state") {
		t.Error("--print created state_dir")
	}
	for _, want := range []string{
		"# ===== keepwatch-check.service =====", "# ===== keepwatch-report.timer =====",
		"ExecStart=/usr/local/bin/keepwatch check --config /etc/keepwatch/keepwatch.yaml",
		"ExecStart=/usr/local/bin/keepwatch report --weekly --config /etc/keepwatch/keepwatch.yaml",
		"ReadWritePaths=/srv/kw/state", "OnUnitActiveSec=30min", "OnCalendar=Sun *-*-* 23:59:00",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("--print output lacks %q:\n%s", want, stdout)
		}
	}
	if len(h.fs.Log) != 0 || len(h.sd.Runner.Calls) != 0 {
		t.Errorf("--print changed or ran something: %v %v", h.fs.Log, h.sd.Runner.Calls)
	}
}

func TestInstallPrintRefusesAnUnsafeBinaryPath(t *testing.T) {
	h := newHost(t)
	h.withConfigFile()
	for exe, want := range map[string]string{
		"/tmp/keepwatch":              "the keepwatch binary /tmp/keepwatch is under /tmp",
		"/home/me/my tools/keepwatch": "keepwatch binary",
		"/opt/kw%n/keepwatch":         "keepwatch binary",
	} {
		h.exe = exe
		if code, stdout, stderr := runCmd("install", "--print"); code != ExitUsage || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit = %d stdout %q stderr %q", exe, code, stdout, stderr)
		}
	}
}

// --print is install without the writing: what install refuses, --print
// refuses with the same words and prints no unit, and neither of the two
// looking modes creates anything.
func TestInstallPrintAndDryRunRefuseWhatInstallRefuses(t *testing.T) {
	cases := map[string]struct {
		setup func(h *hostRig)
		want  string
	}{
		"a missing configuration": {func(h *hostRig) { h.fs.Remove("/etc/keepwatch/keepwatch.yaml") }, "keepwatch init"},
		"a token file under /tmp": {func(h *hostRig) {
			h.cfg.Notify.Ntfy = &config.Ntfy{URL: "https://ntfy.example.org", Topic: "x", TokenFile: "/tmp/kwtok/ntfy.token"}
		}, "the directory of notify.ntfy.token_file /tmp/kwtok is under /tmp"},
		"a state_dir whose parent a user owns": {func(h *hostRig) {
			h.fs.AddDir("/home", 0o755, 0)
			h.fs.AddDir("/home/tester", 0o750, 1000)
			h.cfg.StateDir = "/home/tester/kwstate"
		}, "state_dir /home/tester/kwstate cannot be created in a trusted place: /home/tester is owned by uid 1000"},
		"a configuration directory a user can write": {func(h *hostRig) { h.fs.AddDir("/etc/keepwatch", 0o777, 0) },
			"the configuration directory /etc/keepwatch cannot be trusted"},
	}
	for name, c := range cases {
		h := newHost(t)
		h.withConfigFile()
		c.setup(h)
		var first string
		for _, args := range [][]string{{"install"}, {"install", "--dry-run"}, {"install", "--print"}, {"install", "--print", "--dry-run"}} {
			code, stdout, stderr := runCmd(args...)
			if code != ExitUsage || stdout != "" || !strings.Contains(stderr, c.want) {
				t.Errorf("%s %v: exit = %d stdout %q stderr %q", name, args, code, stdout, stderr)
			}
			if first == "" {
				first = stderr
			}
			if stderr != first {
				t.Errorf("%s %v: the message differs from the one of install:\n%s%s", name, args, first, stderr)
			}
		}
		if len(h.fs.Log) != 0 || len(h.sd.Runner.Calls) != 0 {
			t.Errorf("%s: a refused command did something: %v %v", name, h.fs.Log, h.sd.Runner.Calls)
		}
	}
	// Accepted, a missing state_dir is created by install alone.
	h := newHost(t)
	h.withConfigFile()
	for _, args := range [][]string{{"install", "--dry-run"}, {"install", "--print"}} {
		if code, _, stderr := runCmd(args...); code != ExitOK {
			t.Fatalf("%v: exit = %d stderr = %q", args, code, stderr)
		}
		if h.fs.Exists("/var/lib/keepwatch") || len(h.fs.Log) != 0 {
			t.Fatalf("%v created something: %v", args, h.fs.Log)
		}
	}
	if code, _, stderr := runCmd("install"); code != ExitOK || !h.fs.Exists("/var/lib/keepwatch") {
		t.Errorf("install: exit = %d stderr = %q", code, stderr)
	}
}

func TestInstallUsesThePathOfTheConfigurationFile(t *testing.T) {
	h := newHost(t)
	h.fs.AddDir("/srv", 0o755, 0)
	h.fs.AddDir("/srv/kw", 0o750, 0)
	h.fs.AddFile("/srv/kw/main.yaml", 0o640, 0, "{}\n")
	code, stdout, _ := runCmd("install", "--print", "--config", "/srv/kw/../kw/main.yaml")
	if code != ExitOK || !strings.Contains(stdout, "--config /srv/kw/main.yaml\n") {
		t.Errorf("exit = %d\n%s", code, stdout)
	}
	if code, _, stderr := runCmd("install", "--print", "--config", "/srv/my config.yaml"); code != ExitUsage || !strings.Contains(stderr, "configuration file") {
		t.Errorf("exit = %d stderr = %q", code, stderr)
	}
}

func TestInstallEndToEndOnTheFakeHost(t *testing.T) {
	h := newHost(t)
	h.withConfigFile()
	code, stdout, stderr := runCmd("install")
	if code != ExitOK {
		t.Fatalf("exit = %d stderr = %q\n%s", code, stderr, stdout)
	}
	if !h.sd.Enabled[install.CheckTimer] || !h.sd.Enabled[install.ReportTimer] {
		t.Error("the timers are not enabled")
	}
	code, stdout, _ = runCmd("install")
	if code != ExitOK || !strings.Contains(stdout, "already installed, nothing to change") {
		t.Errorf("second run: exit = %d\n%s", code, stdout)
	}
	code, stdout, _ = runCmd("uninstall")
	if code != ExitOK || h.fs.Exists("/etc/systemd/system/"+install.CheckTimer) {
		t.Errorf("uninstall: exit = %d\n%s", code, stdout)
	}
}

// watch.enabled of the configuration decides whether install starts the
// watch service; the unit file is written either way, and a later install
// with the other value turns the service on or off.
func TestInstallFollowsWatchEnabled(t *testing.T) {
	watch := "/etc/systemd/system/" + install.WatchService
	h := newHost(t)
	h.withConfigFile()
	for _, enabled := range []bool{false, true, false} {
		h.cfg.Watch.Enabled = enabled
		code, stdout, stderr := runCmd("install")
		if code != ExitOK {
			t.Fatalf("watch.enabled %v: exit = %d stderr = %q\n%s", enabled, code, stderr, stdout)
		}
		if !h.fs.Exists(watch) {
			t.Errorf("watch.enabled %v: the watch unit file is not written", enabled)
		}
		if got := h.sd.Enabled[install.WatchService] && h.sd.Active[install.WatchService]; got != enabled {
			t.Errorf("watch.enabled %v: the watch service enabled and running = %v\n%s", enabled, got, stdout)
		}
		if want := "watch.enabled is " + strconv.FormatBool(enabled); !strings.Contains(stdout, want) {
			t.Errorf("watch.enabled %v: the output lacks %q:\n%s", enabled, want, stdout)
		}
	}
	code, stdout, _ := runCmd("install", "--print")
	if code != ExitOK || !strings.Contains(stdout, "# ===== "+install.WatchService+" =====") {
		t.Errorf("--print: exit = %d, no watch unit:\n%s", code, stdout)
	}
	h.cfg.Watch.Enabled = true
	if code, stdout, _ := runCmd("install"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stdout)
	}
	if code, stdout, _ := runCmd("uninstall"); code != ExitOK || h.fs.Exists(watch) || h.sd.Active[install.WatchService] || h.sd.Enabled[install.WatchService] {
		t.Errorf("uninstall: exit = %d, the watch service is left behind\n%s", code, stdout)
	}
}

// With watch.enabled true, install refuses before it writes when journalctl
// cannot be resolved the way the watch daemon resolves it, as the programs row
// of doctor already reports: install, --dry-run and --print all exit 2, write
// and print nothing, and name the cause and the remedy. With watch.enabled
// false journalctl is not looked for and install succeeds. Every combination
// of the two inputs runs in each of the three modes, through the command line.
// The production rows keep hostOps.resolver nil, so the command builds the
// resolver the watch daemon builds its streamer with, over one temporary
// directory (the way TestWatchStreamerAllowsOnlyJournalctl makes one): with no
// journalctl in it install refuses, with an executable journalctl in it it
// succeeds.
func TestInstallRefusesWhenTheWatcherCannotFindJournalctl(t *testing.T) {
	notFound := fmt.Errorf("%w: journalctl", execx.ErrNotFound)
	refused := fmt.Errorf("%w: journalctl (resolves to /tmp/journalctl)", execx.ErrNotAllowed)
	cases := []struct {
		name    string
		watch   bool
		resolve error
		want    string // a refusal names this; "" means install must succeed
		remedy  string // the remedy names this too
		// production leaves the rig's resolver nil and gives the command
		// one temporary search directory; journalctl puts an executable
		// journalctl into it.
		production bool
		journalctl bool
	}{
		{"not found", true, notFound, "journalctl is not installed", "package systemd", false, false},
		{"refused by the execution layer", true, refused, "the execution layer refuses journalctl", "the real file in /usr/sbin, /usr/bin, /sbin or /bin", false, false},
		{"watch off, journalctl not found", false, notFound, "", "", false, false},
		{"watch off, journalctl refused", false, refused, "", "", false, false},
		{"production resolver, no journalctl in the search directory", true, nil, "journalctl is not installed", "package systemd", true, false},
		{"production resolver, journalctl in the search directory", true, nil, "", "", true, true},
		{"watch off, production resolver, no journalctl in the search directory", false, nil, "", "", true, false},
	}
	modes := [][]string{{"install"}, {"install", "--dry-run"}, {"install", "--print"}}
	for _, c := range cases {
		for _, args := range modes {
			h := newHost(t)
			h.withConfigFile()
			h.cfg.Watch.Enabled = c.watch
			h.resolver["journalctl"] = c.resolve
			if c.production {
				h.production = true
				bin := t.TempDir()
				if c.journalctl {
					if err := os.WriteFile(filepath.Join(bin, "journalctl"), []byte("#!/bin/sh\n"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				h.searchDirs = []string{bin}
			}
			code, stdout, stderr := runCmd(args...)
			if c.want == "" {
				if code != ExitOK {
					t.Errorf("%s %v: exit = %d stderr = %q, want success", c.name, args, code, stderr)
				}
				continue
			}
			if code != ExitUsage || stdout != "" {
				t.Errorf("%s %v: exit = %d stdout = %q, want 2 with no stdout", c.name, args, code, stdout)
			}
			if !strings.Contains(stderr, c.want) || !strings.Contains(stderr, c.remedy) || !strings.Contains(stderr, "watch.enabled to false") {
				t.Errorf("%s %v: stderr = %q, want the cause %q, the remedy %q and the way out through watch.enabled", c.name, args, stderr, c.want, c.remedy)
			}
			if len(h.fs.Log) != 0 || len(h.sd.Runner.Calls) != 0 {
				t.Errorf("%s %v: a refused install did something: %v %v", c.name, args, h.fs.Log, h.sd.Runner.Calls)
			}
		}
	}
}

func TestUninstallHelpNamesTheFilesOfTheWatchService(t *testing.T) {
	newHost(t)
	var out, errb bytes.Buffer
	dispatch(env{ctx: context.Background()}, []string{"uninstall", "--help"}, &out, &errb)
	help := out.String() + errb.String()
	for _, want := range []string{"incidents", "audit log", "journal cursor", "login baseline", "requests", "lock"} {
		if !strings.Contains(help, want) {
			t.Errorf("the help of uninstall lacks %q:\n%s", want, help)
		}
	}
}

func TestInstallExitCodes(t *testing.T) {
	t.Run("not root is 2", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.uid = 1000
		if code, _, stderr := runCmd("install"); code != ExitUsage || !strings.Contains(stderr, "root") {
			t.Errorf("exit = %d stderr = %q", code, stderr)
		}
	})
	t.Run("a file without the marker is 2 and nothing is written", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.fs.AddFile("/etc/systemd/system/"+install.CheckService, 0o644, 0, "[Unit]\n")
		code, _, stderr := runCmd("install")
		if code != ExitUsage || !strings.Contains(stderr, install.CheckService) || !strings.Contains(stderr, "not written by keepwatch") {
			t.Errorf("exit = %d stderr = %q", code, stderr)
		}
		if len(h.fs.Log) != 0 {
			t.Errorf("wrote %v", h.fs.Log)
		}
	})
	t.Run("a binary a user can change is 2 and nothing is written", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.fs.AddFile("/usr/local/bin/keepwatch", 0o755, 1000, "")
		code, _, stderr := runCmd("install")
		if code != ExitUsage || !strings.Contains(stderr, "cannot be trusted to run as root") || !strings.Contains(stderr, "install -o root -g root") {
			t.Errorf("exit = %d stderr = %q", code, stderr)
		}
		if len(h.fs.Log) != 0 {
			t.Errorf("wrote %v", h.fs.Log)
		}
	})
	t.Run("a configuration file or state_dir the sandbox hides is 2 and nothing is written", func(t *testing.T) {
		h := newHost(t)
		h.fs.AddDir("/tmp", 0o1777, 0)
		h.fs.AddDir("/tmp/kwc", 0o755, 0)
		h.fs.AddFile("/tmp/kwc/keepwatch.yaml", 0o644, 0, "{}\n")
		code, _, stderr := runCmd("install", "--config", "/tmp/kwc/keepwatch.yaml")
		if code != ExitUsage || !strings.Contains(stderr, "under /tmp") || !strings.Contains(stderr, "put it elsewhere") {
			t.Errorf("config under /tmp: exit = %d stderr = %q", code, stderr)
		}
		h.cfg.StateDir = "/tmp/kwstate"
		h.withConfigFile()
		code, _, stderr = runCmd("install")
		if code != ExitUsage || !strings.Contains(stderr, "state_dir") || !strings.Contains(stderr, "under /tmp") {
			t.Errorf("state_dir under /tmp: exit = %d stderr = %q", code, stderr)
		}
		if len(h.fs.Log) != 0 || len(h.sd.Runner.Calls) != 0 {
			t.Errorf("a refused install did something: %v %v", h.fs.Log, h.sd.Runner.Calls)
		}
	})
	t.Run("a state_dir with a trailing slash is 0 and the unit records the cleaned path", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.cfg.StateDir = "/srv/kw/"
		h.fs.AddDir("/srv", 0o755, 0)
		code, stdout, stderr := runCmd("install")
		unit, _ := h.fs.Content("/etc/systemd/system/" + install.CheckService)
		if code != ExitOK || !strings.Contains(unit, "\nReadWritePaths=/srv/kw\n") {
			t.Errorf("exit = %d stderr = %q\n%s\nunit:\n%s", code, stderr, stdout, unit)
		}
	})
	t.Run("a failing systemctl is 1", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.sd.Fail["enable"] = execx.Result{ExitCode: 1, Stderr: []byte("denied")}
		if code, _, stderr := runCmd("install"); code != ExitError || !strings.Contains(stderr, "denied") {
			t.Errorf("exit = %d stderr = %q", code, stderr)
		}
	})
	t.Run("an invalid configuration is 2 and listed", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.cfgErr = config.Errors{{File: "/etc/keepwatch/keepwatch.yaml", Line: 4, Msg: "unknown key"}}
		code, _, stderr := runCmd("install")
		if code != ExitUsage || !strings.Contains(stderr, "keepwatch.yaml:4") {
			t.Errorf("exit = %d stderr = %q", code, stderr)
		}
		if len(h.fs.Log) != 0 {
			t.Errorf("wrote %v", h.fs.Log)
		}
	})
	t.Run("a missing configuration is refused with exit 2 and the hint, also as a dry run", func(t *testing.T) {
		h := newHost(t)
		for _, args := range [][]string{{"install"}, {"install", "--dry-run"}} {
			code, stdout, stderr := runCmd(args...)
			if code != ExitUsage || !strings.Contains(stderr, "keepwatch init") || !strings.Contains(stderr, "does not exist") || stdout != "" {
				t.Errorf("%v: exit = %d stderr = %q stdout = %q", args, code, stderr, stdout)
			}
		}
		if len(h.fs.Log) != 0 || len(h.sd.Runner.Calls) != 0 {
			t.Errorf("a refused install did something: %v %v", h.fs.Log, h.sd.Runner.Calls)
		}
	})
	t.Run("dry run lists and changes nothing", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.uid = 1000
		code, stdout, _ := runCmd("install", "--dry-run")
		if code != ExitOK || !strings.Contains(stdout, "would create") || len(h.fs.Log) != 0 {
			t.Errorf("exit = %d log %v\n%s", code, h.fs.Log, stdout)
		}
	})
}

func TestUninstallCommand(t *testing.T) {
	t.Run("flags", func(t *testing.T) {
		newHost(t)
		for _, args := range [][]string{{"uninstall", "--bogus"}, {"uninstall", "now"}, {"uninstall", "--purge=maybe"}} {
			if code, _, _ := runCmd(args...); code != ExitUsage {
				t.Errorf("%v: exit = %d, want 2", args, code)
			}
		}
	})
	t.Run("purge uses the state_dir of the configuration", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.cfg.StateDir = "/srv/state"
		h.fs.AddDir("/srv", 0o755, 0)
		h.fs.AddDir("/srv/state", 0o700, 0)
		h.fs.AddFile("/srv/state/state.json", 0o600, 0, "{}")
		h.fs.AddDir("/var/lib/keepwatch", 0o700, 0)
		h.fs.AddFile("/var/lib/keepwatch/state.json", 0o600, 0, "{}")
		if code, stdout, stderr := runCmd("uninstall", "--purge"); code != ExitOK {
			t.Fatalf("exit = %d stderr = %q\n%s", code, stderr, stdout)
		}
		if h.fs.Exists("/srv/state/state.json") || !h.fs.Exists("/var/lib/keepwatch/state.json") {
			t.Error("--purge did not follow state_dir")
		}
	})
	t.Run("purge refuses a state_dir that is not clean or is /, as the configuration has it", func(t *testing.T) {
		for _, c := range []struct {
			dir string
			// cleaned is the path the message says to write instead, empty
			// when it names none.
			cleaned string
		}{
			{dir: "/"},
			{dir: "/srv/.."},
			{dir: "/srv/state/../x", cleaned: "/srv/x"},
			{dir: "/var/lib/keepwatch/", cleaned: "/var/lib/keepwatch"},
			// The real loader refuses a relative state_dir (see the test of a
			// configuration that does not load); purge does not rely on it.
			{dir: "var/lib/keepwatch"},
		} {
			dir := c.dir
			h := newHost(t)
			h.withConfigFile()
			h.cfg.StateDir = dir
			h.fs.AddDir("/var/lib/keepwatch", 0o700, 0)
			h.fs.AddFile("/var/lib/keepwatch/state.json", 0o600, 0, "{}")
			code, _, stderr := runCmd("uninstall", "--purge")
			if code != ExitUsage || !strings.Contains(stderr, `sets state_dir "`+dir+`"`) {
				t.Errorf("%s: exit = %d stderr = %q", dir, code, stderr)
			}
			if c.cleaned == "" && strings.Contains(stderr, "write it as") || c.cleaned != "" && !strings.Contains(stderr, `(write it as "`+c.cleaned+`")`) {
				t.Errorf("%s: the cleaned path in the message, want %q: %q", dir, c.cleaned, stderr)
			}
			if len(h.fs.Log) != 0 || len(h.sd.Runner.Calls) != 0 {
				t.Errorf("%s: a refused purge did something: %v %v", dir, h.fs.Log, h.sd.Runner.Calls)
			}
		}
	})
	t.Run("purge with a configuration that does not load for its relative state_dir", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		real := dir + "/keepwatch.yaml"
		if err := os.WriteFile(real, []byte("state_dir: ../kw\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name      string
			installed bool // units that record /srv/kw
			purged    string
			kept      string
		}{
			{"the units record a directory: it is purged", true, "/srv/kw", "/var/lib/keepwatch"},
			{"no units: the default is purged", false, "/var/lib/keepwatch", "/srv/kw"},
		} {
			h := newHost(t)
			h.withConfigFile()
			h.cfg.StateDir = "/srv/kw"
			h.fs.AddDir("/srv", 0o755, 0)
			if c.installed {
				if code, _, stderr := runCmd("install"); code != ExitOK {
					t.Fatalf("%s: install: %d %q", c.name, code, stderr)
				}
			}
			for _, d := range []string{c.purged, c.kept} {
				h.fs.AddDir(d, 0o700, 0)
				h.fs.AddFile(d+"/state.json", 0o600, 0, "{}")
			}
			old := opsFor
			opsFor = func(e env) hostOps {
				o := old(e)
				o.loadConfig = func(string) (*config.Config, error) { return config.Load(real) }
				return o
			}
			t.Cleanup(func() { opsFor = old })
			code, stdout, stderr := runCmd("uninstall", "--purge")
			if code != ExitOK || !strings.Contains(stdout, "state_dir: must be an absolute path") {
				t.Errorf("%s: exit = %d stderr = %q\n%s", c.name, code, stderr, stdout)
			}
			if h.fs.Exists(c.purged+"/state.json") || !h.fs.Exists(c.kept+"/state.json") {
				t.Errorf("%s: the wrong directory was purged:\n%s", c.name, stdout)
			}
		}
	})
	t.Run("purge with an unreadable configuration falls back to the default and says so", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.cfgErr = config.Errors{{File: "/etc/keepwatch/keepwatch.yaml", Line: 1, Msg: "bad"}}
		h.fs.AddDir("/var/lib/keepwatch", 0o700, 0)
		h.fs.AddFile("/var/lib/keepwatch/state.json", 0o600, 0, "{}")
		code, stdout, _ := runCmd("uninstall", "--purge")
		if code != ExitOK || !strings.Contains(stdout, "warning") || h.fs.Exists("/var/lib/keepwatch/state.json") {
			t.Errorf("exit = %d stdout = %q", code, stdout)
		}
	})
	t.Run("purge of a configuration that is not keepwatch's is refused with exit 2 and leaves it", func(t *testing.T) {
		h := newHost(t)
		h.fs.AddDir("/etc/otherapp", 0o755, 0)
		h.fs.AddFile("/etc/otherapp/otherapp.yaml", 0o644, 0, "a: 1\n")
		h.fs.AddFile("/etc/otherapp/empty.yaml", 0o644, 0, "")
		for _, f := range []string{"otherapp.yaml", "empty.yaml"} {
			code, stdout, stderr := runCmd("uninstall", "--purge", "--config", "/etc/otherapp/"+f)
			if code != ExitUsage || !strings.Contains(stderr, "by hand") || !strings.Contains(stdout, "left /etc/otherapp/"+f) {
				t.Errorf("%s: exit = %d stderr = %q stdout = %q", f, code, stderr, stdout)
			}
			if !h.fs.Exists("/etc/otherapp/"+f) || !h.fs.Exists("/etc/otherapp") {
				t.Errorf("%s was removed", f)
			}
		}
	})
	t.Run("purge follows the --config recorded in the units, and an explicit other --config is refused", func(t *testing.T) {
		h := newHost(t)
		h.fs.AddDir("/srv", 0o755, 0)
		h.fs.AddDir("/srv/kw", 0o755, 0)
		h.fs.AddFile("/srv/kw/main.yaml", 0o644, 0, "{}\n")
		h.fs.AddFile("/srv/kw/other.yaml", 0o644, 0, "{}\n")
		h.cfg.StateDir = "/srv/kw/state"
		if code, _, stderr := runCmd("install", "--config", "/srv/kw/main.yaml"); code != ExitOK {
			t.Fatalf("install: %d %q", code, stderr)
		}
		if code, _, stderr := runCmd("uninstall", "--purge", "--config", "/srv/kw/other.yaml"); code != ExitUsage || !strings.Contains(stderr, "by hand") {
			t.Errorf("another --config: exit = %d stderr = %q", code, stderr)
		}
		if !h.fs.Exists("/srv/kw/other.yaml") || h.fs.Exists("/srv/kw/state/state.json") || h.fs.Exists("/etc/systemd/system/"+install.CheckTimer) {
			t.Error("the refusal did not leave the foreign file or did not do the provable work")
		}
		// The units are gone now; the recorded path is no longer known.
		if code, _, _ := runCmd("uninstall", "--purge", "--config", "/srv/kw/main.yaml"); code != ExitUsage || !h.fs.Exists("/srv/kw/main.yaml") {
			t.Errorf("after the units are gone a custom --config is not proven: exit = %d", code)
		}
	})
	t.Run("purge without --config uses the recorded one", func(t *testing.T) {
		h := newHost(t)
		h.fs.AddDir("/srv", 0o755, 0)
		h.fs.AddDir("/srv/kw", 0o755, 0)
		h.fs.AddFile("/srv/kw/main.yaml", 0o644, 0, "{}\n")
		h.cfg.StateDir = "/srv/kw/state"
		if code, _, stderr := runCmd("install", "--config", "/srv/kw/main.yaml"); code != ExitOK {
			t.Fatalf("install: %d %q", code, stderr)
		}
		if code, stdout, stderr := runCmd("uninstall", "--purge"); code != ExitOK || h.fs.Exists("/srv/kw/main.yaml") {
			t.Errorf("exit = %d stderr = %q\n%s", code, stderr, stdout)
		}
	})
	t.Run("not root is 2", func(t *testing.T) {
		h := newHost(t)
		h.uid = 1000
		if code, _, _ := runCmd("uninstall"); code != ExitUsage {
			t.Errorf("exit = %d", code)
		}
	})
}

func TestDoctorCommand(t *testing.T) {
	healthy := func(t *testing.T) *hostRig {
		h := newHost(t)
		h.withConfigFile()
		h.cfg.Notify.Ntfy = &config.Ntfy{URL: "https://ntfy.example.org", Topic: "x"}
		if code, _, stderr := runCmd("install"); code != ExitOK {
			t.Fatalf("install: %d %q", code, stderr)
		}
		return h
	}
	t.Run("healthy is 0", func(t *testing.T) {
		healthy(t)
		code, stdout, stderr := runCmd("doctor")
		if code != ExitOK || !strings.Contains(stdout, "doctor: all ok") {
			t.Errorf("exit = %d stderr = %q\n%s", code, stderr, stdout)
		}
	})
	t.Run("a problem is 1", func(t *testing.T) {
		h := healthy(t)
		h.fs.Remove("/run/sshd")
		code, stdout, _ := runCmd("doctor")
		if code != ExitError || !strings.Contains(stdout, "/run/sshd does not exist") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
	})
	t.Run("warnings alone are 0", func(t *testing.T) {
		h := healthy(t)
		h.resolver["fail2ban-client"] = execx.ErrNotFound
		code, stdout, _ := runCmd("doctor")
		if code != ExitOK || !strings.Contains(stdout, "will be skipped") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
	})
	t.Run("the check ids of a missing program are named", func(t *testing.T) {
		h := healthy(t)
		h.resolver["ss"] = execx.ErrNotFound
		_, stdout, _ := runCmd("doctor")
		if !strings.Contains(stdout, "network.listeners: ss not found") {
			t.Errorf("\n%s", stdout)
		}
	})
	t.Run("flags", func(t *testing.T) {
		newHost(t)
		for _, args := range [][]string{{"doctor", "--bogus"}, {"doctor", "extra"}} {
			if code, _, _ := runCmd(args...); code != ExitUsage {
				t.Errorf("%v: exit = %d, want 2", args, code)
			}
		}
	})
}

// withNtfy configures notify.ntfy on the fake host and returns the fake server.
func withNtfy(t *testing.T, h *hostRig) *fakeNtfy {
	t.Helper()
	n := newFakeNtfy(t)
	h.cfg.Notify.Ntfy = &config.Ntfy{URL: n.srv.URL, Topic: "kw-test"}
	return n
}

// installedNtfyHost is a host with notify.ntfy configured and the units
// installed, so that doctor has nothing else to say.
func installedNtfyHost(t *testing.T) (*hostRig, *fakeNtfy) {
	t.Helper()
	h := newHost(t)
	n := withNtfy(t, h)
	h.withConfigFile()
	if code, _, stderr := runCmd("install"); code != ExitOK {
		t.Fatalf("install: %d %q", code, stderr)
	}
	return h, n
}

func runDoctorEnv(h *hostRig, e env, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	if e.ctx == nil {
		e.ctx = context.Background()
	}
	return dispatch(e, append([]string{"doctor"}, args...), &out, &errb), out.String(), errb.String()
}

type failingNotifier struct{ err error }

func (f failingNotifier) Send(context.Context, notify.Message) error { return f.err }

func TestDoctorSendTest(t *testing.T) {
	quick := []notify.Option{notify.WithBackoff(0)}
	t.Run("delivers one short test message and exits 0", func(t *testing.T) {
		h, n := installedNtfyHost(t)
		logs := len(h.fs.Log)
		code, stdout, stderr := runDoctorEnv(h, env{notifyOpts: quick}, "--send-test")
		if code != ExitOK || !strings.Contains(stdout, "send-test: the test message was delivered") {
			t.Fatalf("exit = %d stderr = %q\n%s", code, stderr, stdout)
		}
		if n.count() != 1 {
			t.Fatalf("%d requests, want 1", n.count())
		}
		r := n.last()
		if r.Method != "POST" || r.Path != "/kw-test" || !strings.Contains(r.Body, "doctor --send-test") || len(r.Body) > 300 {
			t.Errorf("request = %+v", r)
		}
		if got := r.Header.Get("Title"); got != "keepwatch test message" {
			t.Errorf("title = %q", got)
		}
		if p := r.Header.Get("Priority"); p != "2" || r.Header.Get("Tags") != "keepwatch" {
			t.Errorf("priority %q tags %q", p, r.Header.Get("Tags"))
		}
		if len(h.fs.Log) != logs {
			t.Errorf("--send-test wrote: %v", h.fs.Log[logs:])
		}
	})
	t.Run("without --send-test nothing is sent", func(t *testing.T) {
		h, n := installedNtfyHost(t)
		runDoctorEnv(h, env{notifyOpts: quick})
		if n.count() != 0 {
			t.Errorf("%d requests without --send-test", n.count())
		}
	})
	t.Run("a refused delivery is a problem with the reason, exit 1, no secret", func(t *testing.T) {
		h, n := installedNtfyHost(t)
		n.answer(401)
		code, stdout, _ := runDoctorEnv(h, env{notifyOpts: quick}, "--send-test")
		if code != ExitError || !strings.Contains(stdout, "PROBLEM send-test: the test message was not delivered: ntfy:") || strings.Count(stdout, "PROBLEM") != 1 {
			t.Fatalf("exit = %d\n%s", code, stdout)
		}
		line := stdout[strings.Index(stdout, "PROBLEM send-test"):]
		if strings.Contains(line, n.srv.URL) || strings.Contains(line, "kw-test") {
			t.Errorf("the server address or the topic is in the finding:\n%s", line)
		}
	})
	t.Run("a server that is down is a problem", func(t *testing.T) {
		h, n := installedNtfyHost(t)
		n.srv.Close()
		code, stdout, _ := runDoctorEnv(h, env{notifyOpts: append(quick, notify.WithTimeout(time.Second))}, "--send-test")
		if code != ExitError || !strings.Contains(stdout, "PROBLEM send-test: the test message was not delivered") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
	})
	t.Run("without notify.ntfy there is nothing to send to", func(t *testing.T) {
		h := newHost(t)
		code, stdout, _ := runDoctorEnv(h, env{}, "--send-test")
		if code != ExitError || !strings.Contains(stdout, "PROBLEM send-test: no test message sent: notify.ntfy is not configured") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
	})
	t.Run("an invalid configuration sends nothing", func(t *testing.T) {
		h := newHost(t)
		n := withNtfy(t, h)
		h.cfgErr = config.Errors{{File: "/etc/keepwatch/keepwatch.yaml", Line: 2, Msg: "bad"}}
		code, stdout, _ := runDoctorEnv(h, env{notifyOpts: quick}, "--send-test")
		if code != ExitError || n.count() != 0 || !strings.Contains(stdout, "PROBLEM send-test: no test message sent: the configuration is not valid") {
			t.Errorf("exit = %d requests = %d\n%s", code, n.count(), stdout)
		}
	})
	t.Run("the redactor runs over the error", func(t *testing.T) {
		h, _ := installedNtfyHost(t)
		h.cfg.Redact.Patterns = []string{"secret-[0-9]+"}
		code, stdout, _ := runDoctorEnv(h, env{notifier: failingNotifier{errors.New("boom secret-12345")}}, "--send-test")
		if code != ExitError || strings.Contains(stdout, "secret-12345") || !strings.Contains(stdout, "not delivered: boom [REDACTED]") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
	})
	t.Run("the redactor runs over the message", func(t *testing.T) {
		h := newHost(t)
		n := withNtfy(t, h)
		h.cfg.Redact.Patterns = []string{"doctor"}
		runDoctorEnv(h, env{notifyOpts: quick}, "--send-test")
		if strings.Contains(n.last().Body, "doctor") {
			t.Errorf("body = %q", n.last().Body)
		}
	})
}

// The scheduled runs notify exactly when notify.ntfy is configured in the
// configuration install validated.
func TestInstallAddsNotifyOnlyWhenConfigured(t *testing.T) {
	unitText := func(h *hostRig, name string) string {
		s, _ := h.fs.Content("/etc/systemd/system/" + name)
		return s
	}
	t.Run("configured", func(t *testing.T) {
		h := newHost(t)
		withNtfy(t, h)
		h.withConfigFile()
		code, stdout, stderr := runCmd("install")
		if code != ExitOK {
			t.Fatalf("exit = %d %q", code, stderr)
		}
		if !strings.Contains(unitText(h, install.CheckService), " check --notify --config ") || !strings.Contains(unitText(h, install.ReportService), " report --weekly --notify --config ") {
			t.Errorf("the services do not notify:\n%s", unitText(h, install.CheckService))
		}
		if !strings.Contains(stdout, "the scheduled runs notify") {
			t.Errorf("no word about notifying:\n%s", stdout)
		}
		if code, stdout, _ := runCmd("doctor"); code != ExitOK || strings.Contains(stdout, "warn    units") {
			t.Errorf("doctor after install: exit = %d\n%s", code, stdout)
		}
	})
	t.Run("not configured", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		code, stdout, _ := runCmd("install")
		if code != ExitOK {
			t.Fatalf("exit = %d", code)
		}
		for _, n := range []string{install.CheckService, install.ReportService} {
			if strings.Contains(unitText(h, n), "--notify") {
				t.Errorf("%s notifies although notify.ntfy is not configured", n)
			}
		}
		if !strings.Contains(stdout, "the scheduled runs do not notify: notify.ntfy is not configured") {
			t.Errorf("no word about not notifying:\n%s", stdout)
		}
	})
	t.Run("ntfy added later: install again updates the services, and doctor warned before", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		if code, _, _ := runCmd("install"); code != ExitOK {
			t.Fatal("install failed")
		}
		withNtfy(t, h)
		code, stdout, _ := runCmd("doctor")
		if code != ExitError || !strings.Contains(stdout, "PROBLEM units: notify.ntfy is configured, but /etc/systemd/system/keepwatch-check.service runs without --notify") {
			t.Fatalf("doctor: exit = %d\n%s", code, stdout)
		}
		h.sd.Runner.Calls = nil
		code, stdout, _ = runCmd("install")
		if code != ExitOK || !strings.Contains(stdout, "update /etc/systemd/system/"+install.CheckService) || !strings.Contains(unitText(h, install.CheckService), "--notify") {
			t.Fatalf("install: exit = %d\n%s", code, stdout)
		}
		for _, l := range h.sd.Mutations() {
			if strings.Contains(l, "restart") {
				t.Errorf("a timer was restarted for a service change: %s", l)
			}
		}
		if code, stdout, _ := runCmd("doctor"); code != ExitOK || strings.Contains(stdout, "warn    units") {
			t.Errorf("doctor after: exit = %d\n%s", code, stdout)
		}
	})
	t.Run("ntfy removed later: doctor says every run exits 3", func(t *testing.T) {
		h := newHost(t)
		withNtfy(t, h)
		h.withConfigFile()
		if code, _, _ := runCmd("install"); code != ExitOK {
			t.Fatal("install failed")
		}
		h.cfg.Notify.Ntfy = nil
		code, stdout, _ := runCmd("doctor")
		if code != ExitError || !strings.Contains(stdout, "PROBLEM units") || !strings.Contains(stdout, "runs with --notify, but notify.ntfy is not configured") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
	})
}

// The default host access must be the real one: opsFor is only replaced by
// tests, and a command run in a test that forgot to replace it would act on
// the machine. This pins what the default builds.
func TestDefaultHostAccessIsTheRealOne(t *testing.T) {
	h := hostOps{}.withDefaults(env{}, nil)
	if _, ok := h.fs.(install.OSFS); !ok {
		t.Errorf("fs = %T", h.fs)
	}
	if _, ok := h.runner.(*execx.Real); !ok {
		t.Errorf("runner = %T", h.runner)
	}
	if h.geteuid == nil || h.exe == nil || h.loadConfig == nil || h.state == nil {
		t.Error("a default is missing")
	}
	if got := strings.Join(h.searchDirs, ":"); got != execx.SearchPath {
		t.Errorf("searchDirs = %v, want the real ones %q", h.searchDirs, execx.SearchPath)
	}
	if h.geteuid() != os.Geteuid() {
		t.Errorf("geteuid = %d", h.geteuid())
	}
}

// A configuration whose notify.ntfy cannot be turned into a notifier is refused
// where it is written down: config check, install and doctor all go through the
// real loader, which applies the rule of notify.NewNtfy. Before, such a
// configuration passed all three and then every scheduled run exited 3.
func TestABadNtfyConfigurationIsRefusedEverywhere(t *testing.T) {
	cases := []struct {
		name, url, topic, want string
	}{
		{"topic with a dot", "https://ntfy.example.org", "kw.alerts", "notify.ntfy.topic must be 1 to 64 characters"},
		{"topic too long", "https://ntfy.example.org", strings.Repeat("a", 65), "notify.ntfy.topic must be 1 to 64 characters"},
		{"credentials and a query", "http://kwuser:kwSECRETpass@127.0.0.1:80/?auth=QXV0aFNlY3JldA", "alerts", "must not hold credentials"},
		{"query only", "https://ntfy.example.org/?auth=kwSECRETq", "alerts", "query or a fragment"},
		{"fragment", "https://ntfy.example.org/#kwSECRETf", "alerts", "query or a fragment"},
		{"http to a remote host", "http://ntfy.example.org", "alerts", "http is only allowed for loopback hosts"},
		{"port out of range", "https://ntfy.example.org:99999", "alerts", "port must be between 1 and 65535"},
		{"not https", "ftp://ntfy.example.org", "alerts", "the scheme must be https"},
	}
	for _, c := range cases {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		real := dir + "/keepwatch.yaml"
		doc := "notify:\n  ntfy:\n    url: " + strconv.Quote(c.url) + "\n    topic: " + strconv.Quote(c.topic) + "\n"
		if err := os.WriteFile(real, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		h := newHost(t)
		h.withConfigFile()
		old := opsFor
		opsFor = func(e env) hostOps {
			o := old(e)
			o.loadConfig = func(string) (*config.Config, error) { return config.Load(real) }
			return o
		}
		t.Cleanup(func() { opsFor = old })
		noSecret := func(what, text string) {
			t.Helper()
			for _, secret := range []string{"kwSECRET", "kwuser", "QXV0aFNlY3JldA"} {
				if strings.Contains(text, secret) {
					t.Errorf("%s %s: the output holds %q:\n%s", c.name, what, secret, text)
				}
			}
		}

		code, stdout, stderr := runCmd("config", "check", "--config", real)
		if code != ExitError || !strings.Contains(stderr, "keepwatch.yaml:") || !strings.Contains(stderr, c.want) || stdout != "" {
			t.Errorf("%s: config check: exit = %d stderr = %q", c.name, code, stderr)
		}
		noSecret("config check", stderr)

		code, stdout, stderr = runCmd("install")
		if code != ExitUsage || !strings.Contains(stderr, c.want) || stdout != "" {
			t.Errorf("%s: install: exit = %d stderr = %q", c.name, code, stderr)
		}
		noSecret("install", stderr)
		if len(h.fs.Log) != 0 || len(h.sd.Runner.Calls) != 0 {
			t.Errorf("%s: a refused install did something: %v %v", c.name, h.fs.Log, h.sd.Runner.Calls)
		}

		for _, args := range [][]string{{"doctor"}, {"doctor", "--send-test"}} {
			code, stdout, _ = runCmd(args...)
			if code != ExitError || !strings.Contains(stdout, "PROBLEM config:") || !strings.Contains(stdout, c.want) {
				t.Errorf("%s: %v: exit = %d\n%s", c.name, args, code, stdout)
			}
			noSecret(strings.Join(args, " "), stdout)
		}
	}
}

// doctor without --config examines the configuration the installed units run
// with. The defect before: the units ran with a file that was not valid (every
// run exits 3) while the default file was fine, and doctor said "no problems".
func TestDoctorExaminesTheConfigurationOfTheInstalledUnits(t *testing.T) {
	const custom = "/srv/kw/main.yaml"
	setup := func(t *testing.T) (*hostRig, *fakeNtfy, *fakeNtfy) {
		h := newHost(t)
		h.withConfigFile()
		h.fs.AddDir("/srv", 0o755, 0)
		h.fs.AddDir("/srv/kw", 0o750, 0)
		h.fs.AddFile(custom, 0o640, 0, "{}\n")
		// The default file and the file of the units name different servers.
		def, own := withNtfy(t, h), newFakeNtfy(t)
		h.cfgs[custom] = &config.Config{Sources: config.Sources{Main: custom}, StateDir: "/srv/kw/state", Checks: map[string]config.Check{},
			Notify: config.Notify{Ntfy: &config.Ntfy{URL: own.srv.URL, Topic: "kw-own"}}}
		if code, _, stderr := runCmd("install", "--config", custom); code != ExitOK {
			t.Fatalf("install: %d %q", code, stderr)
		}
		return h, def, own
	}
	t.Run("an invalid configuration behind the units is a problem without --config", func(t *testing.T) {
		h, _, _ := setup(t)
		h.cfgErrs[custom] = config.Errors{{File: custom, Line: 3, Msg: "unknown key"}}
		code, stdout, _ := runCmd("doctor")
		if code != ExitError || !strings.Contains(stdout, "PROBLEM config: "+custom+":3: unknown key") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
	})
	t.Run("healthy, the report is about the file of the units", func(t *testing.T) {
		setup(t)
		code, stdout, _ := runCmd("doctor")
		if code != ExitOK || !strings.Contains(stdout, "config: "+custom+" is valid") || !strings.Contains(stdout, "doctor: all ok") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
	})
	t.Run("--send-test goes through the configuration of the units", func(t *testing.T) {
		h, def, own := setup(t)
		code, stdout, _ := runDoctorEnv(h, env{notifyOpts: []notify.Option{notify.WithBackoff(0)}}, "--send-test")
		if code != ExitOK || own.count() != 1 || def.count() != 0 || own.last().Path != "/kw-own" {
			t.Errorf("exit = %d, %d messages to the server of the units, %d to the one of the default file\n%s", code, own.count(), def.count(), stdout)
		}
	})
	t.Run("--config naming another file is a problem that names both", func(t *testing.T) {
		h, def, own := setup(t)
		code, stdout, _ := runDoctorEnv(h, env{notifyOpts: []notify.Option{notify.WithBackoff(0)}}, "--config", "/etc/keepwatch/../keepwatch/keepwatch.yaml", "--send-test")
		if code != ExitError || !strings.Contains(stdout, "runs with --config "+custom+", but this doctor run examined /etc/keepwatch/keepwatch.yaml (given with --config)") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
		// The test message goes through the file that was asked for.
		if def.count() != 1 || own.count() != 0 {
			t.Errorf("%d messages to the server of the given file, %d to the one of the units", def.count(), own.count())
		}
	})
	t.Run("--config naming the file of the units changes nothing", func(t *testing.T) {
		setup(t)
		if code, stdout, _ := runCmd("doctor", "--config", custom); code != ExitOK || !strings.Contains(stdout, "doctor: all ok") {
			t.Errorf("exit = %d\n%s", code, stdout)
		}
	})
}

// Names and configuration values reach stdout and stderr of install and
// uninstall with their control characters escaped; only the line breaks between
// two problems are real.
func TestInstallAndUninstallOutputIsEscaped(t *testing.T) {
	const invalid = "keepwatch install: the configuration is not valid, the service would fail to start:\n"
	t.Run("each configuration error is one line", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.cfgErr = config.Errors{
			{File: "/etc/keepwatch/conf.d/a\nb.yaml", Line: 2, Msg: "bad\x1b"},
			{File: "/etc/keepwatch/keepwatch.yaml", Msg: "x\u202ey"},
		}
		code, _, stderr := runCmd("install")
		want := invalid + `  /etc/keepwatch/conf.d/a\nb.yaml:2: bad\x1b` + "\n" + `  /etc/keepwatch/keepwatch.yaml: x\u202ey` + "\n"
		if code != ExitUsage || stderr != want {
			t.Errorf("exit = %d stderr = %q, want %q", code, stderr, want)
		}
	})
	t.Run("another error of reading the configuration", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.cfgErr = errors.New("open a\nb")
		code, _, stderr := runCmd("install")
		if want := `keepwatch install: open a\nb` + "\n"; code != ExitUsage || stderr != want {
			t.Errorf("exit = %d stderr = %q, want %q", code, stderr, want)
		}
	})
	t.Run("the binary cannot be found", func(t *testing.T) {
		newHost(t)
		old := opsFor
		opsFor = func(e env) hostOps {
			o := old(e)
			o.exe = func() (string, error) { return "", errors.New("no\x1bexe") }
			return o
		}
		t.Cleanup(func() { opsFor = old })
		code, _, stderr := runCmd("install")
		if code != ExitInternal || !strings.HasSuffix(stderr, `binary is: no\x1bexe`+"\n") {
			t.Errorf("exit = %d stderr = %q", code, stderr)
		}
	})
	t.Run("each placement problem is one line", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.fs.AddFile("/usr/local/bin/keepwatch", 0o755, 1000, "")
		h.cfg.Notify.Ntfy = &config.Ntfy{TokenFile: "/etc/keepwatch/to\nken"}
		code, _, stderr := runCmd("install")
		lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
		if code != ExitUsage || len(lines) != 2 || !strings.Contains(lines[1], `token_file /etc/keepwatch/to\nken does not exist`) {
			t.Errorf("exit = %d stderr = %q", code, stderr)
		}
	})
	t.Run("the warning of purge names the whole file", func(t *testing.T) {
		h := newHost(t)
		h.withConfigFile()
		h.cfgErr = config.Errors{{File: "/etc/keepwatch/conf.d/a\nb.yaml", Msg: "bad"}, {File: "/etc/keepwatch/keepwatch.yaml", Msg: "worse"}}
		code, stdout, stderr := runCmd("uninstall", "--purge")
		want := `warning: the configuration /etc/keepwatch/keepwatch.yaml cannot be read (/etc/keepwatch/conf.d/a\nb.yaml: bad)` + "\n"
		if code != ExitOK || !strings.Contains(stdout, want) {
			t.Errorf("exit = %d stderr = %q stdout = %q", code, stderr, stdout)
		}
	})
	t.Run("an argument the flags refuse", func(t *testing.T) {
		newHost(t)
		for _, cmd := range [][]string{{"install"}, {"uninstall"}, {"config", "check"}} {
			code, _, stderr := runCmd(append(cmd, "--no\x1bsuch\nflag")...)
			if want := "flag provided but not defined: " + `-no\x1bsuch\nflag` + "\n"; code != ExitUsage || stderr != want {
				t.Errorf("%v: exit = %d stderr = %q, want %q", cmd, code, stderr, want)
			}
		}
	})
	t.Run("an error of no known kind", func(t *testing.T) {
		// Install and uninstall return only refusals and failures, so this
		// branch is reached only here.
		var b bytes.Buffer
		code := installExit("uninstall", errors.New("a\nb"), &b)
		if want := `keepwatch uninstall: internal error: a\nb` + "\n"; code != ExitInternal || b.String() != want {
			t.Errorf("exit = %d output = %q, want %q", code, b.String(), want)
		}
	})
}
