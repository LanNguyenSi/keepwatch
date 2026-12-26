package probes_test

import (
	"context"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/catalog"
	"github.com/LanNguyenSi/keepwatch/internal/config"
	"github.com/LanNguyenSi/keepwatch/internal/engine"
	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/probes"
	"github.com/LanNguyenSi/keepwatch/internal/probes/probestest"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

var sshdArgv = []string{"sshd", "-T"}

func sshdParams(option string, allow ...string) map[string]any {
	l := make([]any, len(allow))
	for i, a := range allow {
		l[i] = a
	}
	return map[string]any{"option": option, "allow": l}
}

func TestSSHDEffectiveFixtures(t *testing.T) {
	rootAllow := []string{"no", "prohibit-password", "without-password"}
	type tc struct {
		fixture string
		params  map[string]any
		want    result.Status
		detail  string
	}
	pw := sshdParams("passwordauthentication", "no")
	root := sshdParams("permitrootlogin", rootAllow...)
	kbd := map[string]any{"option": "kbdinteractiveauthentication", "aliases": []any{"challengeresponseauthentication"}, "allow": []any{"no"}}
	x11 := sshdParams("x11forwarding", "no")
	cases := []tc{
		// distribution defaults
		{"sshd_T_default", pw, result.Fail, "effective value: yes"},
		{"sshd_T_default", root, result.Pass, ""},
		{"sshd_T_default", kbd, result.Pass, ""},
		{"sshd_T_default", x11, result.Fail, "effective value: yes"},
		// a drop-in under sshd_config.d overrides values sshd_config sets
		// explicitly (PasswordAuthentication yes, X11Forwarding yes, ...)
		{"sshd_T_dropin_hardened", pw, result.Pass, ""},
		{"sshd_T_dropin_hardened", root, result.Pass, ""},
		{"sshd_T_dropin_hardened", kbd, result.Pass, ""},
		{"sshd_T_dropin_hardened", x11, result.Pass, ""},
		{"sshd_T_rootlogin_no", pw, result.Pass, ""},
		{"sshd_T_rootlogin_no", root, result.Pass, ""},
		{"sshd_T_dropin_open", pw, result.Fail, "effective value: yes"},
		{"sshd_T_dropin_open", root, result.Fail, "effective value: yes"},
		{"sshd_T_dropin_open", kbd, result.Fail, "effective value: yes"},
		{"sshd_T_dropin_open", x11, result.Fail, "effective value: yes"},
		// failures of sshd -T itself are always error, never pass
		{"sshd_T_bad_config", pw, result.Error, "Bad configuration option"},
		{"sshd_T_no_privsep_dir", pw, result.Error, "privilege separation"},
	}
	for _, v := range versions {
		for _, c := range cases {
			t.Run(v+"/"+c.fixture+"/"+c.params["option"].(string), func(t *testing.T) {
				p := prepare(t, "sshd_effective", c.params)
				o := exec(p, newRunner().Add(sshdArgv, v+"/"+c.fixture), nil)
				wantStatus(t, o, c.want)
				switch c.want {
				case result.Fail:
					if len(o.Evidence) != 1 || o.Evidence[0].Subject != c.params["option"] || !strings.Contains(o.Evidence[0].Detail, c.detail) {
						t.Fatalf("evidence = %+v", o.Evidence)
					}
				case result.Error:
					wantSummary(t, o, c.detail)
				}
			})
		}
	}
}

// The distribution drop-in case: the main file says "PasswordAuthentication
// yes" after the Include, the drop-in says no, and sshd -T shows the winner.
func TestSSHDEffectiveDropInOverridesMainFile(t *testing.T) {
	for _, v := range versions {
		p := prepare(t, "sshd_effective", sshdParams("passwordauthentication", "no"))
		o := exec(p, newRunner().Add(sshdArgv, v+"/sshd_T_dropin_hardened"), nil)
		wantStatus(t, o, result.Pass)
		wantSummary(t, o, "passwordauthentication is no")
	}
}

func TestSSHDEffectiveStrictParsing(t *testing.T) {
	pw := prepare(t, "sshd_effective", sshdParams("passwordauthentication", "no"))
	alias := prepare(t, "sshd_effective", map[string]any{
		"option": "kbdinteractiveauthentication", "aliases": []any{"challengeresponseauthentication"}, "allow": []any{"no"}})
	cases := []struct {
		name   string
		p      probes.Probe
		stdout string
		exit   int
		want   result.Status
	}{
		{"pass", pw, "port 22\npasswordauthentication no\n", 0, result.Pass},
		{"case and whitespace in value", pw, "port 22\npasswordauthentication   No \n", 0, result.Pass},
		{"fail", pw, "port 22\npasswordauthentication yes\n", 0, result.Fail},
		{"value that merely contains the allowed one", pw, "passwordauthentication nope\n", 0, result.Fail},
		{"two values, one not allowed", pw, "passwordauthentication no\npasswordauthentication yes\n", 0, result.Fail},
		{"prefix of option is not the option", pw, "passwordauthenticationx no\n", 0, result.Error},
		{"option absent", pw, "port 22\nusepam yes\n", 0, result.Error},
		{"empty output", pw, "", 0, result.Error},
		{"only blank lines", pw, "\n\n", 0, result.Error},
		{"garbage line", pw, "passwordauthentication no\nBad Request: <html>\n", 0, result.Error},
		{"garbage instead of output", pw, "<html>502</html>\n", 0, result.Error},
		{"upper-case keyword", pw, "PasswordAuthentication no\n", 0, result.Error},
		{"leading space on a line", pw, " passwordauthentication no\n", 0, result.Error},
		{"pass output but exit 1", pw, "passwordauthentication no\n", 1, result.Error},
		{"pass output but exit 255", pw, "passwordauthentication no\n", 255, result.Error},
		{"exit 2", pw, "passwordauthentication no\n", 2, result.Error},
		{"keyword without value fails the allowed set", pw, "passwordauthentication\n", 0, result.Fail},
		{"alias used when the option is absent", alias, "challengeresponseauthentication no\n", 0, result.Pass},
		{"alias value is checked", alias, "challengeresponseauthentication yes\n", 0, result.Fail},
		{"primary wins over alias", alias, "kbdinteractiveauthentication yes\nchallengeresponseauthentication no\n", 0, result.Fail},
		{"neither option nor alias", alias, "port 22\n", 0, result.Error},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRunner().AddResult(sshdArgv, inline(c.stdout, c.exit))
			wantStatus(t, exec(c.p, r, nil), c.want)
		})
	}
}

func TestSSHDEffectiveEmptyOutput(t *testing.T) {
	p := prepare(t, "sshd_effective", sshdParams("passwordauthentication", "no"))
	for _, out := range []string{"", "\n\n"} {
		o := exec(p, newRunner().AddResult(sshdArgv, inline(out, 0)), nil)
		wantStatus(t, o, result.Error)
		wantSummary(t, o, "empty output")
	}
}

func TestSSHDEffectiveFailureModes(t *testing.T) {
	p := prepare(t, "sshd_effective", sshdParams("passwordauthentication", "no"))
	commonFailures(t, p, sshdArgv, "sshd", nil)
}

func TestSSHDEffectiveParams(t *testing.T) {
	prepare(t, "sshd_effective", sshdParams("passwordauthentication", "no"))
	prepare(t, "sshd_effective", sshdParams("authenticationmethods", "publickey", "publickey,password"))
	prepare(t, "sshd_effective", map[string]any{"option": "x11forwarding", "allow": []string{"no"}, "aliases": []string{"other"}})

	bad := map[string]map[string]any{
		"missing":             nil,
		"no allow":            {"option": "x11forwarding"},
		"no option":           {"allow": []any{"no"}},
		"empty allow":         {"option": "x11forwarding", "allow": []any{}},
		"allow not a list":    {"option": "x11forwarding", "allow": "no"},
		"allow element int":   {"option": "x11forwarding", "allow": []any{1}},
		"allow upper case":    {"option": "x11forwarding", "allow": []any{"No"}},
		"allow empty value":   {"option": "x11forwarding", "allow": []any{""}},
		"allow with space":    {"option": "x11forwarding", "allow": []any{"a b"}},
		"allow leading dash":  {"option": "x11forwarding", "allow": []any{"-x"}},
		"option upper case":   {"option": "X11Forwarding", "allow": []any{"no"}},
		"option leading dash": {"option": "-T", "allow": []any{"no"}},
		"option empty":        {"option": "", "allow": []any{"no"}},
		"option int":          {"option": 7, "allow": []any{"no"}},
		"option with space":   {"option": "x11 forwarding", "allow": []any{"no"}},
		"alias bad":           {"option": "x11forwarding", "allow": []any{"no"}, "aliases": []any{"Bad Name"}},
		"alias not a list":    {"option": "x11forwarding", "allow": []any{"no"}, "aliases": "other"},
		"unknown key":         {"option": "x11forwarding", "allow": []any{"no"}, "config": "/etc/ssh/sshd_config"},
	}
	for name, params := range bad {
		t.Run(name, func(t *testing.T) { prepareErr(t, "sshd_effective", params) })
	}
}

// ---- the command line of the running daemon

const listenerTitleEnd = " [listener] 0 of 10-100 startups"

// listenerHost is a host with one process per command line, pid 1201 and up,
// named sshd that runs /usr/sbin/sshd, owned by root and in the namespaces of
// process 1. As in
// /proc/<pid>/cmdline every command line ends in a NUL byte.
func listenerHost(cmdlines ...string) probestest.FakeFS {
	h := probestest.FakeFS{Files: map[string]string{}, Owners: map[string]uint32{}, Identity: map[string]string{}, Errs: map[string]error{}, Links: map[string]string{}}
	for i, c := range cmdlines {
		proc := fmt.Sprintf("/proc/%d", 1201+i)
		h.Files[proc+"/comm"] = "sshd\n"
		h.Files[proc+"/cmdline"] = c + "\x00"
		h.Links[proc+"/exe"] = "/usr/sbin/sshd"
	}
	return h
}

func passwordProbe(t *testing.T) probes.Probe {
	return prepare(t, "sshd_effective", sshdParams("passwordauthentication", "no"))
}

// wantStartedWith checks the item of a listener started with the given option
// letters; "" means that the outcome is the one of a host without a listener.
func wantStartedWith(t *testing.T, o, without probes.Outcome, letters string) {
	t.Helper()
	if letters == "" {
		if !reflect.DeepEqual(o, without) {
			t.Fatalf("outcome %+v, want the one without a listener %+v", o, without)
		}
		return
	}
	wantStatus(t, o, result.Fail)
	if !eq(subjects(o), []string{"sshd_command_line"}) {
		t.Fatalf("subjects %v", subjects(o))
	}
	if d := o.Evidence[0].Detail; !strings.HasPrefix(d, "the running sshd listener was started with "+letters+" on its command line") {
		t.Fatalf("detail %q, want the letters %q", d, letters)
	}
	wantSummary(t, o, "the running sshd was started with "+letters)
}

// TestSSHDListenerCommandLines runs the check against the command lines that a
// real sshd of each release showed for the given ways of starting it.
func TestSSHDListenerCommandLines(t *testing.T) {
	cases := []struct{ fixture, letters string }{
		{"plain", ""},
		{"o", "-o"},             // -o LogLevel=VERBOSE
		{"o_glued", "-o"},       // -oLogLevel=VERBOSE
		{"o_group", "-o"},       // -Do LogLevel=VERBOSE
		{"o_group_glued", "-o"}, // -qoLogLevel=VERBOSE
		{"f", "-f"},             // -f /tmp/kw_sshd_config
		{"f_glued", "-f"},       // -f/tmp/kw_sshd_config
		{"f_group", "-f"},       // -qf/tmp/kw_sshd_config
		{"values", "-o"},        // a value with blanks and option-like words
		{"bare_argv0", "-o"},    // started as "sshd", without re-exec
		{"long", "-o and -f"},   // too long for a title: NUL separated
		{"cut", "-o"},           // cut behind the option
		{"cut_hidden", ""},      // known limit: cut before the option
		{"session", ""},         // a session process is not the listener
	}
	p := passwordProbe(t)
	for _, v := range versions {
		for _, c := range cases {
			t.Run(v+"/"+c.fixture, func(t *testing.T) {
				h := listenerHost()
				h.Files["/proc/1201/comm"] = fixtureFile(t, v+"/sshd_comm.stdout")
				h.Files["/proc/1201/cmdline"] = fixtureFile(t, v+"/sshd_cmdline_"+c.fixture+".stdout")
				h.Links["/proc/1201/exe"] = "/usr/sbin/sshd"
				r := func() *fake.FakeRunner { return sshdFixture(v, "sshd_T_dropin_hardened") }
				wantStartedWith(t, exec(p, r(), h), exec(p, r(), nil), c.letters)
			})
		}
	}
}

// TestSSHDListenerWords holds how the words of a command line are read, for
// forms that the captures do not cover.
func TestSSHDListenerWords(t *testing.T) {
	const sshd = "sshd: /usr/sbin/sshd "
	cases := []struct{ name, cmdline, letters string }{
		{"-o and -f", sshd + "-oPort=22 -f /etc/x" + listenerTitleEnd, "-o and -f"},
		{"-f and -o in one group each", sshd + "-Df/etc/x -Do x=y" + listenerTitleEnd, "-o and -f"},
		{"the value of another letter holds o and f", sshd + "-E/var/log/of -h/etc/of -p2222 -bof -cof -Cof -gof -kof -uof -Eof" + listenerTitleEnd, ""},
		{"a separate value without a dash", sshd + "-E /var/log/of -p 22" + listenerTitleEnd, ""},
		{"the rest of -o is its value", sshd + "-oBanner=f" + listenerTitleEnd, "-o"},
		{"the rest of -f is its value", sshd + "-f/opt/o" + listenerTitleEnd, "-f"},
		{"switches only", sshd + "-D -e -q -4 -6 -dd -- " + listenerTitleEnd, ""},
		{"options behind a value that holds the listener mark", sshd + "-o Banner=/x [listener] -f /y" + listenerTitleEnd, "-o and -f"},
		{"cut within the options", sshd + "-p 22 -f /etc/ss", "-f"},
		{"cut within the program path", "sshd: /usr/sb", ""},
		{"a session of a user name with blanks and dashes", "sshd: svc -o x [priv]", ""},
		{"a session on a terminal", "sshd: root@pts/0", ""},
		{"NUL separated", "/usr/sbin/sshd\x00-D\x00-oBanner=/a -f b", "-o"},
		{"NUL separated, started as sshd", "sshd\x00-r\x00-f\x00/etc/x", "-f"},
		{"a test of the configuration, -t", "/usr/sbin/sshd\x00-t\x00-f\x00/etc/x", ""},
		{"a test of the configuration, -T", "/usr/sbin/sshd\x00-T\x00-o\x00Port=22", ""},
		{"a test of the configuration, -G", "/usr/sbin/sshd\x00-G\x00-f\x00/etc/x", ""},
		{"a test of the configuration, -t in a group", "/usr/sbin/sshd\x00-tf\x00/etc/x", ""},
		{"a test of the configuration, -T in a group", "/usr/sbin/sshd\x00-Tf\x00/etc/x", ""},
		{"a t, T or G inside a glued value", "/usr/sbin/sshd\x00-E/var/log/tTG\x00-f/etc/sshd_test", "-f"},
		{"a t in a separate value that starts with a dash", "/usr/sbin/sshd\x00-E\x00-t\x00-f\x00/etc/x", "-f"},
		{"a value that looks like a letter with a value does not take the next one", "/usr/sbin/sshd\x00-E\x00-E\x00-t\x00-f\x00/etc/x", ""},
		{"a test switch behind a glued value, with -f", "/usr/sbin/sshd\x00-p2222\x00-t\x00-f\x00/etc/x", ""},
		{"a test switch behind a separate value", "/usr/sbin/sshd\x00-p\x0022\x00-t\x00-f\x00/etc/x", ""},
		{"a title is the listener's, also with -t in a value", sshd + "-oBanner=/x -t" + listenerTitleEnd, "-o"},
		// Far above what a title holds, near the 6 MiB of the kernel.
		{"NUL separated, several MiB", "/usr/sbin/sshd\x00" + strings.Repeat("-E\x00"+strings.Repeat("x", 128<<10-4)+"\x00", 47) + "-oPort=22", "-o"},
		{"another program under the name sshd", "/usr/bin/other\x00-o\x00x", ""},
		{"no command line (a zombie)", "", ""},
	}
	p := passwordProbe(t)
	r := func() *fake.FakeRunner {
		return newRunner().AddResult(sshdArgv, inline("passwordauthentication no\n", 0))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantStartedWith(t, exec(p, r(), listenerHost(c.cmdline)), exec(p, r(), nil), c.letters)
		})
	}
}

// TestSSHDListenerIsTheHostsDaemon holds which processes count.
func TestSSHDListenerIsTheHostsDaemon(t *testing.T) {
	const (
		withO = "sshd: /usr/sbin/sshd -oPort=22" + listenerTitleEnd
		withF = "sshd: /usr/sbin/sshd -f/etc/x" + listenerTitleEnd
		plain = "sshd: /usr/sbin/sshd -D" + listenerTitleEnd
	)
	denied := fs.ErrPermission
	cases := []struct {
		name    string
		cmdline []string
		change  func(probestest.FakeFS)
		letters string
	}{
		{"root, namespaces of process 1", []string{withO}, func(probestest.FakeFS) {}, "-o"},
		{"owned by a user", []string{withO}, func(h probestest.FakeFS) { h.Owners["/proc/1201"] = 1000 }, ""},
		{"another command name", []string{withO}, func(h probestest.FakeFS) { h.Files["/proc/1201/comm"] = "sshd-x\n" }, ""},
		{"another pid namespace", []string{withO}, func(h probestest.FakeFS) { h.Identity["/proc/1201/ns/pid"] = "container" }, ""},
		{"another network namespace", []string{withO}, func(h probestest.FakeFS) { h.Identity["/proc/1201/ns/net"] = "container" }, ""},
		{"another root directory", []string{withO}, func(h probestest.FakeFS) { h.Identity["/proc/1201/root"] = "container" }, ""},
		{"another program under the name sshd", []string{withO}, func(h probestest.FakeFS) { h.Links["/proc/1201/exe"] = "/usr/bin/other" }, ""},
		{"the program was replaced since the start", []string{withO}, func(h probestest.FakeFS) { h.Links["/proc/1201/exe"] = "/usr/sbin/sshd (deleted)" }, "-o"},
		{"the program link cannot be read", []string{withO}, func(h probestest.FakeFS) { h.Errs["/proc/1201/exe"] = denied }, ""},
		{"only another mount namespace", []string{withO}, func(h probestest.FakeFS) { h.Identity["/proc/1201/ns/mnt"] = "hardened" }, "-o"},
		{"namespaces cannot be read", []string{withO}, func(h probestest.FakeFS) { h.Errs["/proc/1/root"] = denied }, ""},
		{"the name cannot be read", []string{withO}, func(h probestest.FakeFS) { h.Errs["/proc/1201/comm"] = denied }, ""},
		{"the owner cannot be read", []string{withO}, func(h probestest.FakeFS) { h.Errs["/proc/1201"] = denied }, ""},
		{"the command line cannot be read", []string{withO}, func(h probestest.FakeFS) { h.Errs["/proc/1201/cmdline"] = denied }, ""},
		{"no process", nil, func(probestest.FakeFS) {}, ""},
		{"behind a session and a listener without options", []string{"sshd: root@notty", plain, withF}, func(probestest.FakeFS) {}, "-f"},
		{"two listeners add up", []string{withF, withO}, func(probestest.FakeFS) {}, "-o and -f"},
		{"a container's listener next to a plain one", []string{plain, withO}, func(h probestest.FakeFS) { h.Identity["/proc/1202/root"] = "container" }, ""},
	}
	p := passwordProbe(t)
	r := func() *fake.FakeRunner {
		return newRunner().AddResult(sshdArgv, inline("passwordauthentication no\n", 0))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := listenerHost(c.cmdline...)
			c.change(h)
			wantStartedWith(t, exec(p, r(), h), exec(p, r(), nil), c.letters)
		})
	}
}

// TestSSHDEffectiveWithStartOptions holds what the command line adds to each
// answer of "sshd -T", and that no value of it is printed.
func TestSSHDEffectiveWithStartOptions(t *testing.T) {
	h := listenerHost("sshd: /usr/sbin/sshd -oBanner=/sentinel-value -f /sentinel-config" + listenerTitleEnd)
	p := passwordProbe(t)
	run := func(res execx.Result, files probes.FS) probes.Outcome {
		o := exec(p, newRunner().AddResult(sshdArgv, res), files)
		if all := fmt.Sprintf("%s %+v", o.Summary, o.Evidence); strings.Contains(all, "sentinel") {
			t.Fatalf("a value of the command line is in the outcome: %s", all)
		}
		return o
	}
	cases := []struct {
		name     string
		res      execx.Result
		status   result.Status
		summary  string
		subjects []string
	}{
		{"a pass becomes a fail", inline("passwordauthentication no\n", 0), result.Fail,
			`sshd passwordauthentication is no according to "sshd -T", but the running sshd was started with -o and -f`,
			[]string{"sshd_command_line"}},
		{"a failure of sshd -T itself stays", inline("passwordauthentication yes\n", 0), result.Fail,
			"sshd passwordauthentication is yes, expected no; also the running sshd was started with -o and -f",
			[]string{"passwordauthentication", "sshd_command_line"}},
		{"an exit status of sshd -T stays an error", inline("", 255), result.Error,
			"sshd -T exited with status 255; the picture is partial, also found: sshd_command_line",
			[]string{"sshd_command_line"}},
		{"output that is not sshd -T's stays an error", inline("<html>\n", 0), result.Error,
			`sshd -T: line 1 is not a keyword line: "<html>"; the picture is partial, also found: sshd_command_line`,
			[]string{"sshd_command_line"}},
		{"a timeout stays an error", execx.Result{ExitCode: -1}, result.Error,
			"sshd was terminated before it exited; the picture is partial, also found: sshd_command_line",
			[]string{"sshd_command_line"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := run(c.res, h)
			wantStatus(t, o, c.status)
			if o.Summary != c.summary || !eq(subjects(o), c.subjects) {
				t.Fatalf("summary %q, subjects %v", o.Summary, subjects(o))
			}
		})
	}
	t.Run("without the sshd program the check stays skipped", func(t *testing.T) {
		o := exec(p, newRunner().AddError(sshdArgv, execx.ErrNotFound), h)
		wantStatus(t, o, result.Skipped)
	})
}

// TestSSHDStartOptionsInAllSSHChecks runs the catalog's five checks that rest
// on "sshd -T" and holds that each has the failing item, that a dated exception
// for its subject covers it, and that it covers nothing else.
func TestSSHDStartOptionsInAllSSHChecks(t *testing.T) {
	cat, err := catalog.Base()
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"ssh.password_authentication", "ssh.permit_root_login", "ssh.keyboard_interactive_authentication",
		"ssh.x11_forwarding", "ssh.authorized_keys"}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.Local)
	cfg := &config.Config{AuthorizedKeys: config.AuthorizedKeys{Expected: map[string][]string{"alice": {}}}}
	for _, id := range ids {
		cfg.Exceptions = append(cfg.Exceptions, config.Exception{Check: id, Match: "sshd_command_line", Reason: "kept on purpose", Expires: now.AddDate(0, 1, 0)})
	}
	h := listenerHost("sshd: /usr/sbin/sshd -oPort=22" + listenerTitleEnd)
	h.Files["/etc/passwd"] = "alice:x:1001:1001::/home/alice:/bin/bash\n"
	sshdT := func(password string) *fake.FakeRunner {
		return newRunner().AddResult(sshdArgv, inline("passwordauthentication "+password+
			"\npermitrootlogin no\nkbdinteractiveauthentication no\nx11forwarding no\nauthorizedkeysfile .ssh/authorized_keys\nauthorizedkeyscommand none\ntrustedusercakeys none\n", 0))
	}
	check := func(password string, c *config.Config) map[string]result.Result {
		rs, err := engine.Run(context.Background(), cat, c, engine.Deps{Runner: sshdT(password), FS: h, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]result.Result{}
		for _, r := range rs {
			m[r.CheckID] = r
		}
		return m
	}
	bare := *cfg
	bare.Exceptions = nil
	for _, id := range ids {
		r := check("no", &bare)[id]
		if r.Status != result.Fail || len(r.Evidence) != 1 || r.Evidence[0].Subject != "sshd_command_line" {
			t.Fatalf("%s without an exception: %s %+v", id, r.Status, r.Evidence)
		}
		if r = check("no", cfg)[id]; r.Status != result.Excepted {
			t.Fatalf("%s with an exception: %s (%s)", id, r.Status, r.Summary)
		}
	}
	if r := check("yes", cfg)["ssh.password_authentication"]; r.Status != result.Fail {
		t.Fatalf("an exception for the command line covered the option: %s (%s)", r.Status, r.Summary)
	}
}

// A file system that cannot compare two files, or cannot read a link, cannot
// tell whose daemon it sees, so the check keeps what "sshd -T" says.
func TestSSHDListenerWithoutFileOperation(t *testing.T) {
	h := listenerHost("sshd: /usr/sbin/sshd -oPort=22" + listenerTitleEnd)
	p := passwordProbe(t)
	r := func() *fake.FakeRunner {
		return newRunner().AddResult(sshdArgv, inline("passwordauthentication no\n", 0))
	}
	cases := []struct {
		name  string
		files probes.FS
	}{
		{"no file comparison", struct {
			probes.FS
			probes.Globber
			probes.OwnerReader
			probes.LinkReader
		}{h, h, h, h}},
		{"no link reading", struct {
			probes.FS
			probes.Globber
			probes.OwnerReader
			probes.FileComparer
		}{h, h, h, h}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantStartedWith(t, exec(p, r(), c.files), exec(p, r(), nil), "")
		})
	}
}
