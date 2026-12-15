package install

import (
	"bytes"
	"flag"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func defaultSpec() Spec {
	iv, _ := ParseInterval(DefaultInterval)
	wk, _ := ParseWeekly(DefaultWeeklyReport)
	return Spec{Binary: "/usr/local/bin/keepwatch", ConfigPath: "/etc/keepwatch/keepwatch.yaml", StateDir: "/var/lib/keepwatch", Interval: iv, Weekly: wk}
}

func customSpec() Spec {
	iv, _ := ParseInterval("30m")
	wk, _ := ParseWeekly("Sun 23:59")
	return Spec{Binary: "/opt/kw-1.2/bin/keepwatch", ConfigPath: "/srv/kw/main.yaml", StateDir: "/srv/kw/state", Notify: true, Interval: iv, Weekly: wk}
}

func TestRenderGolden(t *testing.T) {
	for name, spec := range map[string]Spec{"default": defaultSpec(), "custom": customSpec()} {
		files, err := Render(spec)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(files) != len(UnitNames) {
			t.Fatalf("%s: %d files, want %d", name, len(files), len(UnitNames))
		}
		for i, f := range files {
			if f.Name != UnitNames[i] {
				t.Errorf("%s: file %d is %s, want %s (the order of UnitNames)", name, i, f.Name, UnitNames[i])
			}
		}
		for _, f := range files {
			golden := filepath.Join("testdata", name, f.Name+".golden")
			if *update {
				if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, f.Content, 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run go test -update ./internal/install)", err)
			}
			if string(want) != string(f.Content) {
				t.Errorf("%s/%s differs from %s:\n--- got ---\n%s--- want ---\n%s", name, f.Name, golden, f.Content, want)
			}
		}
	}
}

func TestRenderWatchGolden(t *testing.T) {
	for name, spec := range map[string]Spec{"default": defaultSpec(), "custom": customSpec()} {
		f, err := RenderWatch(spec)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if f.Name != WatchService {
			t.Errorf("%s: name %q, want %q", name, f.Name, WatchService)
		}
		golden := filepath.Join("testdata", name, f.Name+".golden")
		if *update {
			if err := os.WriteFile(golden, f.Content, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%v (run go test -update ./internal/install)", err)
		}
		if string(want) != string(f.Content) {
			t.Errorf("%s/%s differs from %s:\n--- got ---\n%s--- want ---\n%s", name, f.Name, golden, f.Content, want)
		}
	}
}

// The watch unit is a service that stays up, as root and with no capability:
// the lines that say so are there, the lines of a oneshot run are not, and the
// shared sandbox is whole. Notify is the only thing of the spec that changes
// the ExecStart line besides the paths.
func TestRenderWatch(t *testing.T) {
	lines := func(s Spec) map[string]bool {
		f, err := RenderWatch(s)
		if err != nil {
			t.Fatal(err)
		}
		if !HasMarker(f.Content) {
			t.Error("no marker")
		}
		out := map[string]bool{}
		for _, l := range strings.Split(string(f.Content), "\n") {
			out[l] = true
		}
		return out
	}
	d := lines(defaultSpec())
	for _, want := range []string{
		"Type=simple", "Restart=on-failure", "RestartForceExitStatus=SIGHUP SIGPIPE", "RestartSec=" + watchRestartSec,
		"CapabilityBoundingSet=", "NoNewPrivileges=yes", "ReadWritePaths=/var/lib/keepwatch",
		"MemoryMax=" + watchMemoryMax, "MemorySwapMax=0", "Environment=GOMEMLIMIT=" + watchGoMemLimit, "CPUQuota=" + watchCPUQuota,
		"StartLimitIntervalSec=300", "StartLimitBurst=5",
		"WantedBy=multi-user.target", "ExecStart=/usr/local/bin/keepwatch watch --config /etc/keepwatch/keepwatch.yaml",
	} {
		if !d[want] {
			t.Errorf("the watch unit has no line %q", want)
		}
	}
	for _, line := range []string{"Type=oneshot", "SuccessExitStatus=1", "TimeoutStartSec=" + timeoutStartSec, "WantedBy=timers.target", "MemoryMax=" + memoryMax} {
		if d[line] {
			t.Errorf("the watch unit has the line %q of the oneshot units", line)
		}
	}
	// The shared sandbox is the one of the check unit, line for line.
	for _, l := range strings.Split(strings.ReplaceAll(sandboxHead+sandboxBody, "{{state}}", "/var/lib/keepwatch"), "\n") {
		if !d[l] {
			t.Errorf("the watch unit lacks the sandbox line %q", l)
		}
	}
	// Its own lines: the socket families without netlink, and the comments
	// say nothing that is only true of the check service.
	for _, want := range []string{"ProtectHome=read-only", "RestrictAddressFamilies=AF_INET AF_INET6"} {
		if !d[want] {
			t.Errorf("the watch unit has no line %q", want)
		}
	}
	// AF_UNIX would let code in the watcher reach systemd over its private
	// socket and have it start an unconfined unit; test/systemd checks that
	// the sandbox refuses that.
	for l := range d {
		for _, only := range []string{"AF_UNIX", "AF_NETLINK", "docker.sock", "fail2ban", "authorized_keys", " ss", "nft"} {
			if strings.Contains(l, only) {
				t.Errorf("the watch unit has the line %q, which names %q of the check service", l, only)
			}
		}
	}
	// The start limit can be reached: with a restart every RestartSec, the
	// burst of starts fits in the interval, so five failed starts end in the
	// failed state. (With the default 10 s interval it could not.)
	restart, err1 := strconv.Atoi(strings.TrimSuffix(watchRestartSec, "s"))
	burst, err2 := strconv.Atoi(watchStartBurst)
	interval, err3 := strconv.Atoi(watchStartLimitS)
	if err1 != nil || err2 != nil || err3 != nil {
		t.Fatalf("RestartSec %q, burst %q, interval %q are not numbers", watchRestartSec, watchStartBurst, watchStartLimitS)
	}
	if restart*burst >= interval {
		t.Errorf("RestartSec=%s, burst %s in %s s: the start limit is not reached by restarts", watchRestartSec, watchStartBurst, watchStartLimitS)
	}
	// The sizing relates to the target: GOMEMLIMIT is below the 100 MiB the
	// idle service is to stay under, and MemoryMax is above it.
	const target = 100 << 20
	if limit := mib(t, watchGoMemLimit); limit >= target {
		t.Errorf("GOMEMLIMIT %s is not below 100 MiB", watchGoMemLimit)
	}
	if max := mib(t, watchMemoryMax); max <= target {
		t.Errorf("MemoryMax %s is not above 100 MiB", watchMemoryMax)
	}
	// The empty capability set is empty: a value after the equals sign would
	// grant capabilities.
	f, _ := RenderWatch(defaultSpec())
	for _, l := range strings.Split(string(f.Content), "\n") {
		if strings.HasPrefix(l, "CapabilityBoundingSet") && l != "CapabilityBoundingSet=" {
			t.Errorf("CapabilityBoundingSet is not empty: %q", l)
		}
	}
	// --notify follows the spec and nothing else does.
	n := defaultSpec()
	n.Notify = true
	if !lines(n)["ExecStart=/usr/local/bin/keepwatch watch --notify --config /etc/keepwatch/keepwatch.yaml"] {
		t.Error("Notify: no --notify in ExecStart")
	}
	// The watch unit is one of the installed units: Render returns it as
	// RenderWatch renders it, whatever Spec.Watch says (install writes the
	// file either way). A spec that does not validate renders nothing.
	for _, w := range []bool{false, true} {
		s := defaultSpec()
		s.Watch = w
		files, err := Render(s)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, rf := range files {
			if rf.Name == WatchService {
				found++
				if !bytes.Equal(rf.Content, f.Content) {
					t.Errorf("Watch %v: Render's watch unit differs from RenderWatch's", w)
				}
			}
		}
		if found != 1 {
			t.Errorf("Watch %v: Render returned the watch unit %d times", w, found)
		}
	}
	bad := defaultSpec()
	bad.ConfigPath = "relative.yaml"
	if _, err := RenderWatch(bad); err == nil {
		t.Error("a relative configuration path was accepted")
	}
}

func TestRenderedFilesCarryTheMarkerAndNothingElseDoes(t *testing.T) {
	files, err := Render(defaultSpec())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !HasMarker(f.Content) {
			t.Errorf("%s has no marker", f.Name)
		}
		if got := strings.Count(string(f.Content), markerPrefix); got != 1 {
			t.Errorf("%s: marker appears %d times", f.Name, got)
		}
	}
}

func TestHasMarker(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"marker line", markerLine + "\n[Unit]\n", true},
		{"marker prefix only", markerPrefix, true},
		{"empty", "", false},
		{"not first line", "[Unit]\n" + markerLine + "\n", false},
		{"preceded by a space", " " + markerLine, false},
		{"other comment", "# managed by someone else\n", false},
		{"similar", "# keepwatch-managed-unit\n", false},
	}
	for _, c := range cases {
		if got := HasMarker([]byte(c.in)); got != c.want {
			t.Errorf("%s: HasMarker = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseInterval(t *testing.T) {
	good := map[string]string{
		"5m": "5min", "30m": "30min", "90m": "90min", "1h": "1h", "6h": "6h", "24h": "24h",
		"720h": "720h", "1d": "1d", "30d": "30d",
	}
	for in, want := range good {
		got, err := ParseInterval(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseInterval(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "6", "h", "m", "d", "0h", "0m", "06h", "6H", "6M", "6D", "4m", "6 h", " 6h", "6h ", "6h\n", "\n6h",
		"6h\nExecStartPre=/bin/sh -c id", "6h;ls", "6%h", "%h", "-6h", "+6h", "6.5h", "1h30m", "1h 30m", "infinity",
		"31d", "721h", "43201m", "100000m", "99999d", "٣h", "6hh", "6min", "6hour", "6s", "300s", "6h\x00", "6h\r\n",
		"$(id)", "0x10h", "1e1h",
	}
	for _, in := range bad {
		if got, err := ParseInterval(in); err == nil {
			t.Errorf("ParseInterval(%q) = %q, want an error", in, got)
		}
	}
}

func TestParseWeekly(t *testing.T) {
	good := map[string]string{
		"Mon 08:00": "Mon *-*-* 08:00:00", "Sun 23:59": "Sun *-*-* 23:59:00", "Wed 00:00": "Wed *-*-* 00:00:00",
		"Fri 12:30": "Fri *-*-* 12:30:00", "Tue 01:05": "Tue *-*-* 01:05:00", "Thu 09:09": "Thu *-*-* 09:09:00", "Sat 18:45": "Sat *-*-* 18:45:00",
	}
	for in, want := range good {
		got, err := ParseWeekly(in)
		if err != nil || got.OnCalendar() != want {
			t.Errorf("ParseWeekly(%q) = %q, %v; want %q", in, got.OnCalendar(), err, want)
		}
	}
	bad := []string{
		"", "Mon", "08:00", "Mon 8:00", "Mon 08:0", "mon 08:00", "MON 08:00", "Monday 08:00", "Mo 08:00", "Mon  08:00", " Mon 08:00",
		"Mon 08:00 ", "Mon\t08:00", "Mon 24:00", "Mon 08:60", "Mon 99:99", "Mon 08:00\n", "Mon 08:00:00", "*-*-* 08:00", "Mon,Tue 08:00",
		"Mon..Fri 08:00", "daily", "weekly", "Mon 08:00\nExecStart=/bin/sh", "Mon 08%00", "Mon 0８:00", "Mon 08:00;id", "Mon -1:00", "Mon +8:00",
		"Mon 08.00", "Mon 8h", "2026-11-09 08:00", "Mon *-*-* 08:00:00", "Mon 08:00\x00",
	}
	for _, in := range bad {
		if got, err := ParseWeekly(in); err == nil {
			t.Errorf("ParseWeekly(%q) = %q, want an error", in, got.OnCalendar())
		}
	}
}

// Everything that reaches a unit line is checked: no value can add a line, a
// specifier or an option.
func TestSpecValidateRefusesInjection(t *testing.T) {
	bad := map[string]func(*Spec){
		"binary with newline":         func(s *Spec) { s.Binary = "/usr/bin/kw\nExecStartPre=/bin/sh" },
		"binary with space":           func(s *Spec) { s.Binary = "/usr/local/bin/keep watch" },
		"binary with percent":         func(s *Spec) { s.Binary = "/usr/local/bin/kw%n" },
		"binary with dollar":          func(s *Spec) { s.Binary = "/usr/local/bin/kw$HOME" },
		"binary with quote":           func(s *Spec) { s.Binary = `/usr/local/bin/kw"` },
		"binary with backslash":       func(s *Spec) { s.Binary = `/usr/local/bin/kw\x` },
		"binary with semicolon":       func(s *Spec) { s.Binary = "/usr/local/bin/kw;id" },
		"binary relative":             func(s *Spec) { s.Binary = "keepwatch" },
		"binary with dotdot":          func(s *Spec) { s.Binary = "/usr/local/../bin/keepwatch" },
		"binary empty":                func(s *Spec) { s.Binary = "" },
		"binary non-ascii":            func(s *Spec) { s.Binary = "/usr/local/bin/k\u00e9ep" },
		"binary trailing slash":       func(s *Spec) { s.Binary = "/usr/local/bin/keepwatch/" },
		"config with newline":         func(s *Spec) { s.ConfigPath = "/etc/kw.yaml\n[Install]" },
		"config with percent":         func(s *Spec) { s.ConfigPath = "/etc/%H.yaml" },
		"config with space":           func(s *Spec) { s.ConfigPath = "/etc/kw dir/kw.yaml" },
		"config relative":             func(s *Spec) { s.ConfigPath = "kw.yaml" },
		"state_dir with newline":      func(s *Spec) { s.StateDir = "/var/lib/kw\nReadWritePaths=/" },
		"state_dir with space":        func(s *Spec) { s.StateDir = "/var/lib/kw /etc" },
		"state_dir with percent":      func(s *Spec) { s.StateDir = "/var/lib/%u" },
		"state_dir is root":           func(s *Spec) { s.StateDir = "/" },
		"state_dir relative":          func(s *Spec) { s.StateDir = "var/lib/kw" },
		"state_dir with dotdot":       func(s *Spec) { s.StateDir = "/var/lib/kw/../../etc" },
		"state_dir with colon":        func(s *Spec) { s.StateDir = "/var/lib/kw:/etc" },
		"state_dir with dash prefix":  func(s *Spec) { s.StateDir = "-/var/lib/kw" },
		"state_dir with double slash": func(s *Spec) { s.StateDir = "/var//lib/kw" },
		"interval unset":              func(s *Spec) { s.Interval = Interval{} },
		"weekly unset":                func(s *Spec) { s.Weekly = Weekly{} },
	}
	for name, mutate := range bad {
		s := defaultSpec()
		mutate(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: Validate accepted %+v", name, s)
		}
		if files, err := Render(s); err == nil {
			t.Errorf("%s: Render produced %d files for %+v", name, len(files), s)
		}
	}
	if err := defaultSpec().Validate(); err != nil {
		t.Errorf("default spec: %v", err)
	}
	if err := customSpec().Validate(); err != nil {
		t.Errorf("custom spec: %v", err)
	}
}

// The services have one ExecStart, one ReadWritePaths and no specifier
// character, whatever the (valid) values are.
func TestRenderLineStructure(t *testing.T) {
	files, err := Render(customSpec())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		body := strings.ReplaceAll(string(f.Content), "CPUQuota="+cpuQuota, "") // a percentage, not a specifier
		body = strings.ReplaceAll(body, "CPUQuota="+watchCPUQuota, "")
		if strings.Contains(body, "%") {
			t.Errorf("%s contains a %% specifier character", f.Name)
		}
		if !strings.HasSuffix(f.Name, ".service") {
			continue
		}
		typ := "\nType=oneshot\n"
		if f.Name == WatchService {
			typ = "\nType=simple\n"
		}
		for _, key := range []string{"\nExecStart=", "\nReadWritePaths=", "\n[Service]\n", typ} {
			if got := strings.Count(string(f.Content), key); got != 1 {
				t.Errorf("%s: %q appears %d times, want 1", f.Name, strings.TrimSpace(key), got)
			}
		}
	}
}

func TestInspect(t *testing.T) {
	files, err := Render(customSpec())
	if err != nil {
		t.Fatal(err)
	}
	got := Inspect(files[0].Content)
	if got.ReadWritePaths != "/srv/kw/state" || got.ConfigPath != "/srv/kw/main.yaml" {
		t.Errorf("Inspect = %+v", got)
	}
	if (Inspect([]byte("garbage")) != Installed{}) {
		t.Errorf("Inspect(garbage) should be empty")
	}
}

func TestHiddenBy(t *testing.T) {
	type c struct {
		path  string
		want  string // the path of the entry that refuses it; empty means allowed
		hides bool   // the entry says that the sandbox hides the directory
	}
	cases := []c{
		{"/tmp/x", "/tmp", true}, {"/tmp", "/tmp", true}, {"/var/tmp/a/b", "/var/tmp", true}, {"/var/tmp", "/var/tmp", true},
		{"/dev/kw", "/dev", true}, {"/dev", "/dev", true},
		{"/usr/lib/modules/kw", "/usr/lib/modules", true}, {"/lib/modules/kw", "/lib/modules", true},
		{"/proc/1", "/proc", true}, {"/proc", "/proc", true}, {"/sys/fs/cgroup/kwstate", "/sys", false}, {"/sys", "/sys", false},
		{"/run/kw", "/run", false}, {"/run", "/run", false}, {"/run/lock/kw", "/run", false}, {"/run/systemd/system", "/run", false},
		{"/var/run/kw", "/var/run", false}, {"/var/lock/kw", "/var/lock", false}, {"/var/lock", "/var/lock", false},
		// The most specific entry wins: /dev/shm lies in /dev and is not hidden,
		// /run/credentials lies in /run and is.
		{"/dev/shm/kw", "/dev/shm", false}, {"/dev/shm", "/dev/shm", false}, {"/dev/shmx", "/dev", true},
		{"/run/credentials/kw/ntfy.token", "/run/credentials", true}, {"/run/credentials", "/run/credentials", true}, {"/run/credentialsx", "/run", false},
		{"/run/systemd/incoming/x", "/run/systemd/incoming", true},
		// Names that only start like one of them, and the places things belong.
		{"/tmpfiles/x", "", false}, {"/var/tmpx", "", false}, {"/runner/x", "", false}, {"/devices", "", false},
		{"/procfs", "", false}, {"/system", "", false}, {"/var/runner", "", false}, {"/var/locks", "", false}, {"/usr/lib/keepwatch", "", false},
		{"/var/lib/keepwatch", "", false}, {"/etc/keepwatch/keepwatch.yaml", "", false}, {"/usr/local/bin/keepwatch", "", false}, {"/", "", false},
	}
	// One rule for every role.
	for _, c := range cases {
		for _, role := range []Role{RoleBinary, RoleConfig, RoleState} {
			h, ok := HiddenBy(c.path, role)
			if ok != (c.want != "") || h.Path != c.want || h.Hides != c.hides {
				t.Errorf("HiddenBy(%q, %v) = %+v, %v; want %q, hides %v", c.path, role, h, ok, c.want, c.hides)
			}
			if ok && h.Why == "" {
				t.Errorf("HiddenBy(%q) names no reason: %+v", c.path, h)
			}
		}
	}
	// An entry carries the option that causes it, when one option does.
	if h, _ := HiddenBy("/tmp/x", RoleConfig); h.Option != "PrivateTmp=yes" {
		t.Errorf("/tmp: option %q", h.Option)
	}
	if h, _ := HiddenBy("/run/x", RoleConfig); h.Option != "" {
		t.Errorf("/run: option %q", h.Option)
	}
	// The reasons say what is the matter with the place, not something else.
	for p, want := range map[string]string{
		"/dev/shm/kw": "empty after a reboot", "/var/run/kw": "/var/run is /run", "/var/lock/kw": "/var/lock is /run/lock",
		"/run/kw": "empty after a reboot", "/run/credentials/kw": "no credentials of its own", "/sys/kw": "file system of the kernel",
	} {
		if h, _ := HiddenBy(p, RoleState); !strings.Contains(h.Why, want) || strings.Contains(h.Why, "PrivateDevices") {
			t.Errorf("%s: reason %q, want it to say %q", p, h.Why, want)
		}
	}
	// An entry binds the roles it names and no other, and among the entries
	// that bind a role the longest path wins, in whatever order they stand.
	table := []sandboxEntry{
		{"", false, "for the state", []string{"/a"}, []Role{RoleState}},
		{"", true, "for the configuration", []string{"/a/b"}, []Role{RoleConfig, RoleState}},
		{"", false, "short, and last", []string{"/a/b/c/d", "/a/b/c"}, []Role{RoleConfig}},
	}
	for role, want := range map[Role]string{RoleBinary: "", RoleConfig: "/a/b/c/d", RoleState: "/a/b"} {
		if h, ok := hiddenIn(table, "/a/b/c/d/e", role); h.Path != want || ok != (want != "") {
			t.Errorf("role %v: %+v, %v; want %q", role, h, ok, want)
		}
	}
	if h, ok := hiddenIn(table, "/a/x", RoleConfig); ok {
		t.Errorf("/a binds the state only: %+v", h)
	}
}

// optionClass says whether one option of the hardening takes paths away from
// the service (or makes them unreliable), and why.
type optionClass struct {
	// value is the value the judgement was made for; another value must be
	// judged again. Empty means the value does not matter.
	value string
	// hides: the option hides paths, so sandboxPaths needs an entry for it.
	hides bool
	why   string
}

// hardeningClasses classifies every option of the hardening of both kinds of
// unit: serviceHardening (check and report) and the watch unit's
// watchStartLimit and watchHardening. A new option, or a new value of one that
// is listed with its value, fails TestSandboxPathsFollowTheHardening until it
// is judged here.
var hardeningClasses = map[string]optionClass{
	"PrivateTmp":           {"yes", true, "an own, empty /tmp and /var/tmp"},
	"PrivateDevices":       {"yes", true, "an own /dev with only the pseudo devices"},
	"ProtectKernelModules": {"yes", true, "/usr/lib/modules is made inaccessible"},

	"ReadWritePaths":          {"{{state}}", false, "the one writable path; it hides nothing. That the directory must be there when the service starts is why a place a reboot empties is refused, by entries without an option"},
	"ProtectSystem":           {"strict", false, "read-only, everything stays visible; the one writable path is ReadWritePaths"},
	"ProtectHome":             {"read-only", false, "read-only in every unit: /home, /root and /run/user stay visible (yes or tmpfs would hide them, and sandboxPaths would need an entry that binds every service)"},
	"ProtectKernelTunables":   {"yes", false, "/proc/sys, /sys and some files of /proc become read-only and stay visible; it implies MountAPIVFS, so the service gets its own /proc (table entry /proc); nothing can be created in a kernel file system anyway"},
	"ProtectKernelLogs":       {"yes", false, "/proc/kmsg and /dev/kmsg: two kernel files, no directory a path could lie under"},
	"ProtectControlGroups":    {"yes", false, "/sys/fs/cgroup becomes read-only and stays visible; it implies MountAPIVFS, so the service gets its own /proc (table entry /proc)"},
	"ProtectClock":            {"yes", false, "device access to the clock, no path of the file system"},
	"ProtectHostname":         {"yes", false, "a UTS namespace, no path"},
	"SuccessExitStatus":       {"", false, "an exit status"},
	"UMask":                   {"", false, "the mode of new files"},
	"NoNewPrivileges":         {"yes", false, "no path"},
	"LockPersonality":         {"yes", false, "no path"},
	"MemoryDenyWriteExecute":  {"yes", false, "no path"},
	"RestrictRealtime":        {"yes", false, "no path"},
	"RestrictSUIDSGID":        {"yes", false, "no path"},
	"RestrictNamespaces":      {"yes", false, "no path"},
	"RemoveIPC":               {"yes", false, "System V and POSIX IPC objects, no path"},
	"SystemCallArchitectures": {"", false, "no path"},
	"RestrictAddressFamilies": {"", false, "socket families, no path; the value differs per unit and TestRenderWatch pins the watch unit's"},
	"MemoryMax":               {"", false, "a resource limit"},
	"Environment":             {"", false, "an environment variable"},
	"CPUQuota":                {"", false, "a resource limit"},
	"TimeoutStartSec":         {"", false, "a time limit"},

	// The watch service.
	"Restart":                {"on-failure", false, "when systemd starts the service again, no path"},
	"RestartForceExitStatus": {"", false, "which exits and signals start the service again, no path"},
	"RestartSec":             {"", false, "a time limit"},
	"StartLimitIntervalSec":  {"", false, "a time limit; with StartLimitBurst it lets a start that always fails end in the failed state, which RestartSec=10s and the default limit never would"},
	"StartLimitBurst":        {"", false, "a count of starts, no path"},
	"MemorySwapMax":          {"0", false, "a resource limit: no swap, so MemoryMax is a real ceiling; no path"},
	"CapabilityBoundingSet":  {"", false, "the capabilities of the service, no path; it hides nothing from root, which reads what the file modes give the owner (an empty value is pinned by TestRenderWatch)"},
}

// couplingErrors checks the hardening text against the table of hidden paths
// in both directions, with the classification in between.
func couplingErrors(hardening string, table []sandboxEntry, classes map[string]optionClass) []string {
	var errs []string
	set := map[string]bool{}  // option lines of the hardening
	seen := map[string]bool{} // option names of the hardening
	for _, line := range strings.Split(hardening, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			errs = append(errs, "not an option line: "+line)
			continue
		}
		set[line], seen[name] = true, true
		c, known := classes[name]
		switch {
		case !known:
			errs = append(errs, "unclassified option "+line+": say in hardeningClasses whether it hides paths")
			continue
		case c.value != "" && c.value != value:
			errs = append(errs, "option "+line+" was classified for the value "+c.value+": judge the new value")
			continue
		}
		if c.hides {
			found := false
			for _, e := range table {
				found = found || e.option == line
			}
			if !found {
				errs = append(errs, "option "+line+" hides paths but sandboxPaths has no entry for it")
			}
		}
	}
	for name := range classes {
		if !seen[name] {
			errs = append(errs, "hardeningClasses names "+name+", which the hardening does not set")
		}
	}
	// An entry names the option that causes it, or none: what follows from
	// the sandbox as such, from a file system of the kernel or from a reboot
	// has no option to point at. Either kind needs a reason, paths and roles,
	// and no path may be claimed twice or be written loosely, because the
	// table is matched against the text of a path.
	inTable := map[string]bool{}
	for _, e := range table {
		name, _, _ := strings.Cut(e.option, "=")
		label := e.option
		if label == "" {
			label = "(no option) " + strings.Join(e.paths, " ")
		}
		switch {
		case e.option != "" && !set[e.option]:
			errs = append(errs, "sandboxPaths names "+e.option+", which the hardening does not set")
		case e.option != "" && !classes[name].hides:
			errs = append(errs, "sandboxPaths names "+e.option+", which is classified as not hiding paths")
		case len(e.paths) == 0 || len(e.roles) == 0 || e.why == "":
			errs = append(errs, "the sandboxPaths entry of "+label+" has no path, no role or no reason")
		}
		for _, p := range e.paths {
			if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
				errs = append(errs, "the sandboxPaths entry of "+label+" has the path "+p+", which is not a clean absolute path")
			}
			if inTable[p] {
				errs = append(errs, "sandboxPaths has the path "+p+" twice")
			}
			inTable[p] = true
		}
	}
	return errs
}

// The table of hidden paths and the hardening options are tied in both
// directions: every option is classified as hiding paths or not, an option
// that hides paths has an entry in the table, and every entry of the table
// that names an option names one that is set and that hides paths. So an
// option cannot be added, changed or removed without this table being looked
// at again. An entry may also name no option (what is tied to no single one);
// such an entry is held to the same form, and to the measurement of a real
// sandbox by the test of the measured files.
func TestSandboxPathsFollowTheHardening(t *testing.T) {
	// Both kinds of unit are judged together: the classification is one table,
	// so an option of the watch unit that nobody classified fails here just as
	// one of the check unit does, and a class that neither text sets is stale.
	watchOptions := watchStartLimit + watchHardening
	for _, e := range couplingErrors(serviceHardening+watchOptions, sandboxPaths, hardeningClasses) {
		t.Error(e)
	}
	for name, h := range map[string]string{"check": serviceHardening, "watch": watchOptions} {
		for _, e := range couplingErrors(h, sandboxPaths, onlyClassesOf(h)) {
			t.Errorf("%s: %s", name, e)
		}
	}
	with := func(extra ...sandboxEntry) []sandboxEntry {
		return append(append([]sandboxEntry(nil), sandboxPaths...), extra...)
	}
	without := func(option string) []sandboxEntry {
		var out []sandboxEntry
		for _, e := range sandboxPaths {
			if e.option != option {
				out = append(out, e)
			}
		}
		return out
	}
	all := []Role{RoleBinary, RoleConfig, RoleState}
	// Every option of both units once: the base of the cases below.
	allOptions := serviceHardening + watchStartLimit + watchProcess + watchResources
	broken := []struct {
		name      string
		hardening string
		table     []sandboxEntry
		want      string
	}{
		{"a new option nobody classified", allOptions + "InaccessiblePaths=/srv\n", sandboxPaths, "unclassified option InaccessiblePaths=/srv"},
		{"a new option that hides a temporary file system", allOptions + "TemporaryFileSystem=/var\n", sandboxPaths, "unclassified option TemporaryFileSystem=/var"},
		{"a classified option with a new value", strings.Replace(allOptions, "ProtectHome=read-only", "ProtectHome=yes", 1), sandboxPaths, "option ProtectHome=yes was classified for the value read-only"},
		{"a hiding option without an entry", allOptions, without("PrivateDevices=yes"), "option PrivateDevices=yes hides paths but sandboxPaths has no entry"},
		{"another hiding option without an entry", allOptions, without("ProtectKernelModules=yes"), "option ProtectKernelModules=yes hides paths but sandboxPaths has no entry"},
		{"an option was removed, its entry stayed", strings.Replace(allOptions, "PrivateTmp=yes\n", "", 1), sandboxPaths, "sandboxPaths names PrivateTmp=yes, which the hardening does not set"},
		{"an option was removed, its classification stayed", strings.Replace(allOptions, "RemoveIPC=yes\n", "", 1), sandboxPaths, "hardeningClasses names RemoveIPC, which the hardening does not set"},
		{"an entry for an option that is not set", allOptions, with(sandboxEntry{"PrivateUsers=yes", true, "w", []string{"/x"}, all}), "sandboxPaths names PrivateUsers=yes, which the hardening does not set"},
		{"an entry for an option that does not hide", allOptions, with(sandboxEntry{"ProtectHome=read-only", true, "w", []string{"/home"}, all}), "sandboxPaths names ProtectHome=read-only, which is classified as not hiding paths"},
		{"an entry without a path", allOptions, append(without("PrivateTmp=yes"), sandboxEntry{"PrivateTmp=yes", true, "w", nil, all}), "the sandboxPaths entry of PrivateTmp=yes has no path"},
		{"an entry without a role", allOptions, append(without("PrivateTmp=yes"), sandboxEntry{"PrivateTmp=yes", true, "w", []string{"/tmp"}, nil}), "the sandboxPaths entry of PrivateTmp=yes has no path"},
		{"an entry without a reason", allOptions, append(without("PrivateTmp=yes"), sandboxEntry{"PrivateTmp=yes", true, "", []string{"/tmp"}, all}), "the sandboxPaths entry of PrivateTmp=yes has no path"},
		// An entry without an option is allowed, and held to the same.
		{"an entry without an option and without a reason", allOptions, with(sandboxEntry{"", false, "", []string{"/x"}, all}), "the sandboxPaths entry of (no option) /x has no path, no role or no reason"},
		{"an entry without an option and without a role", allOptions, with(sandboxEntry{"", false, "w", []string{"/x"}, nil}), "the sandboxPaths entry of (no option) /x has no path, no role or no reason"},
		{"an entry without an option and without a path", allOptions, with(sandboxEntry{"", true, "w", nil, all}), "the sandboxPaths entry of (no option)  has no path, no role or no reason"},
		{"a path in two entries", allOptions, with(sandboxEntry{"", false, "w", []string{"/run"}, all}), "sandboxPaths has the path /run twice"},
		{"a path with a trailing slash", allOptions, with(sandboxEntry{"", false, "w", []string{"/x/"}, all}), "has the path /x/, which is not a clean absolute path"},
		{"a relative path", allOptions, with(sandboxEntry{"", false, "w", []string{"x"}, all}), "has the path x, which is not a clean absolute path"},
		{"a line that is no option", allOptions + "PrivateTmp\n", sandboxPaths, "not an option line: PrivateTmp"},
		{"a new option of the watch unit nobody classified", watchHardening + "ProtectProc=invisible\n", sandboxPaths, "unclassified option ProtectProc=invisible"},
		{"a classified option of the watch unit with a new value", strings.Replace(watchHardening, "Restart=on-failure", "Restart=always", 1), sandboxPaths, "option Restart=always was classified for the value on-failure"},
		{"a watch option was removed, its classification stayed", strings.Replace(allOptions, "CapabilityBoundingSet=\n", "", 1), sandboxPaths, "hardeningClasses names CapabilityBoundingSet, which the hardening does not set"},
	}
	for _, c := range broken {
		errs := couplingErrors(c.hardening, c.table, hardeningClasses)
		found := false
		for _, e := range errs {
			found = found || strings.Contains(e, c.want)
		}
		if !found {
			t.Errorf("%s: errors = %q, want one with %q", c.name, errs, c.want)
		}
	}
	// What is rendered is what was classified: every option line of a service
	// file is a line of its hardening text (with state_dir filled in), plus the
	// two lines the renderer adds itself, and the [Install] section of the
	// watch unit is only a WantedBy.
	files, err := Render(defaultSpec())
	if err != nil {
		t.Fatal(err)
	}
	watch, err := RenderWatch(defaultSpec())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		unit      []byte
		hardening string
	}{"check": {files[0].Content, serviceHardening}, "report": {files[1].Content, serviceHardening}, "watch": {watch.Content, watchHardening}} {
		unit, service, _ := strings.Cut(string(c.unit), "[Service]\n")
		service, install, _ := strings.Cut(service, "\n[Install]\n")
		if name == "watch" {
			// The [Unit] section holds the start limit besides the description
			// and the ordering, and the [Install] section nothing but WantedBy.
			for _, line := range strings.Split(unit, "\n") {
				if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") ||
					strings.HasPrefix(line, "Description=") || strings.HasPrefix(line, "Wants=") || strings.HasPrefix(line, "After=") {
					continue
				}
				if !strings.Contains(watchStartLimit, "\n"+line+"\n") {
					t.Errorf("the watch [Unit] section has the line %q, which is not in watchStartLimit", line)
				}
			}
			if install != "WantedBy=multi-user.target\n" {
				t.Errorf("the watch [Install] section is %q, want only WantedBy=multi-user.target", install)
			}
		}
		for _, line := range strings.Split(service, "\n") {
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Type=") || strings.HasPrefix(line, "ExecStart=") {
				continue
			}
			if !strings.Contains(c.hardening, "\n"+strings.Replace(line, defaultSpec().StateDir, "{{state}}", 1)+"\n") {
				t.Errorf("the %s service has the line %q, which is not in its hardening text", name, line)
			}
		}
	}
}

// onlyClassesOf is hardeningClasses without the options h does not set, so that
// one unit can be checked on its own: the test of both units together finds a
// class that neither sets.
func onlyClassesOf(h string) map[string]optionClass {
	out := map[string]optionClass{}
	for name, c := range hardeningClasses {
		if strings.Contains("\n"+h, "\n"+name+"=") {
			out[name] = c
		}
	}
	return out
}

// Validate is the grammar of the unit lines and nothing else: a path the
// sandbox hides has a valid grammar, and it is the placement check, on the
// manifest of the same spec, that refuses it. The check that used to sit in
// Validate did not go away, it moved.
func TestValidateLeavesWhatTheSandboxHidesToThePlacementCheck(t *testing.T) {
	for name, mutate := range map[string]func(*Spec){
		"binary in /tmp":        func(s *Spec) { s.Binary = "/tmp/keepwatch" },
		"binary in /dev":        func(s *Spec) { s.Binary = "/dev/shm/keepwatch" },
		"config in /tmp":        func(s *Spec) { s.ConfigPath = "/tmp/kwc/keepwatch.yaml" },
		"config in /var/tmp":    func(s *Spec) { s.ConfigPath = "/var/tmp/kw.yaml" },
		"state_dir in /tmp":     func(s *Spec) { s.StateDir = "/tmp/kwstate" },
		"state_dir in /run":     func(s *Spec) { s.StateDir = "/run/keepwatch" },
		"state_dir in /dev/shm": func(s *Spec) { s.StateDir = "/dev/shm/keepwatch" },
	} {
		s := defaultSpec()
		mutate(&s)
		if err := s.Validate(); err != nil {
			t.Errorf("%s: Validate judged the placement: %v", name, err)
		}
		hidden := 0
		for _, e := range Manifest(Paths{Binary: s.Binary, ConfigPath: s.ConfigPath, StateDir: s.StateDir}) {
			if _, ok := HiddenBy(e.Path, e.Role); ok {
				hidden++
			}
		}
		if hidden == 0 {
			t.Errorf("%s: no entry of the manifest is hidden", name)
		}
	}
	hidden := 0
	d := defaultSpec()
	for _, e := range Manifest(Paths{Binary: d.Binary, ConfigPath: "/srv/kw/kw.yaml", StateDir: d.StateDir}) {
		if _, ok := HiddenBy(e.Path, e.Role); ok {
			hidden++
		}
	}
	if hidden != 0 {
		t.Errorf("a configuration file below /srv: %d entries hidden", hidden)
	}
}

// A path of 1024 bytes is the longest that goes into a unit; one more is not.
func TestSpecValidateBoundsThePathLength(t *testing.T) {
	long := func(n int) string { return "/" + strings.Repeat("a", n-1) }
	s := defaultSpec()
	s.ConfigPath = long(1024)
	if err := s.Validate(); err != nil {
		t.Errorf("a 1024-byte path: %v", err)
	}
	s.ConfigPath = long(1025)
	if err := s.Validate(); err == nil {
		t.Error("a 1025-byte path was accepted")
	}
}

// --notify is in both services exactly when the spec notifies, and Inspect
// reads it back.
func TestRenderNotifyFlag(t *testing.T) {
	for _, notify := range []bool{false, true} {
		s := defaultSpec()
		s.Notify = notify
		files, err := Render(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			body := string(f.Content)
			if !strings.HasSuffix(f.Name, ".service") {
				if strings.Contains(body, "--notify") {
					t.Errorf("%s (notify=%v): a timer mentions --notify", f.Name, notify)
				}
				continue
			}
			want := "--notify"
			line := ""
			for _, l := range strings.Split(body, "\n") {
				if strings.HasPrefix(l, "ExecStart=") {
					line = l
				}
			}
			if strings.Contains(line, want) != notify {
				t.Errorf("%s (notify=%v): %s", f.Name, notify, line)
			}
			if Inspect(f.Content).Notify != notify {
				t.Errorf("%s (notify=%v): Inspect says %v", f.Name, notify, Inspect(f.Content).Notify)
			}
			if got := Inspect(f.Content).ConfigPath; got != s.ConfigPath {
				t.Errorf("%s: --config read back as %q", f.Name, got)
			}
		}
	}
	s := defaultSpec()
	s.Notify = true
	files, _ := Render(s)
	for want, i := range map[string]int{
		"ExecStart=/usr/local/bin/keepwatch check --notify --config /etc/keepwatch/keepwatch.yaml\n":           0,
		"ExecStart=/usr/local/bin/keepwatch report --weekly --notify --config /etc/keepwatch/keepwatch.yaml\n": 1,
	} {
		if !strings.Contains(string(files[i].Content), want) {
			t.Errorf("%s lacks %q", files[i].Name, want)
		}
	}
}

func TestRenderInstalledRoundTrips(t *testing.T) {
	iv, _ := ParseInterval("6h")
	wk, _ := ParseWeekly("Mon 08:00")
	for _, notify := range []bool{false, true} {
		for _, state := range []string{"/var/lib/keepwatch", "/srv/kw-state"} {
			files, err := Render(Spec{Binary: "/opt/kw/keepwatch", ConfigPath: "/etc/kw/a.yaml", StateDir: state, Notify: notify, Interval: iv, Weekly: wk})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range files {
				if !strings.HasSuffix(f.Name, ".service") {
					if _, err := RenderInstalled(f.Name, f.Content); err == nil {
						t.Errorf("%s: a timer is rendered from its own values", f.Name)
					}
					continue
				}
				got, err := RenderInstalled(f.Name, f.Content)
				if err != nil || !bytes.Equal(got, f.Content) {
					t.Errorf("%s (notify %v): err %v, differs from the file it was read from:\n%s", f.Name, notify, err, got)
				}
			}
		}
	}
}

func TestRenderInstalledSeesWhatInspectDoesNot(t *testing.T) {
	iv, _ := ParseInterval("6h")
	wk, _ := ParseWeekly("Mon 08:00")
	files, _ := Render(Spec{Binary: "/opt/kw/keepwatch", ConfigPath: "/etc/kw/a.yaml", StateDir: "/var/lib/kw", Interval: iv, Weekly: wk})
	orig := string(files[0].Content)
	edited := strings.Replace(orig, "ExecStart=", "ExecStart=/opt/gone/keepwatch check --config /etc/kw/a.yaml\nExecStart=", 1)
	if Inspect([]byte(edited)) != Inspect([]byte(orig)) {
		t.Fatal("the premise is that Inspect reads the same from both")
	}
	got, err := RenderInstalled(CheckService, []byte(edited))
	if err != nil || string(got) != orig {
		t.Fatalf("err %v: rendering from the edited file must give the original:\n%s", err, got)
	}
}

func TestRenderInstalledRefuses(t *testing.T) {
	iv, _ := ParseInterval("6h")
	wk, _ := ParseWeekly("Mon 08:00")
	files, _ := Render(Spec{Binary: "/opt/kw/keepwatch", ConfigPath: "/etc/kw/a.yaml", StateDir: "/var/lib/kw", Interval: iv, Weekly: wk})
	good := string(files[0].Content)
	if _, err := RenderInstalled("other.service", []byte(good)); err == nil || !strings.Contains(err.Error(), "not a service of keepwatch") {
		t.Errorf("a name that is not a service of keepwatch: %v", err)
	}
	for _, timer := range []string{CheckTimer, ReportTimer, "keepwatch-check.service.bak"} {
		if _, err := RenderInstalled(timer, []byte(good)); err == nil {
			t.Errorf("%s: rendered from the values of a service", timer)
		}
	}
	for name, c := range map[string]string{
		"state dir with a space": strings.Replace(good, "ReadWritePaths=/var/lib/kw", "ReadWritePaths=/var/lib/kw /etc", 1),
		"no ReadWritePaths":      strings.Replace(good, "ReadWritePaths=/var/lib/kw\n", "", 1),
		"no ExecStart":           strings.Replace(good, "ExecStart=", "ExecStop=", 1),
	} {
		if _, err := RenderInstalled(CheckService, []byte(c)); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
}

func TestFirstDifference(t *testing.T) {
	for _, c := range []struct {
		name      string
		want, got string
		d         Difference
		differs   bool
	}{
		{"equal", "a\nb\n", "a\nb\n", Difference{}, false},
		{"empty", "", "", Difference{}, false},
		{"first line", "a\nb\n", "x\nb\n", Difference{Line: 1, Want: "a", Got: "x"}, true},
		{"middle", "a\nb\nc\n", "a\nx\nc\n", Difference{Line: 2, Want: "b", Got: "x"}, true},
		{"got has more", "a\nb\n", "a\nb\nc\n", Difference{Line: 3, Got: "c", WantEnded: true}, true},
		{"got is cut", "a\nb\nc\n", "a\nb\n", Difference{Line: 3, Want: "c", GotEnded: true}, true},
		{"no final newline", "a\nb\n", "a\nb", Difference{Line: 2, Want: "b", Got: "b"}, true},
		{"final newline only in got", "a\nb", "a\nb\n", Difference{Line: 2, Want: "b", Got: "b"}, true},
		{"empty want", "", "a\n", Difference{Line: 1, Got: "a", WantEnded: true}, true},
	} {
		d, ok := FirstDifference([]byte(c.want), []byte(c.got))
		if ok != c.differs || d != c.d {
			t.Errorf("%s: got %+v %v, want %+v %v", c.name, d, ok, c.d, c.differs)
		}
	}
}

// mib parses a size as the unit and GOMEMLIMIT write it (64MiB, 256M; systemd's
// M is 1024 * 1024) into bytes.
func mib(t *testing.T, v string) int {
	t.Helper()
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSuffix(v, "iB"), "M"))
	if err != nil || !(strings.HasSuffix(v, "MiB") || strings.HasSuffix(v, "M")) {
		t.Fatalf("not a size in MiB: %q", v)
	}
	return n << 20
}
