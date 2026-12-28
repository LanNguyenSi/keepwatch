// Package install writes and removes the systemd units that run keepwatch on
// a schedule, and renders them. keepwatch runs as root, so this package is
// careful about what it writes and removes:
//
//   - A unit file carries a marker comment on its first line. install never
//     overwrites a file without the marker, and uninstall removes only files
//     with it.
//   - Every write goes through an opened, checked directory (see FS): the
//     target is never a symlink, the data goes into a temporary file that is
//     renamed into place.
//   - Everything that reaches a unit line (paths, the interval, the calendar
//     time) is validated against a strict grammar first, so no value can add
//     a line, an option or a specifier.
package install

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/LanNguyenSi/keepwatch/internal/redact"
)

// Unit file names, in the order they are written. Services come before the
// timers that start them.
const (
	CheckService  = "keepwatch-check.service"
	CheckTimer    = "keepwatch-check.timer"
	ReportService = "keepwatch-report.service"
	ReportTimer   = "keepwatch-report.timer"
	// WatchService is the long-running watcher (RenderWatch). install writes
	// it on every run and enables and starts it only when watch.enabled is
	// true (Spec.Watch).
	WatchService = "keepwatch-watch.service"
)

// UnitNames lists the unit files keepwatch owns, services first.
var UnitNames = []string{CheckService, ReportService, WatchService, CheckTimer, ReportTimer}

// Timers lists the timer units, which install enables and uninstall disables.
var Timers = []string{CheckTimer, ReportTimer}

// DefaultUnitDir is where the units are written.
const DefaultUnitDir = "/etc/systemd/system"

// markerPrefix starts the first line of every unit file keepwatch writes. A
// file is keepwatch's if, and only if, its first line starts with it.
const markerPrefix = "# keepwatch-managed-unit:"

// markerLine is the whole first line.
const markerLine = markerPrefix + ` written by "keepwatch install" and removed by "keepwatch uninstall"; do not edit, changes are overwritten.`

// HasMarker reports whether content starts with the keepwatch marker line.
func HasMarker(content []byte) bool {
	first, _, _ := bytes.Cut(content, []byte("\n"))
	return bytes.HasPrefix(first, []byte(markerPrefix))
}

// Defaults of the schedule.
const (
	DefaultInterval     = "6h"
	DefaultWeeklyReport = "Mon 08:00"
)

// Interval is the time between two checks.
type Interval struct {
	N    int
	Unit string // "min", "h" or "d"
}

// Bounds of the interval: below five minutes a check would overlap its own
// slowest probe (apt takes up to 90 seconds), above thirty days it is no
// longer a watch.
const (
	minIntervalMinutes = 5
	maxIntervalMinutes = 30 * 24 * 60
)

// String returns the interval as systemd writes a time span: 5min, 6h, 2d.
func (i Interval) String() string { return strconv.Itoa(i.N) + i.Unit }

// ParseInterval parses the --interval value. The grammar is one positive
// number without leading zeros (at most five digits) and one unit, m, h or d
// (minutes, hours, days), lower case, nothing else: no spaces, no sign, no
// fraction, no second unit, no "infinity". The span must be at least five
// minutes and at most thirty days.
func ParseInterval(s string) (Interval, error) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	num, unit := s[:i], s[i:]
	bad := func() (Interval, error) {
		return Interval{}, fmt.Errorf("interval \"%s\": want one number and one unit (m, h or d), for example 30m, 6h or 1d", quote(s))
	}
	if num == "" || len(num) > 5 || num[0] == '0' {
		return bad()
	}
	n, err := strconv.Atoi(num)
	if err != nil {
		return bad()
	}
	var iv Interval
	var minutes int
	switch unit {
	case "m":
		iv, minutes = Interval{n, "min"}, n
	case "h":
		iv, minutes = Interval{n, "h"}, n*60
	case "d":
		iv, minutes = Interval{n, "d"}, n*60*24
	default:
		return bad()
	}
	if minutes < minIntervalMinutes || minutes > maxIntervalMinutes {
		return Interval{}, fmt.Errorf("interval \"%s\": must be between 5m and 30d", quote(s))
	}
	return iv, nil
}

// Weekly is the day and time of the weekly report.
type Weekly struct {
	Day    string // Mon .. Sun
	Hour   int
	Minute int
}

var weekdays = []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}

// OnCalendar returns the value of the OnCalendar= line.
func (w Weekly) OnCalendar() string {
	return fmt.Sprintf("%s *-*-* %02d:%02d:00", w.Day, w.Hour, w.Minute)
}

// ParseWeekly parses the --weekly-report value. The grammar is a three-letter
// English day name (Mon, Tue, Wed, Thu, Fri, Sat or Sun, capitalised exactly
// so), one space and a time HH:MM on the 24-hour clock with two digits each.
// It is the local time of the host; the schedule is persistent, so a report
// missed while the host was off runs when it is back.
func ParseWeekly(s string) (Weekly, error) {
	bad := func() (Weekly, error) {
		return Weekly{}, fmt.Errorf("weekly report time \"%s\": want a day and a time like \"Mon 08:00\" (Mon..Sun, HH:MM, 24 hours)", quote(s))
	}
	day, clock, ok := strings.Cut(s, " ")
	if !ok || len(clock) != 5 || clock[2] != ':' {
		return bad()
	}
	found := false
	for _, d := range weekdays {
		found = found || d == day
	}
	if !found {
		return bad()
	}
	for _, i := range []int{0, 1, 3, 4} {
		if clock[i] < '0' || clock[i] > '9' {
			return bad()
		}
	}
	h, _ := strconv.Atoi(clock[:2])
	m, _ := strconv.Atoi(clock[3:])
	if h > 23 || m > 59 {
		return bad()
	}
	return Weekly{Day: day, Hour: h, Minute: m}, nil
}

// quote shortens and escapes a value for a message: a character that
// redact.Escape escapes is written its way, every other one as in a Go string.
func quote(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		_, size := utf8.DecodeRuneInString(s[i:])
		c := s[i : i+size]
		if e := redact.Escape(c); e != c {
			b.WriteString(e)
		} else {
			g := strconv.Quote(c)
			b.WriteString(g[1 : len(g)-1])
		}
		i += size
	}
	q := b.String()
	if len(q) > 60 {
		q = q[:60] + "..."
	}
	return q
}

// safePath reports whether p can be written into a unit line unquoted: an
// absolute, clean path of ASCII letters, digits and . _ - + @ / only. No
// space, quote, backslash, dollar, percent (a systemd specifier), semicolon
// or control character can be in it, and no component is "." or "..".
func safePath(p string) error {
	if p == "" || p[0] != '/' || path.Clean(p) != p || len(p) > 1024 {
		return errors.New("must be a clean absolute path")
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("._-+@/", c) >= 0:
		default:
			return fmt.Errorf("contains \"%s\", only letters, digits and . _ - + @ / are allowed", quote(string(c)))
		}
	}
	return nil
}

// Spec is everything the units depend on.
type Spec struct {
	// Binary is the absolute path of the keepwatch executable.
	Binary string
	// ConfigPath is the absolute path of the main configuration file.
	ConfigPath string
	// StateDir is state_dir of the configuration.
	StateDir string
	// Notify makes the services notify (check --notify, report --weekly
	// --notify). It is set when notify.ntfy is configured in the configuration
	// that install validated: a run with --notify and no notify.ntfy exits 3,
	// and a run without --notify consumes the alerts nobody is told of.
	Notify   bool
	Interval Interval
	Weekly   Weekly
	// Watch is watch.enabled of the configuration: install enables and
	// starts the watch service when it is set, and stops and disables it when
	// it is not. The unit file is the same either way, so no unit line
	// depends on it.
	Watch bool
}

// Validate checks the grammar of every value that reaches a unit line. Where
// the paths lie (whether the services see them, whether only root can change
// them) is not its business: that needs the file system and is the placement
// check, CheckPlacement.
func (s Spec) Validate() error {
	var errs []string
	chk := func(what, p string) {
		if err := safePath(p); err != nil {
			errs = append(errs, fmt.Sprintf("%s \"%s\": %v", what, quote(p), err))
		}
	}
	chk("keepwatch binary", s.Binary)
	chk("configuration file", s.ConfigPath)
	chk("state_dir", s.StateDir)
	if s.StateDir == "/" {
		errs = append(errs, "state_dir must not be /")
	}
	if s.Interval.N == 0 {
		errs = append(errs, "interval is not set")
	}
	if s.Weekly.Day == "" {
		errs = append(errs, "weekly report time is not set")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// Role says what a path is used for by the service.
type Role int

// The roles of a path in a unit.
const (
	RoleBinary Role = iota // the program in ExecStart
	RoleConfig             // the configuration file given with --config
	RoleState              // state_dir, in ReadWritePaths
)

// sandboxEntry is one line of sandboxPaths.
type sandboxEntry struct {
	// option is the line of serviceHardening that causes the entry. It is
	// empty for an entry that no single option causes: what every service
	// with a mount namespace loses, a file system of the kernel, a place a
	// reboot empties.
	option string
	// hides says that the service does not see the directory the host has
	// at the path (another one, or none). False means it is there but must
	// not be relied on, and why says for what reason.
	hides bool
	why   string
	paths []string
	roles []Role
}

// every is the roles of an entry that holds for whatever the path is used for.
var every = []Role{RoleBinary, RoleConfig, RoleState}

// sandboxPaths lists the places nothing the scheduled run depends on may lie
// in, each with the reason. The rule is one of categories, the same for every
// role: nothing below /dev, /proc, /sys, /run, /tmp and /var/tmp (and the
// module directories, which one option hides). What the sandbox hides inside
// such a place has its own entry, so that the message says what happens to the
// path; the most specific entry wins.
//
// The table is matched against the text of a path, so it is only right for a
// path without a symbolic link in it: the placement check refuses those
// (TrustedPath). /var/run and /var/lock, which are links into /run on every
// supported host, are named here so that the message says where they lead.
//
// Two tests keep the table honest. One ties it to serviceHardening in both
// directions: every option there is classified as hiding paths or not, an
// option that hides paths has an entry here, and an entry that names an option
// names one that is set. The other ties it to what a real sandbox was measured
// to do (test/systemd): every hidden directory and every volatile or kernel
// file system of the measurement is refused here, and every entry here is
// borne out by a line of the measurement.
var sandboxPaths = []sandboxEntry{
	{"PrivateTmp=yes", true, "the service has its own empty /tmp and /var/tmp (PrivateTmp=yes), so the path does not exist for it",
		[]string{"/tmp", "/var/tmp"}, every},
	{"PrivateDevices=yes", true, "the service has its own /dev (PrivateDevices=yes), so the path does not exist for it",
		[]string{"/dev"}, every},
	{"ProtectKernelModules=yes", true, "the service cannot reach the kernel module directory (ProtectKernelModules=yes), so the path does not exist for it",
		[]string{"/usr/lib/modules", "/lib/modules"}, every},

	{"", true, "systemd keeps /run/credentials away from a service that has no credentials of its own, so the path does not exist for it",
		[]string{"/run/credentials"}, every},
	{"", true, "the service has a directory of its own at /run/systemd/incoming, so the path does not exist for it",
		[]string{"/run/systemd/incoming"}, every},
	{"", true, "it is a file system of the kernel, and the service gets an instance of its own (ProtectKernelTunables and ProtectControlGroups imply MountAPIVFS): nothing can be kept there",
		[]string{"/proc"}, every},
	{"", false, "it is a file system of the kernel: nothing can be kept there",
		[]string{"/sys", "/dev/pts", "/dev/mqueue", "/dev/hugepages"}, every},
	{"", false, "it is a tmpfs that is empty after a reboot, so what the scheduled run needs there is gone then",
		[]string{"/run"}, every},
	{"", false, "/var/run is /run, a tmpfs that is empty after a reboot, so what the scheduled run needs there is gone then",
		[]string{"/var/run"}, every},
	{"", false, "/var/lock is /run/lock, on a tmpfs that is empty after a reboot, so what the scheduled run needs there is gone then",
		[]string{"/var/lock"}, every},
	{"", false, "it is a tmpfs that is empty after a reboot, so what keepwatch needs there is gone",
		[]string{"/dev/shm"}, every},
}

// Hidden is a path of sandboxPaths a value lies under.
type Hidden struct {
	Path, Option, Why string
	// Hides: the service does not see the directory at all (see sandboxEntry).
	Hides bool
}

// HiddenBy reports whether p lies under a path the scheduled run cannot use
// for the role: one the sandbox of the services hides, a file system of the
// kernel, or one a reboot empties.
func HiddenBy(p string, role Role) (Hidden, bool) {
	return hiddenIn(sandboxPaths, p, role)
}

// hiddenIn is HiddenBy for a table. Of the entries that apply to the role, the
// one with the longest path p lies under wins.
func hiddenIn(table []sandboxEntry, p string, role Role) (Hidden, bool) {
	var best Hidden
	found := false
	for _, e := range table {
		applies := false
		for _, r := range e.roles {
			applies = applies || r == role
		}
		if !applies {
			continue
		}
		for _, d := range e.paths {
			if below(p, d) && len(d) > len(best.Path) {
				best, found = Hidden{Path: d, Option: e.option, Why: e.why, Hides: e.hides}, true
			}
		}
	}
	return best, found
}

// File is one unit file to be written.
type File struct {
	Name    string
	Content []byte
}

// Hardening of the units. The reason for every option is in docs/install.md.
// The check and report services (serviceHardening) and the watch service
// (watchHardening) share most of the sandbox (sandboxHead, sandboxBody), and
// each has its own ProtectHome and RestrictAddressFamilies lines and its own
// exit and resource lines: the sandbox comments say what each service
// needs, and a oneshot run that ends and a service that stays up are not sized
// or judged the same way.
const (
	memoryMax            = "1536M"
	goMemLimit           = "384MiB"
	cpuQuota             = "50%"
	timeoutStartSec      = "10min"
	addressFamilies      = "AF_UNIX AF_INET AF_INET6 AF_NETLINK"
	watchAddressFamilies = "AF_INET AF_INET6"
	watchMemoryMax       = "256M"
	watchGoMemLimit      = "64MiB"
	watchCPUQuota        = "25%"
	watchRestartSec      = "10s"
	watchStartLimitS     = "300"
	watchStartBurst      = "5"
	exitStatusOfRuns     = `# 0 and 1 are normal: 1 means the host has findings, and the notification (not
# a failed unit) tells the operator. 3 (internal error) and 4 (delivery) fail.
SuccessExitStatus=1
`
	// sandboxHead and sandboxBody are the sandbox every unit of keepwatch
	// shares. Between them each unit has its own ProtectHome line, and after
	// them its own RestrictAddressFamilies line, each with the comment that is
	// true for that unit; the lines of the check and report services stay in
	// the order of their unit files.
	sandboxHead = `UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths={{state}}
`
	sandboxBody = `PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RemoveIPC=yes
SystemCallArchitectures=native
`
	// checkSandbox is the sandbox of the check and report services.
	checkSandbox = sandboxHead + `# read-only, not yes: the authorized_keys check reads /home and /root.
ProtectHome=read-only
` + sandboxBody + `# AF_UNIX: docker.sock, fail2ban.sock, the journal. AF_NETLINK: ss, nft.
RestrictAddressFamilies=` + addressFamilies + `
`
	// watchSandbox is the sandbox of the watch service. The watcher reads
	// nothing below /home or /root (the login rule knows keys from the
	// configuration), but install places the binary, the configuration and
	// state_dir by one rule for every service, which allows them there; yes
	// would hide them from this service alone, which would then fail to start.
	// It needs internet sockets for notifications and nothing else: it runs
	// journalctl and nothing else, journalctl reads the journal files and opens
	// no socket, and the service's output goes to an inherited descriptor. No
	// unix socket also means no way to systemd's own sockets
	// (/run/systemd/private), through which a process in the sandbox could
	// have systemd start an unconfined one.
	watchSandbox = sandboxHead + `# read-only, not yes: install allows the binary, the configuration and
# state_dir below /home and /root, which yes would hide from this service.
ProtectHome=read-only
` + sandboxBody + `# Notifications only. journalctl reads the journal files; no unix socket,
# so no way to systemd's own sockets; no netlink.
RestrictAddressFamilies=` + watchAddressFamilies + `
`
	// checkResources: the limits of a check or report run.
	checkResources = `# Sized by the most memory the listeners check can use (two 64 MiB buffers of
# "ss" output and their copies), measured as the peak of the unit's cgroup under
# the GOMEMLIMIT below, with at least 1.5 times headroom. GOMEMLIMIT is not
# needed to stay under MemoryMax, but it lowers the usual worst case
# considerably; keep it unless the sizing is measured again. MemoryMax is the
# backstop for a runaway check.
MemoryMax=` + memoryMax + `
Environment=GOMEMLIMIT=` + goMemLimit + `
CPUQuota=` + cpuQuota + `
TimeoutStartSec=` + timeoutStartSec + `
`
	// serviceHardening is the [Service] text after ExecStart of the check and
	// the report service.
	serviceHardening = exitStatusOfRuns + checkSandbox + checkResources

	// watchStartLimit is the start limit in the [Unit] section of the watch
	// service. With Restart=on-failure and RestartSec=10s the default limit
	// (5 starts in 10 s) can never be reached, so a start that always fails
	// (a bad configuration, a missing state_dir) would loop every 10 s for ever
	// and never leave the unit failed. Five failed starts within 300 s do reach
	// it: the unit is then failed and stays so.
	watchStartLimit = `# Restart=on-failure with RestartSec=10s never reaches the default start limit
# (5 starts in 10 s), so a start that always fails would loop for ever. Five
# failed starts within 300 s leave the unit failed instead.
StartLimitIntervalSec=` + watchStartLimitS + `
StartLimitBurst=` + watchStartBurst + `
`

	// watchProcess: how the watch service is started again and what it may do.
	watchProcess = `# A crash starts it again after a pause; a clean exit or "systemctl stop" ends
# it. There is no SuccessExitStatus: any exit status but 0 is a failure.
# systemd counts a death by SIGHUP or SIGPIPE as a clean end, which the restart
# policy above leaves down. The watcher dies of SIGPIPE when it writes to a
# broken stdout or stderr (journald was stopped and started, then the daemon
# stops on an error and says so on stderr); Go drops a SIGPIPE sent from
# outside. It must not stay down after either, so both start it again.
Restart=on-failure
RestartForceExitStatus=SIGHUP SIGPIPE
RestartSec=` + watchRestartSec + `
# The watcher runs as root but needs no capability: it reads what the file
# modes give the owner and changes nothing outside state_dir. Empty drops all.
CapabilityBoundingSet=
`
	// watchResources: the limits of a service that stays up. The target is less
	// than 100 MiB resident while idle. GOMEMLIMIT is a soft limit for the Go
	// heap, set below that target so that the collector works before MemoryMax
	// does. MemoryMax is the ceiling (the kernel kills the service, and Restart
	// starts it again); MemorySwapMax=0 keeps growth past it from going to swap
	// instead. CPUQuota caps a runaway loop. The numbers are reasoned ceilings,
	// not measurements; measure before relying on them. There is no
	// TimeoutStartSec of the oneshot kind: a Type=simple service is started as
	// soon as it is forked.
	watchResources = `MemoryMax=` + watchMemoryMax + `
MemorySwapMax=0
Environment=GOMEMLIMIT=` + watchGoMemLimit + `
CPUQuota=` + watchCPUQuota + `
`
	// watchHardening is the [Service] text after ExecStart of the watch service.
	watchHardening = watchProcess + watchSandbox + watchResources
)

// checkArgs and reportArgs are what the services run after the binary;
// notifyFlag is added when the spec notifies.
var (
	checkArgs  = []string{"check"}
	reportArgs = []string{"report", "--weekly"}
	watchArgs  = []string{"watch"}
)

const notifyFlag = "--notify"

// execLine is the ExecStart value: the binary, the arguments, --notify when the
// spec notifies, and the configuration file.
func (s Spec) execLine(args []string) string {
	if s.Notify {
		args = append(append([]string(nil), args...), notifyFlag)
	}
	return s.Binary + " " + strings.Join(args, " ") + " --config " + s.ConfigPath
}

// Render returns the five unit files for spec, in write order (the order of
// UnitNames). It fails if the spec does not validate.
func Render(s Spec) ([]File, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	hard := strings.ReplaceAll(serviceHardening, "{{state}}", s.StateDir)
	exec := s.execLine
	service := func(desc string, args []string) string {
		return markerLine + `
[Unit]
Description=` + desc + `
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=` + exec(args) + `
` + hard
	}
	timer := func(desc, unit, schedule string) string {
		return markerLine + `
[Unit]
Description=` + desc + `

[Timer]
` + schedule + `
Unit=` + unit + `

[Install]
WantedBy=timers.target
`
	}
	watch, err := RenderWatch(s)
	if err != nil {
		return nil, err
	}
	return []File{
		{CheckService, []byte(service("keepwatch posture check", checkArgs))},
		{ReportService, []byte(service("keepwatch weekly report", reportArgs))},
		watch,
		{CheckTimer, []byte(timer("keepwatch periodic check", CheckService,
			"OnBootSec=5min\nOnUnitActiveSec="+s.Interval.String()+"\nAccuracySec=1min"))},
		{ReportTimer, []byte(timer("keepwatch weekly report", ReportService,
			"OnCalendar="+s.Weekly.OnCalendar()+"\nPersistent=true"))},
	}, nil
}

// RenderWatch returns the unit file of the watch service: a long-running
// service as root, with an empty capability bounding set, that systemd starts
// again after a crash. It fails if the spec does not validate. Render includes
// it.
func RenderWatch(s Spec) (File, error) {
	if err := s.Validate(); err != nil {
		return File{}, err
	}
	hard := strings.ReplaceAll(watchHardening, "{{state}}", s.StateDir)
	return File{WatchService, []byte(markerLine + `
[Unit]
Description=keepwatch watcher
Wants=network-online.target
After=network-online.target
` + watchStartLimit + `
[Service]
Type=simple
ExecStart=` + s.execLine(watchArgs) + `
` + hard + `
[Install]
WantedBy=multi-user.target
`)}, nil
}

// Installed describes what an installed service file says; doctor compares it
// with the configuration.
type Installed struct {
	Binary         string
	Notify         bool // ExecStart carries --notify
	ReadWritePaths string
	ConfigPath     string
}

// Inspect reads the values doctor needs out of a service file written by
// Render. Values it does not find are empty.
func Inspect(content []byte) Installed {
	var in Installed
	for _, line := range strings.Split(string(content), "\n") {
		switch {
		case strings.HasPrefix(line, "ReadWritePaths="):
			in.ReadWritePaths = strings.TrimPrefix(line, "ReadWritePaths=")
		case strings.HasPrefix(line, "ExecStart="):
			f := strings.Fields(strings.TrimPrefix(line, "ExecStart="))
			if len(f) > 0 {
				in.Binary = f[0]
			}
			for i := range f {
				if f[i] == notifyFlag {
					in.Notify = true
				}
			}
			for i := 0; i+1 < len(f); i++ {
				if f[i] == "--config" {
					in.ConfigPath = f[i+1]
				}
			}
		}
	}
	return in
}

// RenderInstalled returns the service file name as Render writes it for the
// values the file itself holds (see Inspect). The interval and the weekly time
// are not part of a service, so they take no part. It fails when the values
// are not ones Render accepts, and for a name that is not a service.
//
// doctor compares the result with the file on disk: a file that differs is not
// what "keepwatch install" would write for those values, so systemd runs
// something else than install rendered, for example with a second ExecStart
// line or an added hardening option.
func RenderInstalled(name string, content []byte) ([]byte, error) {
	in := Inspect(content)
	spec := Spec{
		Binary: in.Binary, ConfigPath: in.ConfigPath, StateDir: in.ReadWritePaths, Notify: in.Notify,
		Interval: Interval{N: 6, Unit: "h"}, Weekly: Weekly{Day: "Mon", Hour: 8},
	}
	files, err := Render(spec)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if f.Name == name && strings.HasSuffix(name, ".service") {
			return f.Content, nil
		}
	}
	return nil, fmt.Errorf("%s is not a service of keepwatch", name)
}

// Difference is the first line at which two files differ.
type Difference struct {
	// Line is counted from 1.
	Line int
	// Want and Got are the lines of the first and of the second file there,
	// without the line feed. A file that ends before the line has no text
	// there and its Ended flag is set.
	Want, Got           string
	WantEnded, GotEnded bool
}

// FirstDifference compares want with got line by line, a line feed being part
// of its line. ok is false when the files are equal.
func FirstDifference(want, got []byte) (d Difference, ok bool) {
	if bytes.Equal(want, got) {
		return Difference{}, false
	}
	lines := func(b []byte) []string {
		l := strings.SplitAfter(string(b), "\n")
		if l[len(l)-1] == "" {
			l = l[:len(l)-1]
		}
		return l
	}
	w, g := lines(want), lines(got)
	text := func(l string) string { return strings.TrimSuffix(l, "\n") }
	for i := 0; ; i++ {
		switch {
		case i >= len(w):
			return Difference{Line: i + 1, Got: text(g[i]), WantEnded: true}, true
		case i >= len(g):
			return Difference{Line: i + 1, Want: text(w[i]), GotEnded: true}, true
		case w[i] != g[i]:
			return Difference{Line: i + 1, Want: text(w[i]), Got: text(g[i])}, true
		}
	}
}
