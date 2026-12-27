package probes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// Files and limits of dockerExposure.
const (
	dockerDaemonJSON    = "/etc/docker/daemon.json"
	maxDockerConfig     = 1 << 20
	maxCmdline          = 128 << 10
	maxDockerContainers = 500
	inspectChunk        = 25
	inspectMaxOutput    = int64(32 << 20)
)

var dockerPidFiles = []string{"/run/docker.pid", "/var/run/docker.pid"}

// dockerExposure checks that the Docker daemon is not reachable over TCP and
// that no running container is privileged, shares the host's PID or network
// namespace, or has the Docker socket mounted.
//
// It takes no parameters (and so has no list parameters).
//
// The daemon. Two sources are read, and a TCP listener in either one fails the
// check:
//
//	the daemon configuration   /etc/docker/daemon.json, or the file named by
//	                           --config-file on a running daemon (each daemon
//	                           found names its own, or the default); the default
//	                           too when a daemon could not be examined
//	the running daemons        the command line /proc/<pid>/cmdline of the
//	                           pid from /run/docker.pid or
//	                           /var/run/docker.pid and of every other dockerd
//	                           process of the host,
//	                           read the way pflag reads it: every -H, -Hvalue,
//	                           -H=value, --host value and --host=value that is
//	                           TCP in that sense, also inside a group of
//	                           combined single-dash letters ("-DH tcp://...",
//	                           "-DHtcp://...": a letter that takes a value
//	                           ends the group, the rest of the group or the
//	                           next argument is its value). The letters are
//	                           those of dockerd --help: b G H l p s take a
//	                           value, D v h do not. A group with a letter
//	                           that is not known and an H anywhere is error.
//
// Of "hosts" every entry counts that is "tcp://..." or has no scheme at all
// (dockerd treats "0.0.0.0:2375" as TCP).
//
// The process behind the pid file must be owned by root (uid 0), its name
// (/proc/<pid>/comm) must be dockerd and the first word of its command line
// must be dockerd, before anything from its command line is used: the pid
// may have been given to another process since, and the --config-file of a
// stranger's process would otherwise be read as root. Anything else is error.
// No such process (a stale pid file) is a note.
//
// The other daemons are found in /proc, so that a daemon without a pid file,
// or a second one, is examined too: processes named dockerd that root owns,
// that run a program named dockerd (see runsProgram) and that share the pid
// namespace, the network namespace and the root directory of process 1 (see
// onHost), so that a dockerd inside a container is not taken for one of the
// host. A candidate whose owner, program, namespaces or command line cannot be
// read is error; one that is gone by now, or exiting (ESRCH), is left out. The
// process of the pid file is not examined a second time. "docker ps" runs before the search, so a
// daemon that socket activation starts for it is found. When "docker ps"
// answers or a pid file exists and no daemon was found (podman, a remote
// context, a stale pid file, a daemon in another namespace or root directory,
// such as the snap), the pass says so in a note.
//
// The detail names whether TLS is on ("tls" or "tlsverify" in the file, or the
// flags): a TCP listener with client verification is still a finding, only a
// weaker one, and the operator decides with an exception. The scheme "unix://", "fd://" and
// "npipe://" are not TCP; any other scheme is not understood and makes the
// check error. A listener that systemd opens for "-H fd://" is not visible
// here; the listeners check sees it.
//
// The containers. "docker ps -q --no-trunc" lists the running ids (each must
// be 64 lower-case hex digits), and "docker inspect --type container -- <ids>"
// in chunks reads them: HostConfig.Privileged, HostConfig.PidMode "host",
// HostConfig.NetworkMode "host", and a bind mount whose source is a Docker
// socket (/var/run/docker.sock, /run/docker.sock, or any path whose last
// element is docker.sock; a mount of the directory that holds it is not
// recognised). One evidence item per container with the reasons in the detail;
// the subject is the container name. The name is text a user of the Docker
// API chooses, so a name that does not look like a Docker name is replaced by
// "id:" and the first twelve characters of the id, and shown in the detail as
// the host gave it (the report cleans it).
// An exception matches that subject, and so it covers every reason the
// container has now or later (a limit, see docs/checks.md). Required fields that are missing in the
// inspect output are an error, never "not privileged". At most 500 running
// containers are examined; with more the result is error (partial). A
// container that stops between the two commands is ignored and said so in the
// summary.
//
// Exit statuses: docker ps 0 only; docker inspect 0, or 1 when every message
// on stderr says "No such container" for one of the requested ids and stdout
// is the JSON array of the others. Anything else, and a docker daemon that
// cannot be reached ("Cannot connect to the Docker daemon", status 1), is
// error. When docker is not installed the containers are not examined; if
// there is no daemon.json and no pid file either, the check is skipped; if
// a running dockerd was found the result is error (the containers
// cannot be examined). A file
// that cannot be read, or an error of one source, makes the status error but
// keeps the findings already confirmed in the evidence.
type dockerExposure struct{}

func (dockerExposure) Name() string       { return "docker_exposure" }
func (dockerExposure) Programs() []string { return []string{"docker"} }

func (dockerExposure) Prepare(params map[string]any) (Probe, error) {
	p := newParams(params)
	if err := p.err(); err != nil {
		return nil, err
	}
	return dockerProbe{}, nil
}

type dockerProbe struct{}

func (dockerProbe) Run(ctx context.Context, env *Env) Outcome {
	d := &dockerRun{env: env}
	// docker ps first: it can start a socket-activated daemon, which the
	// process search then finds.
	installed := d.containers(ctx)
	// The running daemons before the configuration: each may name its own
	// config file.
	before := len(d.causes)
	d.readProcesses(d.readPidFile())
	// A cause from the search means that a daemon was not examined.
	unexamined := len(d.causes) > before
	var cfg []tcpHost
	cfgSeen := false
	for _, f := range d.configFiles(unexamined) {
		hosts, seen := d.readConfig(f)
		cfg = append(cfg, hosts...)
		cfgSeen = cfgSeen || seen
	}
	d.tcpFindings(cfg)

	daemonRunning := len(d.daemons) > 0
	if !installed && daemonRunning {
		d.causes = append(d.causes, "dockerd is running but the docker command is not installed: the containers cannot be examined")
	}
	if !installed && !cfgSeen && !d.pidSeen && len(d.causes) == 0 {
		return Outcome{Status: result.Skipped, Summary: `program "docker" is not installed and the daemon left no configuration, check skipped`}
	}
	if (d.haveDocker || d.pidSeen) && !daemonRunning {
		d.notes = append(d.notes, "no dockerd process of the host was found, so no daemon command line was examined")
	}

	ev, hidden, set := limitEvidence(d.ev)
	switch {
	case len(d.causes) > 0:
		o := partialError(d.causes, d.ev)
		o.Evidence, o.Set = ev, set
		return o
	case len(d.ev) > 0:
		return Outcome{
			Status:   result.Fail,
			Summary:  fmt.Sprintf("%d docker exposure finding(s): %s", len(d.ev), d.names()) + d.noteText() + moreNote(hidden),
			Evidence: ev,
			Set:      set,
		}
	}
	return Outcome{Status: result.Pass, Summary: "the docker daemon is not reachable over TCP" + d.passText() + d.noteText()}
}

// dockerRun is the state of one run.
type dockerRun struct {
	env        *Env
	ev         []result.Evidence
	causes     []string
	notes      []string
	daemons    []dockerd // the running daemons whose command line was read
	pidSeen    bool
	examined   int
	haveDocker bool
}

// dockerd is what the command line of one running daemon says.
type dockerd struct {
	hosts      []tcpHost
	configFile string // --config-file, "" for the default
}

// configFiles lists the configuration files to read, each once: those of the
// running daemons, and the default when none was found or when a daemon was
// not examined (it may use the default).
func (d *dockerRun) configFiles(unexamined bool) []string {
	var named []string
	for _, dm := range d.daemons {
		named = append(named, dm.configFile)
	}
	if unexamined || len(d.daemons) == 0 {
		named = append(named, "")
	}
	var files []string
	for _, f := range named {
		if f == "" {
			f = dockerDaemonJSON
		}
		if !slices.Contains(files, f) {
			files = append(files, f)
		}
	}
	return files
}

func (d *dockerRun) names() string {
	var n []string
	for i, e := range d.ev {
		if i == 5 {
			n = append(n, "...")
			break
		}
		n = append(n, e.Subject)
	}
	return strings.Join(n, ", ")
}

func (d *dockerRun) noteText() string {
	if len(d.notes) == 0 {
		return ""
	}
	return " (" + strings.Join(d.notes, "; ") + ")"
}

func (d *dockerRun) passText() string {
	if !d.haveDocker {
		return ""
	}
	return fmt.Sprintf(" and %d running container(s) are not exposed", d.examined)
}

// tlsInfo describes what a daemon source says about TLS.
type tlsInfo struct{ tls, verify bool }

func (t tlsInfo) String() string {
	switch {
	case t.verify:
		return "tlsverify on"
	case t.tls:
		return "tls on, clients not verified"
	}
	return "no TLS"
}

// dockerTCPHost classifies a daemon host entry: tcp true when dockerd would
// listen on TCP for it, known false for schemes that are not understood.
func dockerTCPHost(h string) (tcp, known bool) {
	l := strings.ToLower(strings.TrimSpace(h))
	scheme, _, hasScheme := strings.Cut(l, "://")
	if !hasScheme {
		return l != "", l != ""
	}
	switch scheme {
	case "tcp":
		return true, true
	case "unix", "fd", "npipe":
		return false, true
	}
	return false, false
}

type tcpHost struct {
	source, host string
	tls          tlsInfo
}

// addTCP adds a TCP finding. Its subject is the source and the host as they
// are: it is the key of the item, only the report cleans and cuts it.
func (d *dockerRun) addTCP(h tcpHost) {
	d.ev = append(d.ev, result.Evidence{
		Subject: h.source + " " + h.host,
		Detail:  fmt.Sprintf("the docker daemon listens on TCP (%s)", h.tls),
	})
}

// readPidFile examines the daemon that a pid file names. It returns that
// /proc/<pid> directory, "" when no pid file names one.
func (d *dockerRun) readPidFile() string {
	for _, pf := range dockerPidFiles {
		b, err := d.env.FS.ReadFile(pf, 64)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		d.pidSeen = true
		if err != nil {
			d.causes = append(d.causes, fmt.Sprintf("cannot read %s: %s", pf, err.Error()))
			return ""
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid < 1 || strconv.Itoa(pid) != strings.TrimSpace(string(b)) {
			d.causes = append(d.causes, fmt.Sprintf("%s does not hold a process id", pf))
			return ""
		}
		proc := "/proc/" + strconv.Itoa(pid)
		// The pid file can be stale, and the pid can have been given to another
		// process since: only a root-owned process called dockerd is the daemon,
		// and only then is its --config-file read.
		uid, err := d.env.owner(proc)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			d.notes = append(d.notes, "the docker pid file is stale (no such process)")
			return proc
		case errors.Is(err, errNoCapability):
			d.causes = append(d.causes, err.Error())
			return proc
		case err != nil:
			d.causes = append(d.causes, fmt.Sprintf("cannot examine process %d: %s", pid, err.Error()))
			return proc
		case uid != 0:
			d.causes = append(d.causes, fmt.Sprintf("the docker pid file names process %d, which is owned by uid %d and not by root: the pid file is stale", pid, uid))
			return proc
		}
		comm, err := d.env.FS.ReadFile(proc+"/comm", 64)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			d.notes = append(d.notes, "the docker pid file is stale (no such process)")
			return proc
		case err != nil:
			d.causes = append(d.causes, fmt.Sprintf("cannot read the name of process %d: %s", pid, err.Error()))
			return proc
		case strings.TrimSpace(string(comm)) != "dockerd":
			d.causes = append(d.causes, fmt.Sprintf("the docker pid file names process %d, which is \"%s\" and not dockerd: the pid file is stale", pid, strings.TrimSpace(string(comm))))
			return proc
		}
		raw, err := d.env.FS.ReadFile(proc+"/cmdline", maxCmdline)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			d.notes = append(d.notes, "the docker pid file is stale (no such process)")
			return proc
		case err != nil:
			d.causes = append(d.causes, fmt.Sprintf("cannot read the command line of process %d: %s", pid, err.Error()))
			return proc
		}
		args := cmdlineArgs(raw)
		if path.Base(args[0]) != "dockerd" {
			d.causes = append(d.causes, fmt.Sprintf("the docker pid file names process %d, whose command is not dockerd: the pid file is stale", pid))
			return proc
		}
		d.addDaemon(args)
		return proc
	}
	return ""
}

func cmdlineArgs(raw []byte) []string {
	return strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
}

// addDaemon records the daemon with the command line args.
func (d *dockerRun) addDaemon(args []string) {
	hosts, cfg, tls, err := parseDockerdArgs(args[1:])
	if err != nil {
		d.causes = append(d.causes, "dockerd command line: "+err.Error())
		return
	}
	for i := range hosts {
		hosts[i].tls = tls
	}
	d.daemons = append(d.daemons, dockerd{hosts: hosts, configFile: cfg})
}

// readProcesses examines the dockerd processes of the host, except the one at
// skip, which the pid file named.
func (d *dockerRun) readProcesses(skip string) {
	procs, err := processesNamed(d.env, "dockerd")
	if err != nil {
		d.causes = append(d.causes, "cannot list the processes: "+err.Error())
		return
	}
	for _, proc := range procs {
		if proc == skip {
			continue
		}
		args, err := d.hostDaemonArgs(proc)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ESRCH): // gone or exiting
		case err != nil:
			d.causes = append(d.causes, fmt.Sprintf("cannot examine the dockerd process %s: %s", path.Base(proc), err.Error()))
		case args != nil:
			d.addDaemon(args)
		}
	}
}

// hostDaemonArgs returns the command line of the process at proc when it is a
// dockerd of the host, nil when it is not one.
func (d *dockerRun) hostDaemonArgs(proc string) ([]string, error) {
	if uid, err := d.env.owner(proc); err != nil || uid != 0 {
		return nil, err
	}
	if runs, err := runsProgram(d.env, proc, "dockerd"); err != nil || !runs {
		return nil, err
	}
	if here, err := onHost(d.env, proc); err != nil || !here {
		return nil, err
	}
	raw, err := d.env.FS.ReadFile(proc+"/cmdline", maxCmdline)
	if err != nil {
		return nil, err
	}
	return cmdlineArgs(raw), nil
}

// dockerd's single-letter flags (dockerd --help on docker.io 29.1): the ones
// that take a value, and the switches. The command line is parsed by pflag, so
// single-dash letters may be combined ("-DH tcp://..."), and a flag that takes
// a value ends the group: the rest of the group is its value, and without a
// rest the next argument is.
const (
	dockerdValueShorthands = "bGHlps" // bridge, group, host, log-level, pidfile, storage-driver
	dockerdBoolShorthands  = "Dvh"    // debug, version, help
)

// parseDockerdArgs reads the daemon's arguments the way pflag does: the
// -H/--host values, the --config-file value and the TLS flags. A group of
// single-dash letters that cannot be read and may hold -H is an error.
func parseDockerdArgs(args []string) (hosts []tcpHost, cfg string, tls tlsInfo, err error) {
	add := func(v string) error {
		tcp, known := dockerTCPHost(v)
		if !known {
			return fmt.Errorf("host \"%s\" is not understood", v)
		}
		if tcp {
			hosts = append(hosts, tcpHost{source: "dockerd", host: v})
		}
		return nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		// next consumes the following argument as a flag's value
		next := func(flag string) (string, error) {
			if i+1 < len(args) {
				i++
				return args[i], nil
			}
			return "", fmt.Errorf("%s without a value", flag)
		}
		switch {
		case a == "--":
			return hosts, cfg, tls, nil
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a[2:], "=")
			switch name {
			case "host", "config-file":
				if !hasVal {
					if val, err = next("--" + name); err != nil {
						return nil, "", tls, err
					}
				}
				if name == "config-file" {
					cfg = val
				} else if err = add(val); err != nil {
					return nil, "", tls, err
				}
			case "tls", "tlsverify":
				on := !hasVal || val == "true"
				if hasVal && val != "true" && val != "false" {
					return nil, "", tls, fmt.Errorf("--%s=%s is not understood", name, val)
				}
				if name == "tlsverify" {
					tls.verify = on
					tls.tls = tls.tls || on
				} else {
					tls.tls = on
				}
			}
		case len(a) > 1 && a[0] == '-':
			group := a[1:]
		letters:
			for len(group) > 0 {
				c := group[0]
				switch {
				case strings.IndexByte(dockerdValueShorthands, c) >= 0:
					var val string
					switch {
					case len(group) > 2 && group[1] == '=':
						val = group[2:]
					case len(group) > 1:
						val = group[1:]
					default:
						if val, err = next("-" + string(c)); err != nil {
							return nil, "", tls, err
						}
					}
					if c == 'H' {
						if err = add(val); err != nil {
							return nil, "", tls, err
						}
					}
					break letters
				case strings.IndexByte(dockerdBoolShorthands, c) >= 0:
					if len(group) > 1 && group[1] == '=' {
						break letters
					}
					group = group[1:]
				default:
					if strings.Contains(a, "H") {
						return nil, "", tls, fmt.Errorf("the flags \"%s\" cannot be read, and may hold -H", a)
					}
					break letters
				}
			}
		}
	}
	return hosts, cfg, tls, nil
}

// readConfig reads the daemon configuration file. It reports whether the file
// exists.
func (d *dockerRun) readConfig(file string) ([]tcpHost, bool) {
	if !pathOK(file) {
		d.causes = append(d.causes, fmt.Sprintf("the daemon config file \"%s\" is not an absolute path", file))
		return nil, true
	}
	b, err := d.env.FS.ReadFile(file, maxDockerConfig)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false
	case err != nil:
		d.causes = append(d.causes, fmt.Sprintf("cannot read %s: %s", file, err.Error()))
		return nil, true
	}
	hosts, err := parseDaemonJSON(b)
	if err != nil {
		d.causes = append(d.causes, fmt.Sprintf("%s: %v", file, err))
		return nil, true
	}
	return hosts, true
}

func pathOK(p string) bool { return strings.HasPrefix(p, "/") && !strings.ContainsRune(p, 0) }

// parseDaemonJSON reads the keys of daemon.json that matter: "hosts" and the
// TLS switches. The result lists the TCP hosts.
func parseDaemonJSON(b []byte) ([]tcpHost, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil || top == nil {
		return nil, errors.New("is not a JSON object")
	}
	boolKey := func(k string) bool {
		var v bool
		raw, ok := top[k]
		return ok && json.Unmarshal(raw, &v) == nil && v
	}
	tls := tlsInfo{tls: boolKey("tls"), verify: boolKey("tlsverify")}
	if tls.verify {
		tls.tls = true
	}
	raw, ok := top["hosts"]
	if !ok {
		return nil, nil
	}
	var hosts []string
	if err := json.Unmarshal(raw, &hosts); err != nil {
		return nil, errors.New(`"hosts" is not a list of strings`)
	}
	var out []tcpHost
	for _, h := range hosts {
		tcp, known := dockerTCPHost(h)
		if !known {
			return nil, fmt.Errorf("host \"%s\" is not understood", h)
		}
		if tcp {
			out = append(out, tcpHost{source: "daemon.json", host: h, tls: tls})
		}
	}
	return out, nil
}

// tcpFindings turns the TCP hosts of the daemons and of the configuration
// files into evidence, one item per subject. A host both sources name is
// reported once per source: they are different subjects an exception can name.
func (d *dockerRun) tcpFindings(cfg []tcpHost) {
	var all []tcpHost
	for _, dm := range d.daemons {
		all = append(all, dm.hosts...)
	}
	seen := map[string]bool{}
	for _, h := range append(all, cfg...) {
		if k := h.source + " " + h.host; !seen[k] {
			seen[k] = true
			d.addTCP(h)
		}
	}
}

// containers examines the running containers. It reports whether docker is
// installed.
func (d *dockerRun) containers(ctx context.Context) bool {
	ids, capCause, out := runningContainers(ctx, d.env)
	if out != nil {
		if out.Status == result.Skipped {
			d.notes = append(d.notes, "docker is not installed, containers not examined")
			return false
		}
		d.causes = append(d.causes, out.Summary)
		return true
	}
	d.haveDocker = true
	if capCause != "" {
		d.causes = append(d.causes, capCause)
	}
	gone, cause := inspectEach(ctx, d.env, ids, func(c inspected) string { return c.ID }, func(c inspected) error {
		reasons, err := containerReasons(c)
		if err != nil {
			return err
		}
		d.examined++
		if len(reasons) > 0 {
			subject, detail := containerSubject(c)
			d.ev = append(d.ev, result.Evidence{Subject: subject, Detail: detail + strings.Join(reasons, "; ")})
		}
		return nil
	})
	if cause != "" {
		d.causes = append(d.causes, cause)
		return true
	}
	if gone > 0 {
		d.notes = append(d.notes, fmt.Sprintf("%d container(s) stopped while they were examined", gone))
	}
	return true
}

type inspected struct {
	ID         string `json:"Id"`
	Name       string `json:"Name"`
	HostConfig *struct {
		Privileged  *bool    `json:"Privileged"`
		PidMode     *string  `json:"PidMode"`
		NetworkMode *string  `json:"NetworkMode"`
		Binds       []string `json:"Binds"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type   string `json:"Type"`
		Source string `json:"Source"`
	} `json:"Mounts"`
}

var noSuchRe = regexp.MustCompile(`^Error response from daemon: No such container: ([0-9a-f]{64})$`)

// onlyNoSuchContainer reports whether every line of stderr says that one of
// the requested containers does not exist.
func onlyNoSuchContainer(stderr string, want map[string]bool) bool {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	for _, l := range lines {
		m := noSuchRe.FindStringSubmatch(l)
		if m == nil || !want[m[1]] {
			return false
		}
	}
	return len(lines) > 0 && strings.TrimSpace(stderr) != ""
}

var dockerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// containerSubject returns the evidence subject of a container and a prefix
// for its detail.
func containerSubject(c inspected) (string, string) {
	return containerSubjectOf(c.ID, c.Name)
}

// containerSubjectOf is containerSubject for the id and name of a container
// as docker inspect prints them. The id is 64 hex characters.
func containerSubjectOf(id, rawName string) (string, string) {
	name := strings.TrimPrefix(rawName, "/")
	if dockerNameRe.MatchString(name) {
		return name, ""
	}
	return "id:" + id[:12], fmt.Sprintf("name \"%s\"; ", name)
}

var dockerSocketPaths = map[string]bool{"/var/run/docker.sock": true, "/run/docker.sock": true}

func isDockerSocket(src string) bool {
	if !strings.HasPrefix(src, "/") {
		return false
	}
	p := path.Clean(src)
	return dockerSocketPaths[p] || path.Base(p) == "docker.sock"
}

// containerReasons lists why a container is exposed. A required field that is
// missing is an error.
func containerReasons(c inspected) ([]string, error) {
	h := c.HostConfig
	if h == nil || h.Privileged == nil || h.PidMode == nil || h.NetworkMode == nil || len(c.ID) != 64 {
		return nil, errors.New("inspect output lacks HostConfig fields")
	}
	var r []string
	if *h.Privileged {
		r = append(r, "privileged")
	}
	if *h.PidMode == "host" {
		r = append(r, "host PID namespace")
	}
	if *h.NetworkMode == "host" {
		r = append(r, "host network namespace")
	}
	sockets := map[string]bool{}
	for _, b := range h.Binds {
		if src, _, ok := strings.Cut(b, ":"); ok && isDockerSocket(src) {
			sockets[path.Clean(src)] = true
		}
	}
	for _, m := range c.Mounts {
		if isDockerSocket(m.Source) {
			sockets[path.Clean(m.Source)] = true
		}
	}
	paths := make([]string, 0, len(sockets))
	for s := range sockets {
		paths = append(paths, s)
	}
	sort.Strings(paths)
	for _, s := range paths {
		r = append(r, "docker socket mounted ("+s+")")
	}
	return r, nil
}
