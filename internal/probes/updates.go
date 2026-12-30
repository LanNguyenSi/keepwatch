package probes

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// aptListsGlob matches the signed release files apt keeps of every
// repository. apt gives such a file the time the server published it, not the
// time of the download, so its modification time says how old the content is:
// on a host that was updated a minute ago it can be days old.
const aptListsGlob = "/var/lib/apt/lists/*InRelease"

// securityUpdates reports pending upgrades from a security pocket.
//
// Parameters:
//
//	max_list_age_hours  (integer 1 to 8760, default 48)  how old the newest
//	                    package list may be before the check warns
//	max_security_list_age_hours
//	                    (integer 1 to 8760, default 336)  the same for the
//	                    newest list of the security suites
//
// It takes no list parameters.
//
// Two read-only apt commands are run, and a third one and dpkg-query when the
// simulation adds a new package from a security pocket or with an unclear
// origin. The apt commands all run with the options
// "-o APT::Get::Always-Include-Phased-Updates=true" (see "Phased updates"
// below) and "-o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=" (an empty value
// tells apt to build its cache in memory; without it apt writes
// /var/cache/apt/pkgcache.bin and srcpkgcache.bin, about 130 MB, whenever
// the distribution's docker-clean snippet is not there, which was measured on
// Ubuntu 22.04 and 24.04: no file under /var/cache/apt or /var/lib/apt changes
// with the options, with or without docker-clean):
//
//	apt-get -s -o Debug::NoLocking=true dist-upgrade
//	        -s simulates (nothing is installed, removed or written),
//	        Debug::NoLocking=true makes apt take no lock, so the run neither
//	        waits for a running apt or unattended-upgrades nor can it make one
//	        fail. It works with /var/cache/apt and /var/lib/apt mounted
//	        read-only (as a systemd unit with ProtectSystem=strict has them).
//	apt-cache policy -- <package>...
//	        for the packages the simulation upgrades, for the ones it keeps
//	        back and for the installed ones it removes: the versions each
//	        package has, newest first, with the pockets that carry them. No
//	        lock, no write, exit status 0; apt-cache exits 100 on every error ("E: ..." on stderr), which is
//	        error here. The packages are named in batches of at most 100,
//	        after "--", each name matched against a strict pattern first; at
//	        most 2000 packages are looked up (more is error). A package
//	        apt-cache prints nothing for is error.
//	apt-cache show --no-all-versions -- <package>...
//	        only when the simulation newly installs a package from a security
//	        pocket or with an unclear origin (other than a kernel package): the dependencies of every
//	        package of its Inst lines, see "New packages" below. The same
//	        batches and limit. Any failure leaves every package counted.
//	dpkg-query -W -f=<source name, source version, status>
//	        once, only after apt-cache show was read: the sources of the
//	        installed packages. A failure or an answer that cannot be read
//	        leaves every package counted. No lock, no write.
//
// "apt-get update" is never run, which would write: the check judges the
// package lists the host has, and says how old they are.
//
// Phased updates. Ubuntu rolls some updates out in percentages: a version with
// "Phased-Update-Percentage: N" in the Packages index is offered to a machine
// only when a number derived from the machine-id and the source package is not
// above N. Whether apt holds such an update back is decided by
// IsIgnoredPhasedUpdate (apt-pkg/depcache.cc, apt 2.8.4), which pkgDistUpgrade
// (apt-pkg/upgrade.cc), pkgProblemResolver::KeepPhasedUpdates
// (apt-pkg/algorithms.cc) and InstallPackages (apt-private/private-install.cc)
// ask through pkgDepCache::PhasingApplied; with APT::Get::Phase-Policy set,
// ExcludePhased (apt-pkg/policy.cc) caps the priority of the version instead.
// Both return "not phased" when APT::Configuration::isChroot()
// (apt-pkg/aptconfiguration.cc) is true. That function runs "ischroot -t",
// and ischroot (debianutils 5.17, ischroot_mountinfo in ischroot.c) calls a
// process a chroot as soon as /proc/self/mountinfo differs from
// /proc/1/mountinfo, which is the case in every service that has a mount
// namespace of its own (ProtectSystem=, PrivateTmp=, ProtectKernel*=, ...).
// The scheduled run of keepwatch is such a service. So under systemd apt
// upgrades the phased packages in its simulation, and a direct run as root
// keeps them back: the same host gave "N other upgrade(s) pending" with no
// "not upgraded" count in one and fewer upgrades plus a "not upgraded" count in
// the other. The security list was the same in both, because PhasingApplied
// returns false for a security update. The cause was measured on Ubuntu 22.04
// (apt 2.4.15) and 24.04 (apt 2.8.4) with a local repository.
//
// A second effect of the same setting: with APT::Get::Phase-Policy set (the
// default is off in 2.8.4; a host can switch it on in apt.conf), ExcludePhased
// caps the priority of a phased version at 1 whatever pocket it comes from, so
// a phased security fix drops out of the simulation without a trace: it is
// neither upgraded nor named as held back.
//
// All commands therefore run with APT::Get::Always-Include-Phased-Updates=true.
// It is checked first, in IsIgnoredPhasedUpdate and in ExcludePhased, before the
// machine-id and the chroot test, and it comes before a "Never" setting of the
// host (an option on the command line replaces the configuration files). apt then treats
// every phased version as available, in a service and in a direct run, whatever
// the machine-id, and the packages that phasing would defer are counted as
// upgrades that are pending. The check reports what the package lists offer, not
// what apt would install on this machine today.
//
// Only exit status 0 is interpreted for any of the commands. The output of
// apt-get must be understood in full: every line is a known kind of line, the
// summary line "N upgraded, M newly installed, K to remove and L not
// upgraded." is present exactly once, the number of "Inst" lines equals
// N + M, and the number of names under the headings of the packages apt does
// not upgrade ("The following packages have been kept back:" and, with apt
// 2.8, "The following upgrades have been deferred due to phasing:") equals L.
// Anything else is error. The output of apt-cache policy is read the same way,
// line by line (classifyAptPolicyLine): the version rows may end in
// " (phased N%)", which apt prints for a version with a
// Phased-Update-Percentage (apt-private/private-show.cc, function Policy, in
// apt 2.4.15 and 2.8.4; the commands run with LC_ALL=C, so the word is not
// translated), and the origin lines carry the priority as printf("%4i")
// prints it. Everything else is error. The shapes were checked against the
// output for every installed package and for 3000 package names of the real
// archive on both releases (testdata/aptcorpus.sh, corpus_test.go).
//
// What is a pending security update. The simulation installs the best
// candidate, and that may come from an "-updates" pocket that is newer than
// the security fix; the security fix is then still not installed. A package
// that is installed (an "Inst" line with an old version) is therefore a
// pending security update when any version that a pocket named
// "<release>-security", "<release>-infra-security" or "<release>-apps-security"
// carries is newer than the installed version, whatever the candidate is.
// "Newer" is apt's own order and not a comparison implemented here: apt-cache
// policy lists the versions of a package sorted by Debian version, newest
// first, and marks the installed one, so the versions above the marked row
// are the newer ones. That is the order apt itself uses to pick the
// candidate, with epochs, tildes and revisions handled by apt and not by this
// code. Exactly one marked row must be present, else error. A package that is
// newly installed has no installed version; it counts when its candidate
// comes from a security pocket (the Inst line names the pockets). A package
// that apt keeps back (apt-mark hold, a dependency that cannot be met) has no
// Inst line, but apt names it, and it is looked up in the same way: when a
// security pocket carries a version newer than the installed one, it is a
// pending security update whose detail says that apt keeps it back.
// The simulation leaves such a package alone, so a fix for it would otherwise
// never be seen. The same holds for a package that the upgrade removes (a
// "Remv" line, "Purg" when the host purges): one with an installed version is
// looked up, and with a newer security version it is a pending security update
// whose detail says that apt would remove it. A "Remv" or "Purg" line of
// another form is error; one without a version names a package that is not
// installed and is not looked up.
//
// The pockets of an Inst line. apt prints an origin of the candidate as
// "<label>:<version>/<suite>", "<label>:<suite>" (a repository whose Release
// file has no Version) or without the "<label>:", and where it knows no suite
// it prints the site, or "localhost", in the place of the suite
// (PkgFileIteratorToRelString in apt-pkg/pkgcache.cc). The pocket is the text
// after the last "/" and then after the last ":". A newly installed package
// with an origin that shows only a site (aptShowsNoSuite) may come from a
// security pocket, so it counts, with a detail that says that the pocket is
// unclear. For an installed package such an origin changes nothing: it is
// judged by the versions apt-cache policy lists, which find no pocket in a
// repository that is named without a suite.
//
// New packages. A package that is newly installed from a security pocket (or
// from an unclear one, see above) is not always a security fix: a normal
// update can need a package that the host does not have yet, and Ubuntu puts the version of a security upload into
// "-security" and "-updates" alike. Such a package is not counted only when
// all of this holds: an installed package whose own update is not a security
// update pulls it in (Depends, Pre-Depends or Recommends, directly or through
// other new packages, with the same architecture on both sides), no security
// update and no other counted package can pull it in (there Suggests counts
// too, the architecture is ignored, and every upgraded package is followed,
// because the security update may need its new version), it is not a kernel
// image, modules or headers package (aptKernelRe), and no installed package of
// its source has another source version than it. The last condition is for a
// security fix that comes under a new package name: the installed binaries of
// the source are then the unfixed ones, whoever pulls the new one in.
// Alternatives and virtual packages (Provides) count as possible pullers on
// both sides, version constraints are ignored. A new package from another
// pocket that no normal update pulls in is followed like a security update,
// since what installs it is not known.
//
// Limits of this rule, each of which can leave a security fix out: the
// dependencies of a security update that apt keeps back are not followed (it
// is not installed by the simulation; it is counted itself); a normal update
// that apt only installs because a security update forces it is not told apart
// from any other normal update; only the dependencies of the candidate are
// followed, not those of a security version that the candidate has superseded;
// and a source package that was renamed together with the fix has no installed
// package to be compared with.
//
// The dependencies and the source come from "apt-cache show
// --no-all-versions", which prints the record of the candidate. ("show
// <package>=<version>" prints the first record with that version, which need
// not be the one apt installs, and a package or version that apt-cache does not
// know is left out with exit status 0.) Every package of the Inst lines must
// therefore be described exactly once, with the version and the architecture of
// its Inst line. A record names its source in "Source:", with the source
// version in parentheses when it differs from the package version; without the
// field, source and source version are those of the package. The installed
// side is every package of dpkg-query whose files are on the host (any status
// but not-installed and config-files). When a command fails, an answer cannot
// be read or does not match, or there are more than 2000 packages, every new
// security package is counted: the check fails and does not report an error.
// The packages that are not counted are named in the summary, not in the
// evidence; they count as other upgrades.
//
// Result: fail with one evidence item per package (subject: the package name,
// detail: old and new version, the pocket and the security version when the
// candidate does not come from it; for a package that apt keeps back or would
// remove, and for an unclear pocket, the detail says so), sorted and limited
// to 100 items. The age
// of the package lists is that of the newest
// /var/lib/apt/lists/*InRelease (the time of its publication, see
// aptListsGlob), so it cannot tell a host that was never updated since from one
// whose repositories have not changed. One repository that publishes often
// keeps it young although the security suites are not being refreshed, so the
// newest InRelease of the security suites (a suite name that ends in
// "-security") is judged on its own. Without a pending security update, lists
// older than max_list_age_hours, or no such file at all (subject
// "apt-lists"), or security lists older than max_security_list_age_hours
// (subject "apt-security-lists"), make the status warn; with pending updates
// the ages appear in the summary, and the stale lists are warnings that are
// reported next to the failure (Outcome.Warnings), so an exception for the
// updates leaves a warning. Without a list of a security suite only a note says
// that their age was not judged. The count of "not upgraded" packages (kept
// back by a hold or by a dependency; phasing no longer keeps one back, see
// above) is named in the summary; all of them are judged, as above, so a held
// package with a newer security version fails the check.
type securityUpdates struct{}

func (securityUpdates) Name() string { return "security_updates" }
func (securityUpdates) Programs() []string {
	return []string{"apt-cache", "apt-get", "dpkg-query"}
}

func (securityUpdates) Prepare(params map[string]any) (Probe, error) {
	p := newParams(params)
	hours := p.integer("max_list_age_hours", 48, 1, 24*365)
	secHours := p.integer("max_security_list_age_hours", 14*24, 1, 24*365)
	if err := p.err(); err != nil {
		return nil, err
	}
	return updatesProbe{maxAge: time.Duration(hours) * time.Hour, maxSecurityAge: time.Duration(secHours) * time.Hour}, nil
}

type updatesProbe struct{ maxAge, maxSecurityAge time.Duration }

// aptNoCache is the pair of options that keeps apt from writing its cache
// files: an empty file name means the cache lives in memory.
var aptNoCache = []string{"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache="}

// aptPhasing makes apt treat every phased update as available. Without it the
// result depends on where apt runs (see securityUpdates): a service with a mount
// namespace of its own is taken for a chroot, where apt does not phase, and a
// direct run is not.
var aptPhasing = []string{"-o", "APT::Get::Always-Include-Phased-Updates=true"}

var aptArgv = append(append(append([]string{"apt-get", "-s", "-o", "Debug::NoLocking=true"}, aptNoCache...), aptPhasing...), "dist-upgrade")

// Limits of the policy lookup.
const (
	aptPolicyBatch = 100
	aptPolicyMax   = 2000
)

func (u updatesProbe) Run(ctx context.Context, env *Env) Outcome {
	res, out := run(ctx, env, aptArgv, 90*time.Second)
	if out != nil {
		return *out
	}
	if res.ExitCode != 0 {
		return *unexpectedExit("apt-get", res)
	}
	sim, err := parseAptSimulation(string(res.Stdout))
	if err != nil {
		return *errorOutcome("apt-get -s dist-upgrade: %v", err)
	}
	if o := lookupPolicy(ctx, env, &sim); o != nil {
		return *o
	}
	notCounted := excludeNormalDependencies(ctx, env, &sim)
	lists, err := u.listAge(env)
	if err != nil {
		return *errorOutcome("%v", err)
	}

	var ev []result.Evidence
	other := 0
	for _, p := range sim.pkgs {
		if !p.security {
			other++
			continue
		}
		ev = append(ev, result.Evidence{Subject: p.name, Detail: p.detail()})
	}
	base := fmt.Sprintf("%d other upgrade(s) pending", other)
	if sim.notUpgraded > 0 {
		base += fmt.Sprintf("; %d package(s) not upgraded (kept back by apt)", sim.notUpgraded)
	}
	if n := len(notCounted); n > 0 {
		if n > 5 {
			notCounted = append(notCounted[:5:5], "...")
		}
		base += fmt.Sprintf("; %d new package(s) from a security pocket not counted, pulled in only by updates that are not security updates: %s", n, strings.Join(notCounted, ", "))
	}

	var staleItems []result.Evidence
	var staleNotes []string
	if lists.stale {
		staleItems = append(staleItems, staleItem("apt-lists", "package lists "+lists.note, u.maxAge))
		staleNotes = append(staleNotes, "the lists "+lists.note)
	}
	if lists.securityStale {
		staleItems = append(staleItems, staleItem("apt-security-lists", "package lists of the security suites "+lists.securityNote, u.maxSecurityAge))
		staleNotes = append(staleNotes, "the lists of the security suites "+lists.securityNote)
	}
	ages := "package lists " + lists.note
	switch {
	case lists.securityStale:
		ages += ", those of the security suites " + lists.securityNote
	case lists.noSecurity:
		ages += " (no InRelease file of a security suite, so their age was not judged)"
	}

	if len(ev) > 0 {
		names := make([]string, 0, 5)
		for _, e := range ev {
			if len(names) == 5 {
				names = append(names, "...")
				break
			}
			names = append(names, e.Subject)
		}
		warn := ""
		if len(staleItems) > 0 {
			warn = " (stale: newer updates may exist)"
		}
		shown, hidden, set := limitEvidence(ev)
		return Outcome{
			Status:   result.Fail,
			Summary:  fmt.Sprintf("%d pending security update(s): %s; %s; %s%s", len(ev), strings.Join(names, ", "), base, ages, warn) + moreNote(hidden),
			Evidence: shown,
			Set:      set,
			Warnings: staleItems,
		}
	}
	if len(staleItems) > 0 {
		return Outcome{
			Status:   result.Warn,
			Summary:  "no pending security updates in the package lists, but " + strings.Join(staleNotes, " and ") + ", so newer updates may exist; " + base,
			Evidence: staleItems,
		}
	}
	return Outcome{Status: result.Pass, Summary: "no pending security updates; " + base + "; " + ages}
}

func staleItem(subject, what string, limit time.Duration) result.Evidence {
	return result.Evidence{Subject: subject, Detail: fmt.Sprintf("%s; limit is %s", what, hoursText(limit))}
}

func orNone(s string) string {
	if s == "" {
		return "(new)"
	}
	return s
}

// listAges is what listAge found. The notes read behind "package lists".
type listAges struct {
	note          string
	stale         bool
	securityNote  string
	securityStale bool
	noSecurity    bool // there are lists, but none of a security suite
}

// securityList reports whether file is the InRelease of a security suite
// ("-security", "-infra-security" and "-apps-security" all end alike). apt
// names it <uri>_dists_<suite>_InRelease.
func securityList(file string) bool {
	return strings.HasSuffix(file, "-security_InRelease")
}

// listAge reads the age of the package lists. stale is true when the lists
// are older than the limit, when their age cannot be told, or when their
// modification time lies in the future; securityStale when the newest list of
// a security suite is older than its limit.
func (u updatesProbe) listAge(env *Env) (listAges, error) {
	files, gerr := env.glob(aptListsGlob)
	if gerr != nil {
		return listAges{}, fmt.Errorf("listing the apt package lists failed: %s", gerr.Error())
	}
	var newest, security time.Time
	for _, f := range files {
		t, merr := env.modTime(f)
		if merr != nil {
			if errors.Is(merr, errNoCapability) {
				return listAges{}, merr
			}
			continue
		}
		if t.After(newest) {
			newest = t
		}
		if securityList(f) && t.After(security) {
			security = t
		}
	}
	if newest.IsZero() {
		return listAges{note: "have no InRelease file, so their age is unknown", stale: true}, nil
	}
	l := listAges{noSecurity: security.IsZero()}
	if !security.IsZero() {
		if age := env.now().Sub(security); age > u.maxSecurityAge {
			l.securityNote, l.securityStale = "are "+durationText(age)+" old", true
		}
	}
	switch age := env.now().Sub(newest); {
	case age < 0:
		l.note, l.stale = "have a modification time in the future (clock skew?)", true
	default:
		l.note, l.stale = "are "+durationText(age)+" old", age > u.maxAge
	}
	return l, nil
}

func hoursText(d time.Duration) string { return fmt.Sprintf("%d hours", int(d/time.Hour)) }

// durationText renders a duration for people: hours below three days, days
// above.
func durationText(d time.Duration) string {
	if d < 72*time.Hour {
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	}
	return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
}

// aptPkg is one package of the simulation: an "Inst" line, or a kept back or
// removed package that has a newer security version.
type aptPkg struct {
	name, oldVer, newVer string
	arch                 string   // the architecture of the candidate
	pockets              []string // the "-security" pockets of the candidate, sorted
	security             bool
	kept                 bool   // apt keeps the package back; it is not in the simulation's Inst lines
	removed              bool   // the upgrade removes the package; it is not in the simulation's Inst lines
	unclear              bool   // newly installed, with an origin that shows no suite and none of a security pocket
	secVer, secPocket    string // the newest security version above the installed one (see lookupPolicy)
}

// detail renders what is pending for a package that counts as a security
// update.
func (p aptPkg) detail() string {
	if p.kept {
		return fmt.Sprintf("kept back by apt (held, or blocked by a dependency); installed %s, the security version %s from %s is newer", p.oldVer, p.secVer, p.secPocket)
	}
	if p.removed {
		return fmt.Sprintf("apt's dist-upgrade would remove it; installed %s, the security version %s from %s is newer", p.oldVer, p.secVer, p.secPocket)
	}
	if p.unclear {
		return fmt.Sprintf("(new) -> %s, the pocket is unclear (apt shows a site and no suite for its origin), so it counts as a security update", p.newVer)
	}
	if len(p.pockets) > 0 {
		return fmt.Sprintf("%s -> %s from %s", orNone(p.oldVer), p.newVer, strings.Join(p.pockets, ", "))
	}
	return fmt.Sprintf("%s -> %s, but the security version %s from %s is newer than the installed one", orNone(p.oldVer), p.newVer, p.secVer, p.secPocket)
}

type aptSim struct {
	pkgs        []aptPkg
	keptBack    []string // names under the headings of aptKeptHeadings, sorted
	removed     []string // names of the "Remv" and "Purg" lines with a version, sorted
	notUpgraded int
}

// The headings of the lists of packages that apt does not upgrade, with the
// names on the indented lines that follow. apt 2.4 lists all of them under
// "kept back" (a hold, a dependency that cannot be met, phasing); apt 2.8 puts
// the ones that phasing defers under a heading of their own, so the two
// lists together name what the summary counts as "not upgraded"
// (InstallPackages in apt-private/private-install.cc splits HeldBackPackages
// into ShowPhasing and ShowKept; Stats counts them all).
var aptKeptHeadings = map[string]bool{
	"The following packages have been kept back:":               true,
	"The following upgrades have been deferred due to phasing:": true,
}

var (
	aptSummaryRe = regexp.MustCompile(`^(\d+) upgraded, (\d+) newly installed(?:, (\d+) reinstalled)?(?:, (\d+) downgraded)?, (\d+) to remove and (\d+) not upgraded\.$`)
	aptInstRe    = regexp.MustCompile(`^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.+) \[(\S+)\]\)(?: \[[^\[\]]*\])*$`)
	// "Remv <name> [<installed version>]", followed by the lists of packages
	// that the removal leaves broken for a moment (pkgSimulate::ShortBreaks).
	aptRemoveRe = regexp.MustCompile(`^(?:Remv|Purg) (\S+)(?: \[([^\[\]\s]+)\])?(?: \[[^\[\]]*\])*$`)
	aptNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$`)
	aptPocketRe = regexp.MustCompile(`^[a-z][a-z0-9.]*(-infra|-apps)?-security$`)
	aptLinePfx  = []string{
		"Reading package lists", "Building dependency tree", "Reading state information",
		"Calculating upgrade", "Correcting dependencies", "Done",
		"The following ", "Suggested packages:", "Recommended packages:", "Use 'apt autoremove'",
		"NOTE: This is only a simulation!",
		"Conf ",
	}
)

// parseAptSimulation reads the output of "apt-get -s dist-upgrade".
func parseAptSimulation(out string) (aptSim, error) {
	var sim aptSim
	summaries := 0
	var upgraded, installed, reinstalled int
	inKept := false
	seenKept := map[string]bool{}
	seenRemoved := map[string]bool{}
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if inKept && line != "" && line[0] == ' ' {
			for _, name := range strings.Fields(line) {
				if !aptNameRe.MatchString(name) {
					return aptSim{}, fmt.Errorf("line %d: %s is not a package name in the list of kept back packages", i+1, quoted(name))
				}
				if !seenKept[name] {
					seenKept[name] = true
					sim.keptBack = append(sim.keptBack, name)
				}
			}
			continue
		}
		inKept = false
		switch {
		case line == "" || line[0] == ' ':
			continue
		case aptKeptHeadings[line]:
			inKept = true
			continue
		case aptSummaryRe.MatchString(line):
			m := aptSummaryRe.FindStringSubmatch(line)
			upgraded, installed = atoi(m[1]), atoi(m[2])
			reinstalled = atoi(m[3])
			sim.notUpgraded = atoi(m[6])
			summaries++
			continue
		case strings.HasPrefix(line, "Inst "):
			p, err := parseAptInst(line)
			if err != nil {
				return aptSim{}, fmt.Errorf("line %d: %v", i+1, err)
			}
			sim.pkgs = append(sim.pkgs, p)
			continue
		case strings.HasPrefix(line, "Remv ") || strings.HasPrefix(line, "Purg "):
			m := aptRemoveRe.FindStringSubmatch(line)
			if m == nil || !aptNameRe.MatchString(m[1]) {
				return aptSim{}, fmt.Errorf("line %d: cannot read the removal line %s", i+1, quoted(line))
			}
			// without a version there is no installed package to look up
			if m[2] != "" && !seenRemoved[m[1]] {
				seenRemoved[m[1]] = true
				sim.removed = append(sim.removed, m[1])
			}
			continue
		}
		known := false
		for _, pfx := range aptLinePfx {
			if strings.HasPrefix(line, pfx) {
				known = true
				break
			}
		}
		if !known {
			return aptSim{}, fmt.Errorf("line %d is not a line of apt's simulation: %s", i+1, quoted(line))
		}
	}
	if summaries != 1 {
		return aptSim{}, fmt.Errorf("expected one summary line, found %d", summaries)
	}
	if len(sim.keptBack) != sim.notUpgraded {
		return aptSim{}, fmt.Errorf("the summary announces %d package(s) not upgraded, but %d are named under the headings of the kept back and deferred packages", sim.notUpgraded, len(sim.keptBack))
	}
	if want := upgraded + installed + reinstalled; len(sim.pkgs) != want {
		return aptSim{}, fmt.Errorf("the summary announces %d package(s) to install or upgrade, but the output lists %d", want, len(sim.pkgs))
	}
	sort.Slice(sim.pkgs, func(i, j int) bool { return sim.pkgs[i].name < sim.pkgs[j].name })
	sort.Strings(sim.keptBack)
	sort.Strings(sim.removed)
	return sim, nil
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s) // the pattern only lets digits through
	return n
}

// parseAptInst reads one "Inst" line.
func parseAptInst(line string) (aptPkg, error) {
	m := aptInstRe.FindStringSubmatch(line)
	if m == nil || !aptNameRe.MatchString(m[1]) {
		return aptPkg{}, fmt.Errorf("cannot read the Inst line %s", quoted(line))
	}
	p := aptPkg{name: m[1], oldVer: m[2], newVer: m[3], arch: m[5]}
	seen := map[string]bool{}
	for _, origin := range strings.Split(m[4], ", ") {
		pocket := origin[strings.LastIndexByte(origin, '/')+1:]
		pocket = pocket[strings.LastIndexByte(pocket, ':')+1:]
		if aptPocketRe.MatchString(pocket) {
			if !seen[pocket] {
				seen[pocket] = true
				p.pockets = append(p.pockets, pocket)
			}
		} else if p.oldVer == "" && aptShowsNoSuite(origin) {
			p.unclear = true
		}
	}
	sort.Strings(p.pockets)
	p.unclear = p.unclear && len(p.pockets) == 0
	p.security = len(p.pockets) > 0 || p.unclear
	return p, nil
}

// aptShowsNoSuite reports whether an origin of an Inst line has a site, or
// "localhost", in the place of the suite. An origin with a "/" behind the label
// has a version and a suite. Without one, "<label>:<suite>" and "<label>:<site>"
// look alike: a site is "localhost", a name with a dot, or an IPv6 address
// (more than one ":"). A host name of one word is not told from a suite.
func aptShowsNoSuite(origin string) bool {
	rest := origin[strings.LastIndexByte(origin, ':')+1:]
	if strings.Contains(rest, "/") {
		return false
	}
	return rest == "localhost" || strings.Contains(rest, ".") || strings.Count(origin, ":") > 1
}

var (
	aptHeaderRe    = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?):$`)
	aptPolicyKeyRe = regexp.MustCompile(`^  (?:Installed|Candidate|Package pin): \S.*$`)
	// A version row: " *** " (the installed version) or five blanks, the
	// version, the priority, and for a phased version " (phased N%)".
	aptVersionRowRe = regexp.MustCompile(`^( \*\*\* |     )([0-9A-Za-z][0-9A-Za-z.+~:_-]*) (-?\d+)( \(phased ([0-9]|[1-9][0-9])%\))?$`)
	// An origin line: seven blanks, the priority as printf("%4i") prints it,
	// a blank and the description of the index file.
	aptOriginRe = regexp.MustCompile(`^ {7}( *-?\d+) (\S.*)$`)
)

// aptLine is one classified line of "apt-cache policy -- <names>".
type aptLine struct {
	shape  string
	name   string // header: the package name
	ver    string // version row: the version
	pocket string // origin line: the pocket of the suite, "" without one
}

// Shapes of the lines of apt-cache policy, as the policy function in
// apt-private/private-show.cc of apt 2.4.15 and 2.8.4 prints them (the
// output is run with LC_ALL=C, so "phased" is not translated):
//
//	header          "<name>:"                       std::cout << Pkg.FullName(true) << ":"
//	installed       "  Installed: <ver>|(none)"
//	candidate       "  Candidate: <ver>|(none)"
//	table           "  Version table:"
//	row             "     <ver> <prio>"              std::cout << "     " << V.VerStr() << " " << GetPriority(V)
//	row-installed   " *** <ver> <prio>"
//	row-phased      the same with " (phased N%)"   printed when PhasedUpdatePercentage() != 100,
//	                (N is 0..99: values above 100 are ignored by the list parser)
//	row-installed-phased
//	origin-suite    "       %4i <site> <release>/<component> <arch> Packages"  Describe(true) of an index file
//	origin-flat     "       %4i <site> <release> Packages"                     (a flat repository)
//	origin-file     "       %4i /path"                                          (the dpkg status file)
//	blank           ""
//
// An unknown line has shape "".
func classifyAptPolicyLine(line string) aptLine {
	switch {
	case line == "":
		return aptLine{shape: "blank"}
	case aptHeaderRe.MatchString(line):
		return aptLine{shape: "header", name: aptHeaderRe.FindStringSubmatch(line)[1]}
	case strings.HasPrefix(line, "  Installed: ") && aptPolicyKeyRe.MatchString(line):
		return aptLine{shape: "installed"}
	case strings.HasPrefix(line, "  Candidate: ") && aptPolicyKeyRe.MatchString(line):
		return aptLine{shape: "candidate"}
	case aptPolicyKeyRe.MatchString(line):
		return aptLine{shape: "pin"}
	case line == "  Version table:":
		return aptLine{shape: "table"}
	}
	if m := aptVersionRowRe.FindStringSubmatch(line); m != nil {
		shape := "row"
		if m[1] == " *** " {
			shape = "row-installed"
		}
		if m[4] != "" {
			shape += "-phased"
		}
		return aptLine{shape: shape, ver: m[2]}
	}
	if m := aptOriginRe.FindStringSubmatch(line); m != nil {
		prio, _ := strconv.Atoi(strings.TrimSpace(m[1])) // a number too large to read fails the width check below
		if fmt.Sprintf("%4d", prio) != m[1] {
			return aptLine{}
		}
		desc := m[2]
		if strings.HasPrefix(desc, "/") {
			return aptLine{shape: "origin-file"}
		}
		f := strings.Split(desc, " ")
		for _, x := range f {
			if x == "" {
				return aptLine{}
			}
		}
		switch {
		case len(f) == 4 && f[3] == "Packages":
			release, _, ok := strings.Cut(f[1], "/")
			if !ok {
				return aptLine{}
			}
			return aptLine{shape: "origin-suite", pocket: release}
		case len(f) == 3 && f[2] == "Packages":
			return aptLine{shape: "origin-flat", pocket: f[1]}
		}
	}
	return aptLine{}
}

// lookupPolicy asks apt-cache policy for the packages the simulation
// upgrades, keeps back and removes, and marks as security updates those that
// have a newer version in a security pocket than the installed one (see
// securityUpdates). A kept back or removed package with such a version is added
// to the packages as a pending security update. It returns a non-nil outcome (an
// error) when the answer cannot be had or understood.
func lookupPolicy(ctx context.Context, env *Env, sim *aptSim) *Outcome {
	var names []string
	seen := map[string]bool{}
	for _, p := range sim.pkgs {
		if p.oldVer == "" || seen[p.name] {
			continue
		}
		seen[p.name] = true
		names = append(names, p.name)
	}
	for _, name := range sim.keptBack {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for _, name := range sim.removed {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) > aptPolicyMax {
		return errorOutcome("%d packages are to be upgraded or removed or are kept back, more than the %d whose security versions are looked up", len(names), aptPolicyMax)
	}
	newer := map[string]aptNewerSecurity{}
	for len(names) > 0 {
		n := min(aptPolicyBatch, len(names))
		batch := names[:n]
		names = names[n:]
		argv := append(append(append([]string{"apt-cache"}, aptNoCache...), aptPhasing...), "policy", "--")
		argv = append(argv, batch...)
		res, out := run(ctx, env, argv, 60*time.Second)
		if out != nil {
			if out.Status == result.Skipped {
				return errorOutcome(`program "apt-cache" is not installed, but apt-get is: the security versions cannot be looked up`)
			}
			return out
		}
		if res.ExitCode != 0 {
			return unexpectedExit("apt-cache policy", res)
		}
		found, err := parseAptPolicy(string(res.Stdout), batch)
		if err != nil {
			return errorOutcome("apt-cache policy: %v", err)
		}
		for name, f := range found {
			newer[name] = f
		}
	}
	for i := range sim.pkgs {
		p := &sim.pkgs[i]
		if f, ok := newer[p.name]; ok {
			p.secVer, p.secPocket, p.security = f.version, f.pocket, true
		}
	}
	for _, name := range sim.keptBack {
		if f, ok := newer[name]; ok {
			sim.pkgs = append(sim.pkgs, aptPkg{name: name, oldVer: f.installed, kept: true, security: true, secVer: f.version, secPocket: f.pocket})
		}
	}
	// a removed package that also has an Inst line or is kept back is there
	// already, and is judged as such
	listed := map[string]bool{}
	for _, p := range sim.pkgs {
		listed[p.name] = true
	}
	for _, name := range sim.removed {
		if f, ok := newer[name]; ok && !listed[name] {
			sim.pkgs = append(sim.pkgs, aptPkg{name: name, oldVer: f.installed, removed: true, security: true, secVer: f.version, secPocket: f.pocket})
		}
	}
	sort.Slice(sim.pkgs, func(i, j int) bool { return sim.pkgs[i].name < sim.pkgs[j].name })
	return nil
}

// aptKernelRe matches the names, without architecture, of kernel image,
// modules and headers packages (also those of a flavour, such as
// linux-aws-headers-*), and linux-libc-dev, the kernel headers for userspace.
// A new one from a security pocket is always counted.
var aptKernelRe = regexp.MustCompile(`^linux-(?:(?:.*-)?(?:image|modules|headers)(?:-|$)|libc-dev$)`)

// aptRecord is what is read of one package record: the source package with its
// version, and the dependencies as names only, without version constraints and
// architecture qualifiers, with every alternative.
type aptRecord struct {
	source, sourceVer string
	hard              []string // Depends, Pre-Depends and Recommends
	suggests          []string
	provides          []string
}

// excludeNormalDependencies marks as no security update the new packages from
// a security pocket that only normal updates pull in (see "New packages" at
// securityUpdates) and returns their names, sorted. When it cannot tell, it
// marks nothing.
func excludeNormalDependencies(ctx context.Context, env *Env, sim *aptSim) []string {
	pkgs := map[string]aptPkg{} // the packages of the Inst lines
	var names []string          // their names, sorted as sim.pkgs is
	wanted := false             // a package that the rule could leave out
	for _, p := range sim.pkgs {
		if _, seen := pkgs[p.name]; seen || p.kept || p.removed {
			continue
		}
		pkgs[p.name] = p
		names = append(names, p.name)
		base, _, _ := strings.Cut(p.name, ":")
		wanted = wanted || p.oldVer == "" && p.security && !aptKernelRe.MatchString(base)
	}
	if !wanted {
		return nil
	}
	rels, ok := lookupRecords(ctx, env, names, pkgs)
	if !ok {
		return nil
	}
	installed, ok := installedSources(ctx, env)
	if !ok {
		return nil
	}
	// The new security packages that are counted whoever pulls them in: the
	// kernel packages, and those whose source is installed in another version.
	counted := map[string]bool{}
	for _, name := range names {
		if p := pkgs[name]; p.oldVer == "" && p.security {
			base, _, _ := strings.Cut(name, ":")
			counted[name] = aptKernelRe.MatchString(base)
			for _, v := range installed[rels[name].source] {
				counted[name] = counted[name] || v != rels[name].sourceVer
			}
		}
	}

	answers := map[string][]string{} // a name in a dependency -> the packages that answer to it
	for _, name := range names {
		base, _, _ := strings.Cut(name, ":")
		answers[base] = append(answers[base], name)
		for _, v := range rels[name].provides {
			answers[v] = append(answers[v], name)
		}
	}
	// reach follows the dependencies from the roots, over the steps that
	// follow allows, and returns the packages it gets to.
	reach := func(roots []string, deps func(aptRecord) []string, follow func(from, to string) bool) map[string]bool {
		seen := map[string]bool{}
		for queue := roots; len(queue) > 0; queue = queue[1:] {
			from := queue[0]
			for _, dep := range deps(rels[from]) {
				for _, to := range answers[dep] {
					if !seen[to] && follow(from, to) {
						seen[to] = true
						queue = append(queue, to)
					}
				}
			}
		}
		return seen
	}

	var normalRoots []string
	for _, name := range names {
		if p := pkgs[name]; p.oldVer != "" && !p.security {
			normalRoots = append(normalRoots, name)
		}
	}
	normal := reach(normalRoots,
		func(r aptRecord) []string { return r.hard },
		func(from, to string) bool {
			_, a, _ := strings.Cut(from, ":")
			_, b, _ := strings.Cut(to, ":")
			return pkgs[to].oldVer == "" && a == b
		})

	// Everything that no normal update explains is counted or of unknown
	// origin: what it needs is counted too.
	var otherRoots []string
	for _, name := range names {
		p := pkgs[name]
		isNew := p.oldVer == ""
		if !isNew && p.security || isNew && !normal[name] || counted[name] {
			otherRoots = append(otherRoots, name)
		}
	}
	other := reach(otherRoots,
		func(r aptRecord) []string { return append(append([]string{}, r.hard...), r.suggests...) },
		func(string, string) bool { return true })

	var excluded []string
	for i := range sim.pkgs {
		p := &sim.pkgs[i]
		// normal holds new packages only
		if p.security && normal[p.name] && !other[p.name] && !counted[p.name] {
			p.security = false
			excluded = append(excluded, p.name)
		}
	}
	return excluded
}

// lookupRecords asks apt-cache show for the candidate records of the
// packages of the Inst lines. ok is false when the answer cannot be had,
// cannot be read or does not describe exactly those packages.
func lookupRecords(ctx context.Context, env *Env, names []string, pkgs map[string]aptPkg) (map[string]aptRecord, bool) {
	if len(names) > aptPolicyMax {
		return nil, false
	}
	rels := map[string]aptRecord{}
	for len(names) > 0 {
		n := min(aptPolicyBatch, len(names))
		batch := names[:n]
		names = names[n:]
		argv := append(append(append([]string{"apt-cache"}, aptNoCache...), aptPhasing...), "show", "--no-all-versions", "--")
		argv = append(argv, batch...)
		res, out := run(ctx, env, argv, 60*time.Second)
		if out != nil || res.ExitCode != 0 {
			return nil, false
		}
		if !parseAptShow(string(res.Stdout), batch, pkgs, rels) {
			return nil, false
		}
	}
	return rels, true
}

// parseAptShow reads the records that "apt-cache show" printed for the
// packages in want into rels. A record is a block of "Field: value" lines and
// indented continuation lines; a blank line ends it. Each wanted package must
// have exactly one record, with the version and the architecture of its Inst
// line, and there must be no other record.
func parseAptShow(out string, want []string, pkgs map[string]aptPkg, rels map[string]aptRecord) bool {
	byRecord := map[[2]string]string{} // package and architecture of a record -> the name in the simulation
	for _, name := range want {
		base, _, _ := strings.Cut(name, ":")
		byRecord[[2]string{base, pkgs[name].arch}] = name
	}
	fields := map[string]string{}
	last := ""
	described := 0
	record := func() bool {
		if len(fields) == 0 {
			return true
		}
		name, ok := byRecord[[2]string{fields["package"], fields["architecture"]}]
		if !ok || fields["version"] != pkgs[name].newVer {
			return false
		}
		if _, twice := rels[name]; twice {
			return false
		}
		r := aptRecord{source: fields["package"], sourceVer: fields["version"]}
		if value, ok := fields["source"]; ok {
			m := aptSourceRe.FindStringSubmatch(value)
			if m == nil {
				return false
			}
			r.source = m[1]
			if m[2] != "" {
				r.sourceVer = m[2]
			}
		}
		for _, f := range []struct {
			field string
			into  *[]string
		}{
			{"depends", &r.hard}, {"pre-depends", &r.hard}, {"recommends", &r.hard},
			{"suggests", &r.suggests}, {"provides", &r.provides},
		} {
			list, ok := parseAptRelation(fields[f.field])
			if !ok {
				return false
			}
			*f.into = append(*f.into, list...)
		}
		rels[name] = r
		described++
		fields, last = map[string]string{}, ""
		return true
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case line == "":
			if !record() {
				return false
			}
		case line[0] == ' ' || line[0] == '\t':
			if last == "" {
				return false
			}
			fields[last] += " " + strings.TrimSpace(line)
		default:
			key, value, ok := strings.Cut(line, ":")
			if !ok || key == "" || strings.ContainsAny(key, " \t") {
				return false
			}
			last = strings.ToLower(key)
			if _, twice := fields[last]; twice {
				return false
			}
			fields[last] = strings.TrimSpace(value)
		}
	}
	return record() && described == len(want)
}

// aptSourceRe is the value of the "Source" field of a package record: the name,
// and the source version when it is not the package version.
var aptSourceRe = regexp.MustCompile(`^([^\s()]+)(?: \(([^\s()]+)\))?$`)

// installedSourcesArgv asks dpkg for source package, source version and status
// of every package it knows.
var installedSourcesArgv = []string{"dpkg-query", "-W", "-f=${source:Package}" + "\t" + "${source:Version}" + "\t" + "${db:Status-Status}" + "\n"}

// dpkgStatus maps the status words of dpkg to whether files of the package are
// on the host.
var dpkgStatus = map[string]bool{
	"not-installed": false, "config-files": false,
	"half-installed": true, "unpacked": true, "half-configured": true,
	"triggers-awaited": true, "triggers-pending": true, "installed": true,
}

// installedSources returns the source versions of the installed packages by
// source name. ok is false when dpkg-query fails or its answer is cut off,
// cannot be read or names no installed package.
func installedSources(ctx context.Context, env *Env) (map[string][]string, bool) {
	res, out := run(ctx, env, installedSourcesArgv, 60*time.Second)
	if out != nil || res.ExitCode != 0 {
		return nil, false
	}
	lines := strings.Split(string(res.Stdout), "\n")
	// a complete answer ends with a newline
	if lines[len(lines)-1] != "" {
		return nil, false
	}
	sources := map[string][]string{}
	for _, line := range lines[:len(lines)-1] {
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			return nil, false
		}
		present, known := dpkgStatus[f[2]]
		if !known || present && (f[0] == "" || f[1] == "") {
			return nil, false
		}
		if present {
			sources[f[0]] = append(sources[f[0]], f[1])
		}
	}
	return sources, len(sources) > 0
}

// aptDependencyRe is one alternative of a relationship field: a package name,
// an optional architecture qualifier and an optional version constraint.
var aptDependencyRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9+._-]*)(?::[a-z0-9-]+)?(?:\s*\([^()]*\))?$`)

// parseAptRelation reads a relationship field: entries separated by commas,
// alternatives by "|". It returns every name.
func parseAptRelation(value string) ([]string, bool) {
	var names []string
	for _, alt := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '|' }) {
		alt = strings.TrimSpace(alt)
		if alt == "" {
			continue
		}
		m := aptDependencyRe.FindStringSubmatch(alt)
		if m == nil {
			return nil, false
		}
		names = append(names, m[1])
	}
	return names, true
}

// aptNewerSecurity is the newest security version above the installed one.
type aptNewerSecurity struct{ installed, version, pocket string }

// parseAptPolicy reads "apt-cache policy -- <names>" for exactly the packages
// in want. Per package the output is
//
//	<name>:
//	  Installed: <version>
//	  Candidate: <version>
//	  Version table:
//	 *** <version> <priority>          (the installed version)
//	        <priority> <url> <suite>/<component> <arch> Packages
//	        100 /var/lib/dpkg/status
//	     <version> <priority>          (any other version, " (phased N%)" appended for a phased one)
//	        ...
//
// with the versions newest first (apt keeps them sorted by Debian version
// order). The versions above the installed row are newer than the installed
// one; the first of them that one of its origin lines puts into a security
// pocket is reported. The package header is the name apt prints: no
// architecture for the native one, "name:arch" for others, which is how the
// simulation names them. Every line must be one of the shapes of
// classifyAptPolicyLine, every wanted package must be present exactly once and
// have exactly one installed row.
func parseAptPolicy(out string, want []string) (map[string]aptNewerSecurity, error) {
	wanted := map[string]bool{}
	for _, w := range want {
		wanted[w] = true
	}
	found := map[string]aptNewerSecurity{}
	described := map[string]bool{}
	var cur string
	var above, haveRow bool // above: no installed row seen yet in this package
	var rowAbove bool       // the last version row lies above the installed one
	var rowVer, instVer string
	installedRows := 0
	finish := func() error {
		if cur != "" && installedRows != 1 {
			return fmt.Errorf("package %s has %d installed version rows, want 1", cur, installedRows)
		}
		// the installed row comes after the newer ones, so it is entered now
		if f, ok := found[cur]; ok {
			f.installed = instVer
			found[cur] = f
		}
		return nil
	}
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		l := classifyAptPolicyLine(line)
		switch l.shape {
		case "blank":
		case "header":
			if err := finish(); err != nil {
				return nil, err
			}
			cur = l.name
			if !wanted[cur] {
				return nil, fmt.Errorf("line %d: a package that was not asked for: %s", i+1, quoted(cur))
			}
			if described[cur] {
				return nil, fmt.Errorf("package %s is described twice", cur)
			}
			described[cur] = true
			above, haveRow, rowAbove, rowVer, instVer, installedRows = true, false, false, "", "", 0
		case "":
			return nil, fmt.Errorf("line %d is not a line of apt-cache policy: %s", i+1, quoted(line))
		case "installed", "candidate", "pin", "table":
			if cur == "" {
				return nil, fmt.Errorf("line %d is not part of a package: %s", i+1, quoted(line))
			}
		case "row", "row-phased", "row-installed", "row-installed-phased":
			if cur == "" {
				return nil, fmt.Errorf("line %d is not part of a package: %s", i+1, quoted(line))
			}
			haveRow = true
			if strings.HasPrefix(l.shape, "row-installed") {
				installedRows++
				above = false
				rowAbove, rowVer, instVer = false, l.ver, l.ver
			} else {
				rowAbove, rowVer = above, l.ver
			}
		default: // an origin line
			if cur == "" {
				return nil, fmt.Errorf("line %d is not part of a package: %s", i+1, quoted(line))
			}
			if !haveRow {
				return nil, fmt.Errorf("line %d: an origin line before any version", i+1)
			}
			if !rowAbove || l.pocket == "" {
				continue // a version at or below the installed one; the dpkg status file
			}
			if _, done := found[cur]; !done && aptPocketRe.MatchString(l.pocket) {
				found[cur] = aptNewerSecurity{version: rowVer, pocket: l.pocket}
			}
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	for _, w := range want {
		if !described[w] {
			return nil, fmt.Errorf("package %s is not described", w)
		}
	}
	return found, nil
}
