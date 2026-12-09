package probes

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/result"
)

const (
	defaultAgeWarnHours = 26
	defaultAgeFailHours = 50
	maxAgeHours         = 24 * 3650
	maxAgeGlobs         = 50
	// maxAgeMatches bounds the entries of one glob that are looked at.
	maxAgeMatches = 20000
)

// fileAge checks how old the newest file is that matches each of a list of
// patterns. It is meant for backups: a job that stopped writing its dump leaves
// the old files in place and nothing else notices.
//
// Parameters:
//
//	globs       (list of absolute filepath.Glob patterns, default none)  one
//	            entry per set of files, for example
//	            /home/deploy/backups/app-*.dump
//	warn_hours  (integer 0 to 87600, default 26)  age of the newest file from
//	            which the status is warn
//	fail_hours  (integer 0 to 87600, default 50)  age of the newest file from
//	            which the status is fail; must not be lower than warn_hours
//
// List semantics: "globs" under checks.<id>.params REPLACES the default (an
// empty list). Lists from conf.d drop-ins are already appended to the main
// file's list when the config is loaded. A pattern may appear only once.
//
// The catalog enables every check, and a host without backups has nothing to
// say, so with no glob configured the check is skipped. Once a glob is
// configured the check never passes on silence. Per glob, the newest regular
// file decides (the pattern is expanded, every match is looked at with lstat:
// symbolic links, directories and other node types are ignored, and a file that
// vanishes in between is ignored). Its age is now minus its modification time;
// from fail_hours on it is a fail, from warn_hours on a warn, otherwise a pass.
// The subject of an item is the pattern, the detail names the newest file and
// its age.
//
// These are errors for that glob, never a pass: the directory the pattern
// starts in (everything before the first path element with a wildcard, or the
// parent directory of a pattern without a wildcard) does not exist or cannot be
// listed; no regular file matches; a match has a modification time in the
// future (it would hide every older file); more than 20000 entries match. The
// status of the check is the worst of its globs (error, fail, warn, pass); with
// an error the failing globs found are kept in the evidence, as for
// cert_expiry. Passing globs carry no evidence; the summary names the one whose
// newest file is the oldest.
type fileAge struct{}

func (fileAge) Name() string       { return "file_age" }
func (fileAge) Programs() []string { return nil }

func (fileAge) Prepare(params map[string]any) (Probe, error) {
	p := newParams(params)
	globPat := func(s string) error {
		if !strings.HasPrefix(s, "/") || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) || len(s) > 4096 {
			return fmt.Errorf("%q is not an absolute pattern", s)
		}
		if strings.HasSuffix(s, "/") {
			return fmt.Errorf("%q ends in a slash, it must name files", s)
		}
		if _, err := filepath.Match(s, ""); err != nil {
			return fmt.Errorf("%q is not a valid pattern: %v", s, err)
		}
		return nil
	}
	globs := p.strList("globs", false, false, nil, globPat)
	warn := p.integer("warn_hours", defaultAgeWarnHours, 0, maxAgeHours)
	fail := p.integer("fail_hours", defaultAgeFailHours, 0, maxAgeHours)
	if err := p.err(); err != nil {
		return nil, err
	}
	if warn > fail {
		return nil, fmt.Errorf("warn_hours (%d) must not be higher than fail_hours (%d)", warn, fail)
	}
	if len(globs) > maxAgeGlobs {
		return nil, fmt.Errorf("globs: %d patterns, at most %d are allowed", len(globs), maxAgeGlobs)
	}
	for i, g := range globs {
		if slices.Index(globs, g) != i {
			return nil, fmt.Errorf("globs: %q is listed twice", g)
		}
	}
	return ageProbe{globs: globs, warn: time.Duration(warn) * time.Hour, fail: time.Duration(fail) * time.Hour}, nil
}

type ageProbe struct {
	globs      []string
	warn, fail time.Duration
}

// staticDir returns the directory a pattern starts in: the part before the
// first path element that holds a wildcard, or the parent of a pattern
// without one.
func staticDir(pattern string) string {
	i := strings.IndexAny(pattern, `*?[\`)
	if i < 0 {
		return path.Dir(pattern)
	}
	return path.Dir(pattern[:i])
}

// newestFile finds the newest regular file that matches pattern. The error is
// the reason the pattern cannot be judged. errNoCapability is returned as it
// is: it is a bug, not a finding.
func newestFile(env *Env, pattern string, now time.Time) (string, time.Time, error) {
	dir := staticDir(pattern)
	if err := env.checkDir(dir); err != nil {
		switch {
		case errors.Is(err, errNoCapability):
			return "", time.Time{}, err
		case errors.Is(err, fs.ErrNotExist):
			return "", time.Time{}, fmt.Errorf("directory %s does not exist", dir)
		}
		return "", time.Time{}, fmt.Errorf("directory %s cannot be listed: %v", dir, err)
	}
	matches, err := env.glob(pattern)
	if err != nil {
		if errors.Is(err, errNoCapability) {
			return "", time.Time{}, err
		}
		return "", time.Time{}, fmt.Errorf("the pattern cannot be expanded: %v", err)
	}
	if len(matches) > maxAgeMatches {
		return "", time.Time{}, fmt.Errorf("%d entries match, more than the %d that are examined", len(matches), maxAgeMatches)
	}
	var newest string
	var newestTime time.Time
	for _, m := range matches {
		mt, err := env.modTime(m)
		switch {
		case err == nil:
		case errors.Is(err, errNoCapability):
			return "", time.Time{}, err
		case errors.Is(err, ErrUnsafe), errors.Is(err, fs.ErrNotExist):
			continue // a link, a directory or another node type; or gone since the glob
		default:
			return "", time.Time{}, fmt.Errorf("%s: %v", m, err)
		}
		// A file that is being written while the check runs is newer than the
		// clock reading taken at the start. Only a time that is also ahead of a
		// reading taken after the lstat is a clock problem.
		if mt.After(now) && mt.After(env.now()) {
			return "", time.Time{}, fmt.Errorf("%s has a modification time in the future (%s)", m, mt.UTC().Format("2006-01-02 15:04 UTC"))
		}
		if newest == "" || mt.After(newestTime) {
			newest, newestTime = m, mt
		}
	}
	if newest == "" {
		return "", time.Time{}, errors.New("no regular file matches")
	}
	return newest, newestTime, nil
}

func (a ageProbe) Run(ctx context.Context, env *Env) Outcome {
	if len(a.globs) == 0 {
		return Outcome{Status: result.Skipped, Summary: "no glob configured, check skipped"}
	}
	now := env.now()
	var fails, warns []result.Evidence
	var causes []string
	judged := 0
	var oldest time.Duration
	oldestGlob := ""
	for _, g := range a.globs {
		if err := ctx.Err(); err != nil {
			return *errorOutcome("stopped after %d of %d pattern(s): %v", judged, len(a.globs), err)
		}
		file, mt, err := newestFile(env, g, now)
		if err != nil {
			if errors.Is(err, errNoCapability) {
				return *errorOutcome("%v", err)
			}
			causes = append(causes, fmt.Sprintf("%s: %v", g, err))
			continue
		}
		judged++
		// a file written after the start of the run is zero seconds old
		age := max(now.Sub(mt), 0)
		if oldestGlob == "" || age > oldest {
			oldest, oldestGlob = age, g
		}
		if age < a.warn {
			continue
		}
		ev := result.Evidence{
			Subject: g,
			Detail:  fmt.Sprintf("newest file %s, modified %s, %s old", file, mt.UTC().Format("2006-01-02 15:04 UTC"), ageText(age)),
		}
		if age >= a.fail {
			fails = append(fails, ev)
		} else {
			warns = append(warns, ev)
		}
	}
	if len(causes) > 0 {
		if len(causes) > maxPartialSubjects {
			causes = append(causes[:maxPartialSubjects], fmt.Sprintf("and %d more problems", len(causes)-maxPartialSubjects))
		}
		shown, _, set := limitEvidence(fails)
		o := partialError(causes, fails)
		o.Evidence, o.Set = shown, set
		return o
	}
	switch {
	case len(fails) > 0:
		shown, hidden, set := limitEvidence(fails)
		s := fmt.Sprintf("%d pattern(s) have no file newer than %s: %s", len(fails), ageHoursText(a.fail), subjectList(shown, 5))
		if len(warns) > 0 {
			s += fmt.Sprintf("; %d more older than %s", len(warns), ageHoursText(a.warn))
		}
		shownWarns, _, warnSet := limitEvidence(warns)
		return Outcome{Status: result.Fail, Summary: s + moreNote(hidden), Evidence: shown, Set: set, Warnings: shownWarns, WarningsSet: warnSet}
	case len(warns) > 0:
		shown, hidden, set := limitEvidence(warns)
		return Outcome{
			Status:   result.Warn,
			Summary:  fmt.Sprintf("%d pattern(s) have no file newer than %s: %s", len(warns), ageHoursText(a.warn), subjectList(shown, 5)) + moreNote(hidden),
			Evidence: shown,
			Set:      set,
		}
	}
	return Outcome{Status: result.Pass, Summary: fmt.Sprintf("the newest file of %d pattern(s) is younger than %s; the oldest: %s, %s old", judged, ageHoursText(a.warn), oldestGlob, ageText(oldest))}
}

func ageHoursText(d time.Duration) string { return fmt.Sprintf("%d hour(s)", int(d/time.Hour)) }

// ageText renders an age as hours and minutes.
func ageText(d time.Duration) string {
	return fmt.Sprintf("%dh%02dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
}
