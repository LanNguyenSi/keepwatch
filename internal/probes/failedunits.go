package probes

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// failedUnits fails for every unit of the system manager that is in the active
// state "failed": a certbot.service that stopped renewing, a timer that cannot
// start its job, a mount that did not come up. service_active asks about two
// units by name; nothing else would notice any other unit that failed.
//
// It takes no parameters and runs one query of the system manager:
//
//	systemctl --system list-units --all --state=failed --no-pager --output=json
//
// The JSON listing exists on systemd 249 (Ubuntu 22.04) and 255 (Ubuntu 24.04)
// and is one array in one line, so a cut anywhere makes it unreadable instead of
// shorter. The query only lists: no command of this kind starts, stops,
// restarts, reloads or resets a unit, and it never asks the managers of users
// (systemctl --user).
//
// Units of every type count (service, socket, mount, timer and the others),
// also a failed unit whose unit file is gone, and a unit that an existing check
// asks about by name is listed here as well. The subject of an item is the
// complete unit name as systemd writes it, a backslash escape such as \x2d
// included, neither shortened nor decoded. A unit that systemd is about to
// restart is "activating" and is not failed.
//
// This parser is the one place that says whether the host has no failed unit,
// and it says so only for a listing it fully understood: exit status 0, the
// output ends in the line end that systemctl writes after the array, the array
// is read to its closing bracket with nothing behind it, every item is an object
// with the four keys unit, load, active and sub, a valid unit name, a plain load
// and sub state and the active state "failed", and no unit is listed twice.
// Further keys are ignored. The parser of encoding/json takes the last of two
// equal keys of an item and matches key names without regard to case; this
// parser does not check for either. An empty list with a text on stderr is
// no answer either. Everything else is error: a timeout, a signal, truncated
// output, an exit status other than 0 (also "System has not been booted with
// systemd", exit status 1) and output that is not understood. systemctl that is
// not installed is skipped. A listing with units is a fail whatever stderr holds.
//
// At most 99 units are listed and a marker says how many are not shown; the set
// of all of them goes to the comparison with the previous run (limitEvidence).
type failedUnits struct{}

func (failedUnits) Name() string       { return "failed_units" }
func (failedUnits) Programs() []string { return []string{"systemctl"} }

func (failedUnits) Prepare(params map[string]any) (Probe, error) {
	p := newParams(params)
	if err := p.err(); err != nil {
		return nil, err
	}
	return failedUnitsProbe{}, nil
}

type failedUnitsProbe struct{}

// failedUnitsArgv is the one command of the kind.
var failedUnitsArgv = []string{"systemctl", "--system", "list-units", "--all", "--state=failed", "--no-pager", "--output=json"}

var (
	// unitNamePattern is a unit name as systemd validates it: ASCII letters,
	// digits and ":-_.\@" (the backslash starts an escape such as \x2d), ending
	// in one of the unit types, and at most maxUnitName characters. A name may
	// start with "-" (the escaped path of a mount, or a unit that was named so).
	unitNamePattern = regexp.MustCompile(`^[A-Za-z0-9:_.\\@-]+\.(?:service|socket|target|device|mount|automount|swap|timer|path|slice|scope)$`)
	// unitStatePattern is a load or sub state: lower case words joined by "-".
	unitStatePattern = regexp.MustCompile(`^[a-z]{1,32}(?:-[a-z]{1,32}){0,3}$`)
)

// failedUnitsMaxOutput is the output limit of the one query. A listing item is
// about 150 bytes, so 16 MiB holds far more than the 10,000 units that the count
// is exact for; the default of 1 MiB would turn a host with several thousand
// failed units into an error.
const failedUnitsMaxOutput = 16 << 20

// maxUnitName is the longest unit name systemd accepts.
const maxUnitName = 255

// listedUnit is one item of the listing. A pointer says that systemctl did write
// the key.
type listedUnit struct {
	Unit   *string `json:"unit"`
	Load   *string `json:"load"`
	Active *string `json:"active"`
	Sub    *string `json:"sub"`
}

func (failedUnitsProbe) Run(ctx context.Context, env *Env) Outcome {
	res, out := runWith(ctx, env, failedUnitsArgv, execx.Opts{MaxOutput: failedUnitsMaxOutput}, false)
	if out != nil {
		return *out
	}
	if res.ExitCode != 0 {
		return *unexpectedExit("systemctl", res)
	}
	ev, err := parseFailedUnits(res.Stdout)
	if err != nil {
		return *errorOutcome("systemctl list-units: output not understood: %s", err)
	}
	if len(ev) == 0 {
		if strings.TrimSpace(string(res.Stderr)) != "" {
			return *errorOutcome("systemctl list-units listed no unit and wrote to stderr, so the answer is not complete: %s", quoted(firstLine(res.Stderr)))
		}
		return Outcome{Status: result.Pass, Summary: "no systemd unit is failed"}
	}
	shown, hidden, set := limitEvidence(ev)
	return Outcome{
		Status:   result.Fail,
		Summary:  fmt.Sprintf("%d systemd unit(s) are failed: %s", len(ev), subjectList(shown, 5)) + moreNote(hidden),
		Evidence: shown,
		Set:      set,
	}
}

// parseFailedUnits reads the listing and returns one evidence item per unit. It
// returns an error for anything it does not fully understand; the message names
// the problem and holds no text of the host.
func parseFailedUnits(b []byte) ([]result.Evidence, error) {
	// systemctl ends the array with a line end, so a listing without one was cut
	// or is not the one that was asked for. "null" is valid JSON and decodes to an
	// empty list without an error: the listing has to be an array.
	if len(b) == 0 || b[0] != '[' || b[len(b)-1] != '\n' {
		return nil, fmt.Errorf("not one array with a line end behind it (%d bytes)", len(b))
	}
	// Unmarshal reads one value and refuses anything behind it.
	var list []listedUnit
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("not a list of units (%d bytes)", len(b))
	}
	ev := make([]result.Evidence, 0, len(list))
	seen := make(map[string]bool, len(list))
	for i, u := range list {
		if u.Unit == nil || u.Load == nil || u.Active == nil || u.Sub == nil {
			return nil, fmt.Errorf("item %d lacks a key", i+1)
		}
		switch {
		case len(*u.Unit) > maxUnitName || !unitNamePattern.MatchString(*u.Unit):
			return nil, fmt.Errorf("item %d has a name that is no unit name (%d bytes)", i+1, len(*u.Unit))
		case *u.Active != "failed":
			return nil, fmt.Errorf("item %d is not in the state failed", i+1)
		case !unitStatePattern.MatchString(*u.Load) || !unitStatePattern.MatchString(*u.Sub):
			return nil, fmt.Errorf("item %d has a load or sub state that is not understood", i+1)
		case seen[*u.Unit]:
			return nil, fmt.Errorf("item %d lists a unit twice", i+1)
		}
		seen[*u.Unit] = true
		ev = append(ev, result.Evidence{Subject: *u.Unit, Detail: fmt.Sprintf("state: failed (load: %s, sub: %s)", *u.Load, *u.Sub)})
	}
	return ev, nil
}
