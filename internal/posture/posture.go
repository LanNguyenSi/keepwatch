// Package posture turns the state file of the timer runs into Signals.
//
// The daemon polls the state file. The first usable state it sees is the
// baseline and says nothing. A later state with another RunAt is compared with
// the one before it, and every alert-worthy change becomes one Signal (for
// pending security updates one per check, see signalsOf). The
// Signals are flagged Notify=false: `check --notify` is the one path that
// notifies about posture, the daemon only records the deviation as an incident.
//
// The baseline lives in memory. A change made while the daemon is down is not
// seen by it (the first poll after the start is a new baseline);
// `check --notify` still reports it.
package posture

import (
	"fmt"
	"strings"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/diff"
	"github.com/LanNguyenSi/keepwatch/internal/event"
	"github.com/LanNguyenSi/keepwatch/internal/result"
	"github.com/LanNguyenSi/keepwatch/internal/state"
)

// RuleID is the rule id of every posture Signal.
const RuleID = "posture"

// Source polls a state file for new runs. It is not safe for concurrent use.
type Source struct {
	load func() (state.LoadResult, error)
	min  result.Severity
	prev *state.State
}

// New returns a Source that reads the state through store, read-only. Only
// changes whose severity is at least min become Signals; an empty min lets
// every alert through.
func New(store *state.Store, min result.Severity) *Source {
	return &Source{load: store.Load, min: min}
}

// Poll loads the state and returns the Signals of the changes since the last
// run it saw. A load that races with a save is tried once more. A missing
// state file is not an error and yields nothing. A state directory that
// cannot be trusted, or a file that cannot be used (unreadable, foreign
// schema version), is returned as an error; the baseline is kept, so the
// next good load is compared with it.
func (s *Source) Poll(now time.Time) ([]event.Signal, error) {
	lr, err := s.load()
	if err == nil && transient(lr.Problem) {
		// A timer run replaced the file while it was being opened. The new
		// file is complete, so one more try reads it.
		lr, err = s.load()
	}
	if err != nil {
		return nil, fmt.Errorf("posture: %w", err)
	}
	if lr.Missing {
		return nil, nil
	}
	if lr.Problem != "" || lr.State == nil {
		return nil, fmt.Errorf("posture: state not usable: %s", lr.Problem)
	}
	cur := lr.State
	prev := s.prev
	if prev != nil && prev.RunAt.Equal(cur.RunAt) {
		return nil, nil
	}
	s.prev = cur
	if prev == nil {
		return nil, nil
	}
	return signalsOf(diff.Compute(prev, cur).Alerts(s.min), prev, cur, now), nil
}

// transient reports whether a load problem is the race with a concurrent save.
func transient(problem string) bool {
	return strings.Contains(problem, "while it was being opened")
}

// maxPendingNames is how many package names the summary of a pending-updates
// Signal lists.
const maxPendingNames = 10

// signalsOf turns the alert-worthy changes of one poll into Signals, one per
// change, in the order of the changes, with one exception: the changes of a
// security_updates check that say packages are pending (see pendingChange) are
// one Signal per check, standing where the first of those changes stands, so
// every other Signal keeps its place. The caller has applied the minimum
// severity already, so only changes that pass it are grouped.
func signalsOf(changes []diff.Change, prev, cur *state.State, now time.Time) []event.Signal {
	pending := map[string][]diff.Change{} // the pending changes of each check
	for _, ch := range changes {
		if pendingChange(ch) {
			pending[ch.CheckID] = append(pending[ch.CheckID], ch)
		}
	}
	var out []event.Signal
	for _, ch := range changes {
		if !pendingChange(ch) {
			out = append(out, signalOf(ch, prev, cur, now))
			continue
		}
		if group := pending[ch.CheckID]; group != nil {
			out = append(out, pendingSignal(group, cur, now))
			delete(pending, ch.CheckID)
		}
	}
	return out
}

// pendingChange reports whether ch says that a security_updates check has
// failing packages: it turned to fail (new_failure), is new and failing
// (check_added), has new packages (subject_new, hidden_new) or a list too long
// to compare that changed (set_changed). A check that was in error and now
// fails is a new_failure too. A change to error, a severity_change and a
// check_added that is not failing are not: they are about the check, not about
// which packages are pending.
func pendingChange(ch diff.Change) bool {
	if ch.CheckKind != diff.SecurityUpdatesKind || ch.To != result.Fail {
		return false
	}
	switch ch.Kind {
	case diff.NewFailure, diff.CheckAdded, diff.SubjectNew, diff.HiddenNew, diff.SetChanged:
		return true
	}
	return false
}

// pendingSignal is the Signal of a security_updates check whose poll brought
// pending packages; changes are all its pending changes of that poll, in the
// order diff reports them. The action is one, install the updates, so the
// incident is one per check: the fingerprint holds the rule and the check id
// and nothing of the packages, and a later poll with other packages (also
// another kind of change) updates the incident's count, last seen, title and
// summary. The subject is the check id. The severity is that of the first
// change: every change of a check carries the check's severity in the current
// run.
//
// The summary says what this poll brought, not what is pending in all:
//
//   - new_failure or check_added (the check fails and did not before): every
//     failing package of the current run is new. They are the listed items an
//     exception does not cover, plus the items a cut list does not list (the
//     check's total minus the listed items; the state holds no key twice). The
//     state marks listed items only as excepted, so an excepted item that a
//     cut list hides cannot be told apart and is counted. diff reports no item
//     change next to these two.
//   - subject_new and hidden_new: each subject_new is one new package, named by
//     its display subject (cleaned already, never cleaned again, and no name is
//     made from a raw key), in the order of the changes; hidden_new adds the
//     number of new packages that no list names, without a name.
//   - set_changed: the list is too long to compare, so how many are new is not
//     known; the summary gives the totals before and after and names none.
//     diff reports it only for a pair of runs it cannot compare item by item,
//     where it reports no subject_new or hidden_new, so it never comes
//     together with them; if it did, the totals would win.
//
// At most maxPendingNames names are listed, then "and N more".
func pendingSignal(changes []diff.Change, cur *state.State, now time.Time) event.Signal {
	first := changes[0]
	var names []string
	count := 0
	var setChanged *diff.Change
	whole := false
	for i, ch := range changes {
		switch ch.Kind {
		case diff.NewFailure, diff.CheckAdded:
			whole = true
		case diff.SubjectNew:
			count++
			names = append(names, ch.Subject)
		case diff.HiddenNew:
			count += ch.HiddenNew
		case diff.SetChanged:
			setChanged = &changes[i]
		}
	}
	if whole {
		names, count = nil, 0
		if c := cur.Find(first.CheckID); c != nil {
			for _, it := range c.Items {
				if it.Excepted {
					continue
				}
				count++
				names = append(names, it.Subject)
			}
			if hidden := c.SetTotal() - len(c.Items); hidden > 0 {
				count += hidden
			}
		}
	}
	var summary string
	switch {
	case setChanged != nil:
		summary = fmt.Sprintf("%s: pending packages changed: %d before, %d now", first.CheckID, setChanged.OldTotal, setChanged.NewTotal)
	default:
		noun := "packages"
		if count == 1 {
			noun = "package"
		}
		summary = fmt.Sprintf("%s: %d new %s pending", first.CheckID, count, noun)
		if len(names) > maxPendingNames {
			names = names[:maxPendingNames]
		}
		if len(names) > 0 {
			summary += ": " + strings.Join(names, ", ")
			if count > len(names) {
				summary += fmt.Sprintf(" and %d more", count-len(names))
			}
		}
	}
	return event.Signal{
		RuleID:      RuleID,
		Fingerprint: event.FingerprintOf(RuleID, first.CheckID, "pending_updates"),
		Severity:    first.Severity,
		Time:        now,
		Notify:      false,
		Subject:     first.CheckID,
		Summary:     summary,
	}
}

func signalOf(ch diff.Change, prev, cur *state.State, now time.Time) event.Signal {
	subject := ch.CheckID
	summary := fmt.Sprintf("%s: %s", ch.CheckID, ch.Kind)
	if ch.Subject != "" {
		subject = ch.CheckID + " " + ch.Subject
		summary += " " + ch.Subject
	}
	return event.Signal{
		RuleID:      RuleID,
		Fingerprint: event.FingerprintOf(RuleID, ch.CheckID, string(ch.Kind), rawKey(ch, prev, cur)),
		Severity:    ch.Severity,
		Time:        now,
		Notify:      false,
		Subject:     subject,
		Summary:     summary,
	}
}

// rawKey returns the raw subject key of an item change, read from the state
// item the display subject belongs to. diff.Change carries only the display
// subject, which is cleaned and may be the same text for two items, and diff
// may have taken it from either run. The key is used only when exactly one raw
// key shows that text across the current and the previous run of the check.
// Otherwise (a change of a whole check, or a display subject that is not
// unique) the display subject stands in for it, so items that look alike share
// one fingerprint rather than getting another item's key.
func rawKey(ch diff.Change, prev, cur *state.State) string {
	if ch.Subject == "" {
		return ""
	}
	var found string
	n := 0
	for _, st := range []*state.State{cur, prev} {
		c := st.Find(ch.CheckID)
		if c == nil {
			continue
		}
		for _, it := range c.Items {
			if it.Subject != ch.Subject {
				continue
			}
			if n == 0 || it.Key != found {
				found = it.Key
				n++
			}
		}
	}
	if n == 1 {
		return "key:" + found
	}
	return "subject:" + ch.Subject
}
