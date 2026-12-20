package watch

import (
	"fmt"
	"slices"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/audit"
	"github.com/LanNguyenSi/keepwatch/internal/event"
	"github.com/LanNguyenSi/keepwatch/internal/incident"
	"github.com/LanNguyenSi/keepwatch/internal/posture"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// PostureSource is what the housekeeping pass polls for posture signals;
// posture.Source implements it. A nil Deps.Posture switches posture off; the
// wiring passes a nil interface, not a nil *posture.Source.
type PostureSource interface {
	Poll(now time.Time) (posture.Result, error)
}

// PostureMinSeverity is the least severity of a posture change that becomes
// a signal (the min argument of posture.New): alert-worthy changes of any
// severity, as check --notify alerts on them.
const PostureMinSeverity = result.Info

// postureQueueMax bounds the posture signals waiting for a later pass: as
// many as the incident store can hold.
const postureQueueMax = incident.MaxIncidents

// posturePerPass is how many posture signals one housekeeping pass handles:
// the rule's budget shared by the most passes that can touch one budget
// window. A window starts at its first record and lasts NoiseInterval, so
// with pass latency it can see NoiseInterval/HousekeepingInterval + 1
// passes: AuditBudget/(NoiseInterval/HousekeepingInterval + 1), integer
// division on interval counts (no overflow), at least 1 and at most
// AuditBudget; 3 at the defaults. So a backlog of signals that each write
// one record is written, not counted.
func (d *Daemon) posturePerPass() int {
	passes := int64(1)
	if hk := d.opt.HousekeepingInterval; hk > 0 {
		passes = int64(d.opt.NoiseInterval/hk) + 1
	}
	n := int(int64(d.opt.AuditBudget) / passes)
	return min(max(n, 1), max(d.opt.AuditBudget, 1))
}

// posturePass polls the posture source, closes the incidents a new run shows
// as fixed, drops the queued signals that run shows as gone and handles at
// most posturePerPass queued signals (see Posture in the package comment). A
// poll error is audited through the noise path and the queue is still worked
// on.
func (d *Daemon) posturePass() error {
	src := d.deps.Posture
	if src == nil {
		return nil
	}
	res, err := src.Poll(d.now())
	if err != nil {
		if err := d.noise("posture_poll", audit.InputError, "cannot read the posture state: "+d.safe(err.Error())); err != nil {
			return err
		}
	}
	if res.Run != nil {
		if err := d.dropFixedQueued(res.Run); err != nil {
			return err
		}
		if err := d.closeFixed(res.Run); err != nil {
			return err
		}
	}
	sigs := res.Signals
	// The most severe signals of a poll go first, so a cut drops the least
	// severe ones.
	sigs = slices.Clone(sigs)
	slices.SortStableFunc(sigs, func(a, b event.Signal) int {
		return slices.Index(result.Severities, b.Severity) - slices.Index(result.Severities, a.Severity)
	})
	room := postureQueueMax - len(d.postureQueue)
	if over := len(sigs) - room; over > 0 {
		sigs = sigs[:room]
		if err := d.noiseN("posture_overflow", over, audit.InputError, "a posture signal was dropped because the posture queue was full"); err != nil {
			return err
		}
	}
	d.postureQueue = append(d.postureQueue, sigs...)
	n := min(d.posturePerPass(), len(d.postureQueue))
	batch := d.postureQueue[:n]
	d.postureQueue = append([]event.Signal(nil), d.postureQueue[n:]...)
	owner := map[event.Fingerprint]string{}
	for _, in := range d.deps.Incidents.List() {
		owner[in.Fingerprint] = in.RuleID
	}
	for _, sig := range batch {
		// The daemon does not rely on the source for the rule id and
		// Notify, and refuses a fingerprint that belongs to an incident of
		// another rule, whose Notify it would otherwise inherit.
		if rule, ok := owner[sig.Fingerprint]; ok && rule != posture.RuleID {
			if err := d.noise("signal_invalid", audit.InputError, "a posture signal named an incident of another rule and was refused"); err != nil {
				return err
			}
			continue
		}
		sig.RuleID, sig.Notify = posture.RuleID, false
		if err := d.handleSignal(sig); err != nil {
			return err
		}
	}
	return nil
}

// dropFixedQueued drops the queued signals whose problem run shows as gone:
// they come from an earlier run, and handling them after run would open or
// reopen an incident for a problem that is fixed. The drops are counted
// through the noise path (posture_fixed). The signals of run itself are not
// queued yet when this runs.
func (d *Daemon) dropFixedQueued(run *posture.Run) error {
	kept := d.postureQueue[:0]
	dropped := 0
	for _, sig := range d.postureQueue {
		if _, gone := run.Gone(sig.Scope); gone {
			dropped++
			continue
		}
		kept = append(kept, sig)
	}
	clear(d.postureQueue[len(kept):])
	d.postureQueue = kept
	if dropped == 0 {
		return nil
	}
	return d.noiseN("posture_fixed", dropped, audit.InputError, "a queued posture signal was dropped because a later run shows its problem is gone")
}

// closeFixed closes the open and acked posture incidents whose problem run
// shows as gone, in one store write, and audits each close through admit
// with its reason (incident_close; a close over the budget is counted with
// the rule's records). There is no notification. An incident without a
// scope (stored before scopes were) is left to the idle close and to closing
// by hand.
func (d *Daemon) closeFixed(run *posture.Run) error {
	var ids []string
	why := map[string]string{}
	for _, in := range d.deps.Incidents.List() {
		if in.RuleID != posture.RuleID || in.State == incident.StateClosed {
			continue
		}
		if reason, gone := run.Gone(in.Scope); gone {
			ids = append(ids, in.ID)
			why[in.ID] = reason
		}
	}
	if len(ids) == 0 {
		return nil
	}
	closed, err := d.deps.Incidents.CloseFixed(posture.RuleID, ids)
	if err != nil {
		return fmt.Errorf("watch: incident store: %w", err)
	}
	for _, in := range closed {
		if err := d.admit(sigRecord{rule: posture.RuleID, kind: audit.IncidentClose, in: in, summary: "closed automatically: " + why[in.ID]}, nil); err != nil {
			return err
		}
	}
	return nil
}

// countQueuedAtStop counts the posture signals still queued when the daemon
// stops through the noise path; the queue lives in memory and is not
// drained.
func (d *Daemon) countQueuedAtStop() error {
	n := len(d.postureQueue)
	if n == 0 {
		return nil
	}
	d.postureQueue = nil
	if err := d.noiseN("posture_overflow", n, audit.InputError, "a posture signal was still queued when the daemon stopped and was not handled"); err != nil {
		return err
	}
	return d.flushNoise(true)
}
