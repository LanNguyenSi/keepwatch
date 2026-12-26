package watch

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/alert"
	"github.com/LanNguyenSi/keepwatch/internal/audit"
	"github.com/LanNguyenSi/keepwatch/internal/event"
	"github.com/LanNguyenSi/keepwatch/internal/incident"
	"github.com/LanNguyenSi/keepwatch/internal/notify"
	"github.com/LanNguyenSi/keepwatch/internal/result"
	"github.com/LanNguyenSi/keepwatch/internal/rules"
)

// maxTries bounds the retry bookkeeping; expired entries go first.
const maxTries = 4096

// tryState is the pacing of notification attempts of one fingerprint.
type tryState struct {
	failures  int
	notBefore time.Time
}

// alreadyClean formats the incident's own fields, which were cleaned when
// the incident was built; nothing is transformed a second time.
func alreadyClean(s string) string { return s }

// onResult is the worker's OnResult. It may run on the worker's goroutine or
// on the caller of Enqueue (which holds d.mu), so it only queues the result.
func (d *Daemon) onResult(r alert.Result) {
	d.resMu.RLock()
	defer d.resMu.RUnlock()
	if !d.resClosed {
		select {
		case d.results <- r:
			return
		default:
		}
	}
	d.lost.Add(1)
}

func (d *Daemon) closeResults() {
	d.resMu.Lock()
	d.resClosed = true
	close(d.results)
	d.resMu.Unlock()
}

// resultLoop audits every outcome of the worker until the queue is closed.
func (d *Daemon) resultLoop(done chan<- struct{}) {
	defer close(done)
	for r := range d.results {
		d.mu.Lock()
		// The failure is recorded before the lock is released, so the drain at
		// shutdown, which waits for this result under the lock, cannot go on
		// without seeing it.
		if err := d.handleResult(r); err != nil {
			d.fail(err)
		}
		d.mu.Unlock()
	}
}

func (d *Daemon) handleResult(r alert.Result) error {
	fp, id := r.Job.Fingerprint, r.Job.IncidentID
	switch r.Status {
	case alert.Sent:
		d.release(fp)
		delete(d.tries, fp)
		d.noticeSent(fp)
		if err := d.record(audit.NotifySent, id, fp, "notification sent"); err != nil {
			return err
		}
		if id != "" {
			return d.markNotified(id, r.Job.ReopenCount, r.At)
		}
	case alert.Failed:
		d.release(fp)
		st := d.tries[fp]
		st.failures++
		st.notBefore = r.At.Add(d.retryGap(st.failures, r.RetryAfter))
		d.setTry(fp, st)
		return d.record(audit.NotifyFailed, id, fp, fmt.Sprintf("notification failed (%s): %s", r.Class, d.safe(r.Detail)))
	case alert.Dropped:
		if r.Reason == alert.DropShutdown {
			d.release(fp)
		}
		return d.noise("notify_dropped:"+string(r.Reason), audit.NotifyDropped, "notification dropped: "+string(r.Reason))
	}
	return nil
}

// release gives back an in-flight job of fp.
func (d *Daemon) release(fp string) {
	if d.inflight[fp] > 0 {
		d.inflight[fp]--
		d.inflightTotal--
		if d.inflight[fp] == 0 {
			delete(d.inflight, fp)
		}
	}
}

// gap is the least wait before the next attempt after the given number of
// failures: gapBase, doubled per failure, up to gapLimit.
func (d *Daemon) gap(failures int) time.Duration {
	base := d.gapBase()
	limit := d.gapLimit()
	g := base
	for i := 1; i < failures && g < limit; i++ {
		g *= 2
	}
	return min(g, limit)
}

// gapBase is the retry base shared by gap and gapLimit: a quarter of
// PerIncidentInterval, never below the longest Retry-After the ntfy client
// waits for.
func (d *Daemon) gapBase() time.Duration {
	return max(d.opt.PerIncidentInterval/4, notify.MaxRetryAfter)
}

// gapLimit is the upper bound of gap: max(PerIncidentInterval, gapBase).
func (d *Daemon) gapLimit() time.Duration {
	return max(d.opt.PerIncidentInterval, d.gapBase())
}

// retryGap is the wait before the next attempt after a failed send: gap,
// raised to the Retry-After the server asked for (Result.RetryAfter, 0 when
// it asked for nothing usable) but never past gapLimit, so a hostile or
// buggy server cannot silence alerts indefinitely.
func (d *Daemon) retryGap(failures int, retryAfter time.Duration) time.Duration {
	return max(d.gap(failures), min(retryAfter, d.gapLimit()))
}

// due reports whether another attempt for fp is allowed now.
func (d *Daemon) due(fp string) bool {
	st, ok := d.tries[fp]
	return d.inflight[fp] == 0 && (!ok || !d.now().Before(st.notBefore))
}

func (d *Daemon) enqueue(j alert.Job) alert.DropReason {
	reason := d.deps.Worker.Enqueue(j)
	if reason == alert.NotDropped {
		d.inflight[j.Fingerprint]++
		d.inflightTotal++
	}
	return reason
}

// maxHeld is how long an incident that is not login_anomaly may be held back
// by the global limit: an older one is marked as notified without a message.
const maxHeld = time.Hour

// heldState is an incident the global limit holds back.
type heldState struct {
	// since is when the limit first held this generation back. An accepted
	// send ends the entry, so after one that then failed the time starts over
	// when the limit holds the incident back again.
	since  time.Time
	reopen int  // the generation
	login  bool // which window it waits for
}

// isLogin tells which window of the global limit in uses: login_anomaly has
// its own, so the other rules cannot use it up.
func isLogin(in incident.Incident) bool { return in.RuleID == rules.IDLoginAnomaly }

// slotFree reports whether the window of login_anomaly (login) or of all
// other rules has room: it counts the incident notifications the worker
// accepted in the last minute. The worker gives the slot of its global limit
// back when a send fails, so its limit does not bound attempts against a
// notifier that keeps failing; this count does. Daemon notices are not
// counted: they are sent again on every pass until one was sent, and would
// otherwise use up the limit of the incidents. Only handOn adds to the two
// lists, after this dropped the expired entries and found fewer than
// GlobalPerMinute, so neither list ever holds more than GlobalPerMinute
// entries.
func (d *Daemon) slotFree(login bool) bool {
	list := d.window(login)
	cut := d.now().Add(-time.Minute)
	kept := (*list)[:0]
	for _, t := range *list {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	*list = kept
	return len(kept) < d.opt.GlobalPerMinute
}

// window is the list of accepted attempts that slotFree counts.
func (d *Daemon) window(login bool) *[]time.Time {
	if login {
		return &d.loginAttempts
	}
	return &d.attempts
}

// heldBack returns the entry of this generation of in, if the global limit
// holds it back.
func (d *Daemon) heldBack(in incident.Incident) (heldState, bool) {
	h, ok := d.held[string(in.Fingerprint)]
	return h, ok && h.reopen == in.ReopenCount
}

// backlog reports whether an incident waits for a slot of the window.
func (d *Daemon) backlog(login bool) bool {
	for _, h := range d.held {
		if h.login == login {
			return true
		}
	}
	return false
}

// hold remembers that the global limit holds in back, and reports whether it
// did not know that yet. A pacing left from a failed attempt does not delay
// the send past the free slot; the count of failures stays.
func (d *Daemon) hold(in incident.Incident) bool {
	fp := string(in.Fingerprint)
	if st, ok := d.tries[fp]; ok {
		st.notBefore = time.Time{}
		d.tries[fp] = st
	}
	if _, ok := d.heldBack(in); ok {
		return false
	}
	d.held[fp] = heldState{since: d.now(), reopen: in.ReopenCount, login: isLogin(in)}
	return true
}

// noticeWaiting reports whether a daemon notice waits to be sent. Notices go
// first: while one waits, no incident notification is handed to the worker,
// so incidents cannot take the place in the queue it needs.
func (d *Daemon) noticeWaiting() bool {
	for fp := range d.notices {
		if d.inflight[fp] == 0 {
			return true
		}
	}
	return false
}

func (d *Daemon) markNotified(id string, reopenCount int, at time.Time) error {
	_, err := d.deps.Incidents.MarkNotified(id, reopenCount, at)
	if err == nil || errors.Is(err, incident.ErrUnknownIncident) || errors.Is(err, incident.ErrInvalidSignal) ||
		errors.Is(err, incident.ErrStaleMark) {
		return nil
	}
	return fmt.Errorf("watch: incident store: %w", err)
}

// notifyIncident hands the notification of in to the worker and reports
// whether the worker accepted it. A refused signal (no stored incident) is
// sent under the per-fingerprint limit but never marked. Without a notifier,
// and when the limit per incident drops the send, the incident counts as
// notified: the limit already decided there will be no message for it now.
// The global limit only holds the send back: the incident stays unnotified
// and the housekeeping retry sends it when its window has a free slot. While
// others of the same window wait, a signal does not take a free slot ahead of
// them. The exception is a refused login_anomaly: it cannot wait, and its
// source is known from then on, so it would be lost, while the login incidents
// it passes are never given up. While a daemon notice waits, nothing is handed
// on and the incident stays unnotified too. The job carries the incident's reopen count, so a
// late result marks only the generation it was built for.
func (d *Daemon) notifyIncident(in incident.Incident, refused bool) (bool, error) {
	return d.handOn(in, refused, false)
}

// handOn is notifyIncident. turn is set for the housekeeping retry, which
// takes the waiting incidents in their order and so does not queue behind
// them.
func (d *Daemon) handOn(in incident.Incident, refused, turn bool) (bool, error) {
	now := d.now()
	fp := string(in.Fingerprint)
	if d.deps.Worker == nil {
		if refused {
			return false, nil
		}
		return false, d.markNotified(in.ID, in.ReopenCount, now)
	}
	if d.noticeWaiting() {
		return false, nil
	}
	id := in.ID
	if refused {
		id = ""
	}
	login := isLogin(in)
	if !d.slotFree(login) || (!turn && !(refused && login) && d.backlog(login)) {
		// Audited once per generation, not on every retry of it. A refused
		// signal is not stored, so there is nothing to hold.
		if !refused && !d.hold(in) {
			return false, nil
		}
		return false, d.noise("notify_dropped:"+string(alert.DropGlobal), audit.NotifyDropped, "notification held back: "+string(alert.DropGlobal))
	}
	st := d.tries[fp]
	st.notBefore = now.Add(d.gap(st.failures))
	d.setTry(fp, st)
	switch d.enqueue(alert.Job{IncidentID: id, Fingerprint: fp, ReopenCount: in.ReopenCount, Msg: alert.BuildMessage(in, alreadyClean)}) {
	case alert.NotDropped:
		list := d.window(login)
		*list = append(*list, now)
		// The wait is over, also if the send fails later: see heldState.since.
		delete(d.held, fp)
		return true, nil
	case alert.DropGlobal:
		// The worker's own limit (which audits the drop): the incident stays
		// unnotified and its pacing entry goes.
		if !refused {
			delete(d.tries, fp)
		}
	case alert.DropIncident:
		if !refused {
			// The limit decided there is no message now: the incident counts as
			// notified and its pacing entry goes.
			delete(d.tries, fp)
			return false, d.markNotified(in.ID, in.ReopenCount, now)
		}
	}
	return false, nil
}

// setTry stores the pacing of fp. At maxTries entries it first drops the
// expired ones that are not in flight, and then the one with the oldest
// notBefore, so the map never grows past the bound.
func (d *Daemon) setTry(fp string, st tryState) {
	if _, ok := d.tries[fp]; !ok && len(d.tries) >= maxTries {
		now := d.now()
		oldest, oldestAt := "", time.Time{}
		for k, t := range d.tries {
			if now.After(t.notBefore) && d.inflight[k] == 0 {
				delete(d.tries, k)
			} else if oldest == "" || t.notBefore.Before(oldestAt) {
				oldest, oldestAt = k, t.notBefore
			}
		}
		if len(d.tries) >= maxTries {
			delete(d.tries, oldest)
		}
	}
	d.tries[fp] = st
}

// notice is the text of a daemon notice that has not been sent yet. It is
// cleaned when it is stored.
type notice struct {
	title, body string
	// again is set when the event happened once more while the notice was in
	// flight: the next send is still due after this one succeeded.
	again bool
}

// noticeSent ends a notice whose send succeeded, unless the event came again
// meanwhile.
func (d *Daemon) noticeSent(fp string) {
	n, ok := d.notices[fp]
	switch {
	case !ok:
	case n.again:
		n.again = false
		d.notices[fp] = n
	default:
		delete(d.notices, fp)
	}
}

// maxNotices bounds the pending daemon notices; their keys are a small fixed
// set (an audit recovery, the fill and the full audit log, a full spool, a
// login baseline reset), so
// the bound is never reached in practice.
const maxNotices = 8

// noticeFingerprint is the fingerprint of the daemon notice of key.
func noticeFingerprint(key string) string {
	return string(event.FingerprintOf("daemon", key))
}

// alertEvent notifies a security-relevant event of the daemon itself (not an
// incident), at high priority. The notice stays pending until it was sent:
// every housekeeping pass sends it again while it is not in flight, so a
// failed send, the global limit and a full queue do not lose it. Only the
// worker's per-incident limit ends it unsent: the same notice went out within
// that interval.
func (d *Daemon) alertEvent(key, title, body string) {
	if d.deps.Worker == nil {
		return
	}
	fp := noticeFingerprint(key)
	if _, ok := d.notices[fp]; !ok && len(d.notices) >= maxNotices {
		return
	}
	n := notice{title: d.safe(title), body: d.safe(body), again: d.inflight[fp] > 0}
	d.notices[fp] = n
	if !n.again {
		d.sendNotice(fp)
	}
}

// sendNotice hands the pending notice of fp to the worker and reports whether
// the worker accepted it.
func (d *Daemon) sendNotice(fp string) bool {
	n := d.notices[fp]
	reason := d.enqueue(alert.Job{Fingerprint: fp, Msg: notify.Message{
		Title: n.title, Body: n.body,
		Priority: notify.PriorityOf(result.High), Tags: []string{"keepwatch", string(result.High)},
	}})
	if reason == alert.DropIncident {
		delete(d.notices, fp)
	}
	return reason == alert.NotDropped
}

// reconcileNotifications sends the daemon notices that are not in flight,
// and then retries the incidents that want a notification and have none
// recorded: a send that failed or was held back, a notice that went first, or
// a crash before the enqueue. They are taken login_anomaly first, then the
// longest waiting first: since the global limit first held it back, else
// since it was first seen (so also after an accepted send that failed, until
// the limit holds it again). Failed attempts are paced by gap. An incident the
// global limit has held back for longer than maxHeld is given up, unless it
// is login_anomaly: it is marked as notified without a message, and one
// record per pass says how many. That time starts over after an accepted send
// that failed.
func (d *Daemon) reconcileNotifications() error {
	for fp := range d.notices {
		if d.inflight[fp] == 0 {
			d.sendNotice(fp)
		}
	}
	var waiting []incident.Incident
	still := map[string]bool{}
	for _, in := range d.deps.Incidents.List() {
		if in.State != incident.StateOpen || !in.Notify || !in.NotifiedAt.IsZero() {
			continue
		}
		still[string(in.Fingerprint)] = true
		if d.due(string(in.Fingerprint)) {
			waiting = append(waiting, in)
		}
	}
	// An incident that was acked, closed or evicted waits no longer.
	for fp := range d.held {
		if !still[fp] {
			delete(d.held, fp)
		}
	}
	since := func(in incident.Incident) time.Time {
		if h, ok := d.heldBack(in); ok {
			return h.since
		}
		return in.FirstSeen
	}
	slices.SortStableFunc(waiting, func(a, b incident.Incident) int {
		if isLogin(a) != isLogin(b) {
			if isLogin(a) {
				return -1
			}
			return 1
		}
		return since(a).Compare(since(b))
	})
	given := 0
	for _, in := range waiting {
		h, held := d.heldBack(in)
		switch {
		case held && !h.login && d.now().Sub(h.since) > maxHeld:
			fp := string(in.Fingerprint)
			delete(d.held, fp)
			delete(d.tries, fp)
			if err := d.markNotified(in.ID, in.ReopenCount, d.now()); err != nil {
				return err
			}
			given++
		case held && !d.slotFree(h.login):
			// Still no turn: nothing to record about it on this pass.
		default:
			if err := d.takeOver(in); err != nil {
				return err
			}
		}
	}
	if given > 0 {
		return d.record(audit.NotifyDropped, "", "", fmt.Sprintf("%d incident(s) held back by %s for more than %s marked as notified without a message", given, alert.DropGlobal, maxHeld))
	}
	return nil
}

// takeOver notifies an incident from the housekeeping pass. An incident the
// log does not mention (its record was lost in a crash, a replayed line gave
// no signal, or its record was over the budget) is mentioned with its
// notification, through admit.
func (d *Daemon) takeOver(in incident.Incident) error {
	send := func() (bool, error) { return d.handOn(in, false, true) }
	if d.logged[in.ID] {
		_, err := send()
		return err
	}
	return d.admit(sigRecord{rule: in.RuleID, kind: audit.IncidentUpdate, in: in,
		summary: fmt.Sprintf("found without a recorded notification: [%s] %s: %s", in.Severity, in.Title, in.Summary)}, send)
}
