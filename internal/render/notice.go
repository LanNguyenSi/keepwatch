package render

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/LanNguyenSi/keepwatch/internal/diff"
	"github.com/LanNguyenSi/keepwatch/internal/redact"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// Notice is a notification: a title, a Markdown body and what decides its
// priority. It is built from the same cleaned view as the report, so every
// string went through the redactor, and untrusted text appears in the body
// only inside code spans. The one text that is not in the view is the names of
// the failing subjects after the line of a check that turns to fail; they come
// from the results and pass the same redaction, escaping and cut (see
// failingNames).
//
// Markdown in a notification. ntfy renders a message as Markdown only when
// the sender says so (the Markdown header); the web app does it with
// remark-parse 9, which follows CommonMark and has neither the GFM table nor
// the autolink extension and no raw HTML (HTML in the source is not
// rendered), the Android app with a CommonMark library. The argument of the
// output-safety section of this package therefore holds for ntfy as well:
// untrusted text is in a code span whose fence is longer than any backtick run
// in it, and a code span interprets nothing. What keepwatch writes outside
// a code span is its own: bold words, list markers, digits and a few fixed
// phrases. A table is never used (ntfy does not render it). The title is not
// Markdown at all.
type Notice struct {
	Title string
	// Body is Markdown, at most MaxNoticeBytes bytes.
	Body string
	// Severity is the highest severity among what the notice is about; empty
	// when it is about no check. The caller maps it to a priority.
	Severity result.Severity
	// Tags are fixed words, never derived from untrusted text.
	Tags []string
}

// MaxNoticeBytes is the longest body a notice has. ntfy accepts 4096 bytes by
// default; the margin is for the line that says how much was left out.
const MaxNoticeBytes = 3600

const (
	// maxNoticeRunes cuts every string that comes from the host or the
	// configuration in a notice, so that one long subject (the report allows
	// 2000 characters, 6000 bytes of CJK) cannot use up the body.
	maxNoticeRunes    = 200
	maxTitleHostRunes = 60
	maxSubjectsListed = 3
	maxStillListed    = 10
)

// DeliveryNote describes a notification that could not be delivered earlier.
type DeliveryNote struct {
	At       time.Time
	Failures int
	// Kind is "check" or "weekly".
	Kind   string
	Reason string
}

// BuildNotice builds the notification of a `check --notify` run, and says
// whether there is one: yes for a baseline run (one notice, with the open
// findings), yes when at least one change is an alert, and yes when an
// earlier notification could not be delivered. A run whose only changes are
// not alerts (a fix, an item that is gone) sends nothing.
//
// The decision is made from the comparison itself, never from the exit code
// of the run (which says that something fails now, not that something
// changed). A check in error contributes its change of status and nothing per
// evidence item, except what the comparison reports for new warn items (see
// package diff). The line of a check that turns to fail (a new_failure, or a
// check_added whose status is fail) names up to three of its failing subjects
// and counts the rest; no other change line names a subject but subject_new.
func BuildNotice(in Input, prev *DeliveryNote, red *redact.Redactor) (Notice, bool) {
	if !in.State.Used {
		return Notice{}, false
	}
	v := cutView(buildView(in, red))
	c := func(s string) string { return cutRunes(red.Clean(s), maxNoticeRunes) }
	switch {
	case in.State.Baseline:
		return baselineNotice(v, in.Results, prev, false, c), true
	case prev != nil && prev.Kind == "baseline":
		// The first notification was never delivered: send the open
		// findings now, in the form of a first report.
		return baselineNotice(v, in.Results, prev, true, c), true
	}
	var alerts, others []noticeChange
	for i, ch := range v.Changes {
		// The view has one change for each change of the comparison, in the
		// same order.
		nc := noticeChange{viewChange: ch, names: failingNames(in.Diff.Changes[i], in.Results, c)}
		if ch.Alert {
			alerts = append(alerts, nc)
		} else {
			others = append(others, nc)
		}
	}
	if len(alerts) == 0 && prev == nil {
		return Notice{}, false
	}
	return changeNotice(v, alerts, others, prev, c), true
}

// noticeChange is a change of the view and the names that follow its line.
type noticeChange struct {
	viewChange
	// names is the text after the line of the change, empty for most.
	names string
}

// failingNames returns what follows the line of a change in which a check
// turns to fail: ": " and the first three failing subjects that the report
// lists, each in a code span, then " and N more". It returns "" for every
// other change, and for a check without a failing subject among its listed
// ones (no evidence, or every listed subject excepted).
//
// A subject is named and counted once, as the comparison of two runs does. N
// is the number of all failing subjects of the check, minus the named ones.
// The results of a check whose list was cut hold the complete count in Set
// (Total counts the distinct subjects, the excepted ones among the listed
// included); what is not listed counts as failing, an exception covers listed
// subjects only. The marker of a cut list is not a subject. Results that share
// a check id give one list.
//
// Every name is a raw subject of a result, so it passes c, which redacts and
// escapes the complete text and only then cuts it. The cut must come last: a
// secret that a cut splits no longer matches its pattern.
func failingNames(ch diff.Change, results []result.Result, c func(string) string) string {
	if (ch.Kind != diff.NewFailure && ch.Kind != diff.CheckAdded) || ch.To != result.Fail {
		return ""
	}
	var names []string
	failing := 0
	seen := map[string]bool{}
	for _, r := range results {
		if r.CheckID != ch.CheckID {
			continue
		}
		listed := map[string]bool{}
		for _, e := range r.Listed() {
			listed[e.Subject] = true
			if e.Excepted || seen[e.Subject] {
				continue
			}
			seen[e.Subject] = true
			failing++
			if len(names) < maxSubjectsListed {
				names = append(names, c(e.Subject))
			}
		}
		if r.Set != nil && r.Set.Total > len(listed) {
			failing += r.Set.Total - len(listed)
		}
	}
	if len(names) == 0 {
		return ""
	}
	out := ": " + mdCodes(names)
	if failing > len(names) {
		out += fmt.Sprintf(" and %d more", failing-len(names))
	}
	return out
}

// cutRunes cuts s to n runes (not bytes: a character is never split) and
// marks the cut with "...".
func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "..."
}

// cutView cuts the strings of a view that a notice shows. The report itself
// keeps its longer limit.
func cutView(v view) view {
	c := func(s string) string { return cutRunes(s, maxNoticeRunes) }
	v.Host, v.State.Reason = c(v.Host), c(v.State.Reason)
	changes := make([]viewChange, len(v.Changes))
	for i, ch := range v.Changes {
		ch.Kind, ch.CheckID, ch.CheckKind, ch.Severity = c(ch.Kind), c(ch.CheckID), c(ch.CheckKind), c(ch.Severity)
		ch.From, ch.To, ch.Subject = c(ch.From), c(ch.To), c(ch.Subject)
		ch.FromSeverity, ch.ToSeverity = c(ch.FromSeverity), c(ch.ToSeverity)
		changes[i] = ch
	}
	v.Changes = changes
	refs := make([]viewRef, len(v.StillFailing))
	for i, r := range v.StillFailing {
		r.CheckID = c(r.CheckID)
		refs[i] = r
	}
	v.StillFailing = refs
	return v
}

// bodyBuilder collects lines up to a budget and counts the ones left out.
type bodyBuilder struct {
	lines   []string
	size    int
	dropped int
}

// add appends a line, or counts it as dropped when the budget is used up.
func (b *bodyBuilder) add(line string) {
	if b.size+len(line)+1 > MaxNoticeBytes-120 {
		b.dropped++
		return
	}
	b.lines = append(b.lines, line)
	b.size += len(line) + 1
}

// blank adds an empty line.
func (b *bodyBuilder) blank() { b.add("") }

func (b *bodyBuilder) String() string {
	lines := b.lines
	if b.dropped > 0 {
		lines = append(lines, "", fmt.Sprintf("%d more %s not shown.", b.dropped, plural(b.dropped, "line", "lines")))
	}
	return strings.Join(lines, "\n") + "\n"
}

// shortHost cuts an already cleaned host name for a title.
func shortHost(h string) string {
	if utf8.RuneCountInString(h) > maxTitleHostRunes {
		return string([]rune(h)[:maxTitleHostRunes]) + "..."
	}
	return h
}

// changeLine is one change as a list item.
func changeLine(c viewChange) string {
	line := fmt.Sprintf("- %s (%s): %s", mdCode(c.CheckID), mdCode(c.Severity), mdCode(changeText(c)))
	if c.Subject != "" {
		line += ": " + mdCode(c.Subject)
	}
	return line
}

func deliveryLine(p *DeliveryNote, c func(string) string) string {
	what := "the notification of an earlier run"
	switch p.Kind {
	case "weekly":
		what = "the weekly report"
	case "baseline":
		what = "the first notification (the open findings)"
	}
	reason := c(p.Reason)
	if reason == "" {
		reason = "no reason recorded"
	}
	return fmt.Sprintf("**Last delivery failed:** %s could not be delivered at %s (%d %s in a row): %s.",
		what, mdCode(p.At.UTC().Format(timeLayout)), p.Failures, plural(p.Failures, "run", "runs"), mdCode(reason))
}

func changeNotice(v view, alerts, others []noticeChange, prev *DeliveryNote, c func(string) string) Notice {
	var b bodyBuilder
	head := fmt.Sprintf("**%d %s**", len(alerts), plural(len(alerts), "alert", "alerts"))
	if v.State.PreviousRunAt != "" {
		head += " since the previous run at " + mdCode(v.State.PreviousRunAt)
	}
	b.add(head + ".")
	if prev != nil {
		b.blank()
		b.add(deliveryLine(prev, c))
		if prev.Kind == "check" {
			b.add("")
			b.add("The changes below are everything since the last report that was delivered.")
		}
	}
	var sev result.Severity
	if len(alerts) > 0 {
		b.blank()
		b.add("**Alerts**")
		b.blank()
		// Highest severity first: when the body is too small for all of
		// them, it is the low ones that are left out.
		sort.SliceStable(alerts, func(i, j int) bool {
			return rankOf(result.Severity(alerts[i].Severity)) > rankOf(result.Severity(alerts[j].Severity))
		})
		for _, ch := range alerts {
			b.add(changeLine(ch.viewChange) + ch.names)
			if rankOf(result.Severity(ch.Severity)) > rankOf(sev) {
				sev = result.Severity(ch.Severity)
			}
		}
	}
	if len(others) > 0 {
		b.blank()
		b.add("**Other changes**")
		b.blank()
		for _, ch := range others {
			b.add(changeLine(ch.viewChange) + ch.names)
		}
	}
	if len(v.StillFailing) > 0 {
		b.blank()
		ids := refIDs(v.StillFailing)
		more := ""
		if len(ids) > maxStillListed {
			more = fmt.Sprintf(" and %d more", len(ids)-maxStillListed)
			ids = ids[:maxStillListed]
		}
		b.add(fmt.Sprintf("Still failing (%d): %s%s.", len(v.StillFailing), mdCodes(ids), more))
	}
	title := fmt.Sprintf("keepwatch %s: %d %s", shortHost(v.Host), len(alerts), plural(len(alerts), "alert", "alerts"))
	tags := []string{"keepwatch"}
	switch {
	case len(alerts) == 0:
		title = fmt.Sprintf("keepwatch %s: earlier notification was not delivered", shortHost(v.Host))
		tags = append(tags, "warning")
	case rankOf(sev) >= rankOf(result.High):
		tags = append(tags, "rotating_light")
	default:
		tags = append(tags, "warning")
	}
	return Notice{Title: title, Body: b.String(), Severity: sev, Tags: tags}
}

func baselineNotice(v view, results []result.Result, prev *DeliveryNote, resend bool, c func(string) string) Notice {
	var b bodyBuilder
	if resend {
		b.add("**First report:** the notification of the first run could not be delivered, so these are the open findings now.")
	} else {
		b.add("**First run:** there is no previous run to compare with, so no changes are reported. " + mdCode(v.State.Reason))
	}
	b.blank()
	b.add(mdCode(countsLine(v.Counts)))
	if prev != nil {
		b.blank()
		b.add(deliveryLine(prev, c))
	}
	var sev result.Severity
	open := 0
	for _, r := range results {
		if r.Status != result.Fail && r.Status != result.Warn && r.Status != result.Error {
			continue
		}
		if open == 0 {
			b.blank()
			b.add("**Open findings**")
			b.blank()
		}
		open++
		b.add(findingLine(r, c))
		if r.Status != result.Warn && rankOf(r.Severity) > rankOf(sev) {
			sev = r.Severity
		}
	}
	if open == 0 {
		b.blank()
		b.add("No open findings.")
	}
	tags := []string{"keepwatch", "information_source"}
	if rankOf(sev) >= rankOf(result.High) {
		tags = []string{"keepwatch", "rotating_light"}
	}
	first := "first run"
	if resend {
		first = "first report"
	}
	return Notice{
		Title:    fmt.Sprintf("keepwatch %s: %s, %d open %s", shortHost(v.Host), first, open, plural(open, "finding", "findings")),
		Body:     b.String(),
		Severity: sev,
		Tags:     tags,
	}
}

// findingLine is an open finding as a list item. A check in error lists no
// evidence: the evidence of an error is a partial picture and one finding must
// not become a message per item. The marker of a cut list is not an item.
func findingLine(r result.Result, c func(string) string) string {
	line := fmt.Sprintf("- %s %s (%s)", statusLabel(string(r.Status)), mdCode(c(r.CheckID)), mdCode(c(string(r.Severity))))
	if r.Status == result.Error {
		return line
	}
	var subjects []string
	n := 0
	for _, e := range r.Listed() {
		if e.Excepted {
			continue
		}
		n++
		if len(subjects) < maxSubjectsListed {
			subjects = append(subjects, c(e.Subject))
		}
	}
	if len(subjects) > 0 {
		line += ": " + mdCodes(subjects)
		if n > len(subjects) {
			line += fmt.Sprintf(" and %d more", n-len(subjects))
		}
	}
	return line
}

func rankOf(s result.Severity) int {
	for i, v := range result.Severities {
		if v == s {
			return i
		}
	}
	return -1
}
