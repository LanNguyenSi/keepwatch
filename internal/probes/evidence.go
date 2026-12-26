package probes

import (
	"fmt"
	"slices"
	"sort"

	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// maxEvidence bounds the evidence items of one outcome. Some of what a probe
// lists is shaped by local users (listening sockets, lines of a key file), and
// an outcome with a million items would blow up memory, the state file and
// the notification. The limit includes the marker item described at
// limitEvidence.
const maxEvidence = 100

// limitEvidence sorts items by subject and, when there are more than
// maxEvidence, keeps the first maxEvidence-1 (but see keep) and appends one marker item that
// says how many are not shown. It returns the items, the number hidden and the
// complete set of the list (nil when nothing was cut).
//
// keep names subjects that must stay listed, for a finding that the report has
// to name and an exception has to be able to match however long the list is.
// A kept item that would be hidden takes the place of the last other item that
// would be shown; the items stay sorted and the marker stays last. keep is for
// a few fixed subjects of the probe itself, far fewer than maxEvidence, never
// for text of the host.
//
// The marker is an item on purpose. An exception removes a failing check only
// when every evidence item is covered; a list that silently dropped the tail
// would let an exception for the visible items hide the rest. The marker's
// subject changes with the count, so no exception matches it by accident, and
// the check stays failed.
//
// The set is computed over all items before the cut. Without it the items that
// were left out are gone, and two runs of a capped check could not be compared
// (see the diff package). The caller puts it into the Outcome next to the list
// it belongs to (Outcome.Set for Evidence, Outcome.WarningsSet for Warnings).
// Every probe that can list more than maxEvidence items must go through this
// function; nothing else may cut a list.
func limitEvidence(items []result.Evidence, keep ...string) ([]result.Evidence, int, *result.EvidenceSet) {
	sort.SliceStable(items, func(i, j int) bool { return items[i].Subject < items[j].Subject })
	if len(items) <= maxEvidence {
		return items, 0, nil
	}
	hidden := len(items) - (maxEvidence - 1)
	set := result.NewEvidenceSet(items)
	others := maxEvidence - 1 // places left for items that are not kept
	for _, e := range items {
		if slices.Contains(keep, e.Subject) {
			others--
		}
	}
	out := make([]result.Evidence, 0, maxEvidence)
	for _, e := range items {
		switch {
		case slices.Contains(keep, e.Subject):
			out = append(out, e)
		case others > 0:
			out = append(out, e)
			others--
		}
	}
	out = append(out, result.Evidence{
		Subject: fmt.Sprintf("(%d more not shown)", hidden),
		Detail:  fmt.Sprintf("%d further items are not listed, the limit is %d items", hidden, maxEvidence),
	})
	return out, hidden, set
}

// moreNote renders the "and M more" part of a summary, or "" when nothing is
// hidden.
func moreNote(hidden int) string {
	if hidden == 0 {
		return ""
	}
	return fmt.Sprintf("; showing %d, and %d more", maxEvidence-1, hidden)
}
