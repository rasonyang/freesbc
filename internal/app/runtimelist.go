package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
)

// The lists of the running process: calls, registrations and bans.

const (
	// routePage is the most entries a paged route gives at once.
	routePage = 1000
	// pageOverlap is how far a later page reaches back into the one before,
	// more than the 10 bindings of one AoR that can share a key.
	pageOverlap = 20
	// maxListRequests is several times what the largest table takes. It ends
	// the paging of a table that changes faster than it is read.
	maxListRequests = 1000
)

var errListMoved = errors.New("the list changed faster than it could be read; a smaller --limit reads less of it")

// ListResult is the result of a runtime list. Total is the size of the table
// as the process last gave it, and Truncated says that the limit cut the list.
type ListResult[T any] struct {
	Total     int  `json:"total"`
	Returned  int  `json:"returned"`
	Truncated bool `json:"truncated"`
	Items     []T  `json:"items"`
}

// CallItem is one confirmed call. A target is where the process sends that
// side's RTP now, empty while it sends nothing there.
type CallItem struct {
	CallID           string `json:"call_id"`
	From             string `json:"from"`
	To               string `json:"to"`
	Started          string `json:"started"`
	DurationSeconds  int    `json:"duration_seconds"`
	RTPPublicTarget  string `json:"rtp_public_target"`
	RTPPublicPort    int    `json:"rtp_public_port"`
	RTPPrivateTarget string `json:"rtp_private_target"`
	RTPPrivatePort   int    `json:"rtp_private_port"`
}

// RegistrationItem is one live client binding.
type RegistrationItem struct {
	AOR              string `json:"aor"`
	User             string `json:"user"`
	Transport        string `json:"transport"`
	Source           string `json:"source"`
	Client           string `json:"client,omitempty"`
	ExpiresInSeconds int    `json:"expires_in_seconds"`
}

// BanItem is one live shield ban.
type BanItem struct {
	Source           string `json:"source"`
	Kind             string `json:"kind"`
	Reason           string `json:"reason"`
	Since            string `json:"since,omitempty"`
	RemainingSeconds int    `json:"remaining_seconds"`
}

// Calls lists at most limit calls, longest first. Calls that started in the
// same second are ordered by the process's id for them.
func Calls(ctx context.Context, o RuntimeOptions, limit int) (ListResult[CallItem], error) {
	var wire []admin.CallItem
	if err := o.client().Get(ctx, "/api/calls", &wire); err != nil {
		return ListResult[CallItem]{}, runtimeError(err)
	}
	type call struct {
		admin.CallItem
		start time.Time
	}
	calls := make([]call, len(wire))
	for i, c := range wire {
		start, err := time.Parse(time.RFC3339, c.Started)
		if err != nil {
			return ListResult[CallItem]{}, &Error{Code: CodeFailed,
				Message: "the process sent a call without a readable start time", cause: err}
		}
		calls[i] = call{CallItem: c, start: start}
	}
	slices.SortFunc(calls, func(a, b call) int {
		return cmp.Or(a.start.Compare(b.start), cmp.Compare(a.ID, b.ID),
			cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
	})
	items := make([]CallItem, 0, min(limit, len(calls)))
	for _, c := range calls[:min(limit, len(calls))] {
		items = append(items, CallItem{CallID: c.CallID, From: c.From, To: c.To,
			Started: c.start.UTC().Format(time.RFC3339), DurationSeconds: c.DurationSeconds,
			RTPPublicTarget: c.RTPPublicTarget, RTPPublicPort: c.RTPPublicPort,
			RTPPrivateTarget: c.RTPPrivateTarget, RTPPrivatePort: c.RTPPrivatePort})
	}
	return listResult(items, len(calls), len(calls) > limit), nil
}

// Registrations lists at most limit client bindings, in the process's order.
func Registrations(ctx context.Context, o RuntimeOptions, limit int) (ListResult[RegistrationItem], error) {
	cli := o.client()
	items, total, cut, err := readPages(limit,
		func(n, offset int) ([]RegistrationItem, int, error) {
			var page admin.RegistrationsResponse
			if err := cli.Get(ctx, pagePath("/api/registrations", n, offset), &page); err != nil {
				return nil, 0, err
			}
			out := make([]RegistrationItem, len(page.Items))
			for i, g := range page.Items {
				out[i] = RegistrationItem{AOR: g.AOR, User: g.User, Transport: g.Transport,
					Source: g.Source, Client: g.Client, ExpiresInSeconds: g.ExpiresIn}
			}
			return out, page.Total, nil
		},
		// What the route orders by. Nothing on the wire names a binding.
		func(r RegistrationItem) [3]string { return [3]string{r.AOR, r.Source, r.Transport} })
	if err != nil {
		return ListResult[RegistrationItem]{}, runtimeError(err)
	}
	return listResult(items, total, cut), nil
}

// Bans lists at most limit bans, newest first.
func Bans(ctx context.Context, o RuntimeOptions, limit int) (ListResult[BanItem], error) {
	cli := o.client()
	items, total, cut, err := readPages(limit,
		func(n, offset int) ([]BanItem, int, error) {
			var page admin.BansResponse
			if err := cli.Get(ctx, pagePath("/api/shield/bans", n, offset), &page); err != nil {
				return nil, 0, err
			}
			out := make([]BanItem, len(page.Items))
			for i, b := range page.Items {
				out[i] = BanItem{Source: b.Source, Kind: b.Kind, Reason: b.Reason, RemainingSeconds: b.Remaining}
				if b.Since != nil {
					out[i].Since = *b.Since
				}
			}
			return out, page.Total, nil
		},
		func(b BanItem) [2]string { return [2]string{b.Source, b.Kind} })
	if err != nil {
		return ListResult[BanItem]{}, runtimeError(err)
	}
	return listResult(items, total, cut), nil
}

func pagePath(route string, limit, offset int) string {
	return fmt.Sprintf("%s?limit=%d&offset=%d", route, limit, offset)
}

func listResult[T any](items []T, total int, cut bool) ListResult[T] {
	return ListResult[T]{Total: total, Returned: len(items), Truncated: cut, Items: items}
}

// readPages reads a paged route until it has limit entries or the table ends.
// get asks for n entries at offset; the route may give fewer. total is the
// last one given, and cut says that the limit left entries unread.
//
// The table moves between pages, so each later page starts before the end of
// the one read, and counts only when it reaches back to what has been read:
// else entries have left, and the ones that moved up are further back. Entries
// that share a key must be adjacent in the route's order; they are told apart
// by their number in a page.
func readPages[K comparable, T any](limit int, get func(n, offset int) ([]T, int, error),
	key func(T) K) (items []T, total int, cut bool, err error) {
	items = []T{}
	read := map[K]int{}
	// The first key of a page may be one only partly read, with unread entries
	// before the page. A read entry of the next key shows there are none.
	reaches := func(page []T) bool {
		for _, v := range page {
			if key(v) != key(page[0]) {
				return read[key(v)] > 0
			}
		}
		return false
	}
	n, offset, back, more := limit, 0, pageOverlap, 0
	for range maxListRequests {
		page, count, err := get(n, offset)
		if err != nil {
			return nil, 0, false, err
		}
		total = count
		if offset > 0 && !reaches(page) {
			offset, back = max(offset-back, 0), 2*back
		} else {
			had, inPage := len(items), map[K]int{}
			for _, v := range page {
				k := key(v)
				if inPage[k]++; inPage[k] <= read[k] {
					continue
				}
				if len(items) == limit {
					return items, total, true, nil
				}
				items = append(items, v)
				read[k]++
			}
			end := offset + len(page)
			if len(page) == 0 || end >= total {
				return items, total, false, nil
			}
			if len(items) == limit {
				return items, total, true, nil
			}
			// Entries added at the front can fill a small page with read
			// ones: ask for more each time, or it never gets past them.
			if len(items) == had {
				more = min(2*more+pageOverlap, routePage)
			}
			offset, back = max(end-pageOverlap, 0), pageOverlap
		}
		n = min(limit-len(items), routePage) + pageOverlap + more
	}
	return nil, 0, false, errListMoved
}
