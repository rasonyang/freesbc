package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
)

// The lists of the running process: calls, registrations and bans.

// maxListOffset is past the end of every table the process holds. It ends the
// paging of a table that grows as fast as it is read.
const maxListOffset = 1 << 20

// ListResult is the result of a runtime list. Total is the size of the table
// as the process last gave it, and Truncated says that the limit cut the list.
type ListResult[T any] struct {
	Total     int  `json:"total"`
	Returned  int  `json:"returned"`
	Truncated bool `json:"truncated"`
	Items     []T  `json:"items"`
}

// CallItem is one confirmed call.
type CallItem struct {
	CallID          string `json:"call_id"`
	From            string `json:"from"`
	To              string `json:"to"`
	Started         string `json:"started"`
	DurationSeconds int    `json:"duration_seconds"`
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
			Started: c.start.UTC().Format(time.RFC3339), DurationSeconds: c.DurationSeconds})
	}
	return listResult(items, len(calls), limit), nil
}

// Registrations lists at most limit client bindings, in the process's order.
func Registrations(ctx context.Context, o RuntimeOptions, limit int) (ListResult[RegistrationItem], error) {
	// Nothing on the wire names a binding, and one phone can hold two that
	// differ only in when they lapse. Two sightings are one binding when the
	// spans their lapse can fall in overlap.
	type sighting struct {
		item       RegistrationItem
		from, till time.Time
	}
	cli := o.client()
	seen, total, err := readPages(limit,
		func(n, offset int) ([]sighting, int, error) {
			var page admin.RegistrationsResponse
			asked := time.Now()
			if err := cli.Get(ctx, pagePath("/api/registrations", n, offset), &page); err != nil {
				return nil, 0, err
			}
			answered := time.Now()
			out := make([]sighting, len(page.Items))
			for i, g := range page.Items {
				left := time.Duration(g.ExpiresIn) * time.Second
				out[i] = sighting{
					item: RegistrationItem{AOR: g.AOR, User: g.User, Transport: g.Transport,
						Source: g.Source, Client: g.Client, ExpiresInSeconds: g.ExpiresIn},
					// The wire cuts to whole seconds.
					from: asked.Add(left), till: answered.Add(left + time.Second),
				}
			}
			return out, page.Total, nil
		},
		func(s sighting) [4]string {
			return [4]string{s.item.AOR, s.item.Source, s.item.Transport, s.item.Client}
		},
		func(a, b sighting) bool { return !a.from.After(b.till) && !b.from.After(a.till) })
	if err != nil {
		return ListResult[RegistrationItem]{}, runtimeError(err)
	}
	items := make([]RegistrationItem, len(seen))
	for i, s := range seen {
		items[i] = s.item
	}
	return listResult(items, total, limit), nil
}

// Bans lists at most limit bans, newest first.
func Bans(ctx context.Context, o RuntimeOptions, limit int) (ListResult[BanItem], error) {
	cli := o.client()
	items, total, err := readPages(limit,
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
		func(b BanItem) [2]string { return [2]string{b.Source, b.Kind} },
		func(BanItem, BanItem) bool { return true })
	if err != nil {
		return ListResult[BanItem]{}, runtimeError(err)
	}
	return listResult(items, total, limit), nil
}

func pagePath(route string, limit, offset int) string {
	return fmt.Sprintf("%s?limit=%d&offset=%d", route, limit, offset)
}

func listResult[T any](items []T, total, limit int) ListResult[T] {
	return ListResult[T]{Total: total, Returned: len(items),
		Truncated: len(items) == limit && total > limit, Items: items}
}

// readPages reads a paged route until it has limit entries or the table ends.
// get asks for n entries at offset; the route may give fewer. The table moves
// between pages, so an entry can come again: one with the key of an earlier
// page's entry that same accepts is left out. total is the last one given.
func readPages[K comparable, T any](limit int, get func(n, offset int) ([]T, int, error),
	key func(T) K, same func(a, b T) bool) (items []T, total int, err error) {
	items = []T{}
	seen := map[K][]T{}
	for offset, again := 0, 0; ; {
		// Entries added at the front push the ones already read into the next
		// page. Ask for as many more as have come twice so far, or a small
		// last page never gets past them.
		page, n, err := get(limit-len(items)+again, offset)
		if err != nil {
			return nil, 0, err
		}
		total, offset = n, offset+len(page)
		kept := len(items)
		for _, v := range page {
			if slices.ContainsFunc(seen[key(v)], func(s T) bool { return same(s, v) }) {
				again++
				continue
			}
			items = append(items, v)
		}
		for _, v := range items[kept:] {
			seen[key(v)] = append(seen[key(v)], v)
		}
		if len(items) >= limit {
			return items[:limit], total, nil
		}
		if len(page) == 0 || offset >= min(total, maxListOffset) {
			return items, total, nil
		}
	}
}
