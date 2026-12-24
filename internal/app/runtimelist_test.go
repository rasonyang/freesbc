package app

import (
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
)

type pagedEntry struct{ group, id int }

func pagedKey(e pagedEntry) int { return e.group }

// Whatever leaves and arrives between pages, an entry that is there from the
// first page to the last is listed, and no entry more often than its key was
// there. Up to ten entries share a key.
func TestReadPagesOfAChangingTable(t *testing.T) {
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 1))
		var table []pagedEntry
		id := 0
		entry := func(group int) pagedEntry { id++; return pagedEntry{group, id} }
		for g := range 300 + r.IntN(300) {
			for range 1 + r.IntN(10)*r.IntN(2) {
				table = append(table, entry(g*10))
			}
		}
		stays := slices.Clone(table)
		most := map[int]int{}
		count := func() {
			now := map[int]int{}
			for _, e := range table {
				now[e.group]++
				most[e.group] = max(most[e.group], now[e.group])
			}
		}
		requests := 0
		items, total, cut, err := readPages(math.MaxInt, func(n, offset int) ([]pagedEntry, int, error) {
			if requests++; requests > 1 && requests < 40 {
				for range r.IntN(4) {
					// A run leaves, anywhere.
					from := r.IntN(len(table))
					run := table[from:min(from+1+r.IntN(40), len(table))]
					stays = slices.DeleteFunc(stays, func(e pagedEntry) bool { return slices.Contains(run, e) })
					table = slices.Delete(table, from, from+len(run))
				}
				for range r.IntN(30) {
					// Keys between the first ones: nothing joins a group.
					e := entry(r.IntN(3000)*10 + 5)
					i, found := slices.BinarySearchFunc(table, e.group, func(x pagedEntry, g int) int { return x.group - g })
					if !found {
						table = slices.Insert(table, i, e)
					}
				}
			}
			count()
			from := min(offset, len(table))
			return slices.Clone(table[from:min(from+min(n, 100), len(table))]), len(table), nil
		}, pagedKey)
		if err != nil || cut || total != len(table) {
			t.Fatalf("seed %d: cut %v, total %d of %d, %v", seed, cut, total, len(table), err)
		}
		got := map[int]int{}
		for _, e := range items {
			got[e.group]++
		}
		for g, n := range got {
			if n > most[g] {
				t.Fatalf("seed %d: key %d listed %d times, there %d times", seed, g, n, most[g])
			}
		}
		want := map[int]int{}
		for _, e := range stays {
			want[e.group]++
		}
		for g, n := range want {
			if got[g] < n {
				t.Fatalf("seed %d: key %d listed %d times, %d stayed", seed, g, got[g], n)
			}
		}
	}
}

// A table that no later page can reach back into ends the command with an
// error, never with part of the list.
func TestReadPagesEnds(t *testing.T) {
	requests, next := 0, 0
	items, _, _, err := readPages(math.MaxInt, func(_, offset int) ([]pagedEntry, int, error) {
		requests++
		page := make([]pagedEntry, 100)
		for i := range page {
			if offset > 0 {
				next++
				page[i] = pagedEntry{group: 100 + next}
			} else {
				page[i] = pagedEntry{group: i}
			}
		}
		return page, 1 << 30, nil
	}, pagedKey)
	if !errors.Is(err, errListMoved) || items != nil || requests != maxListRequests {
		t.Errorf("%d items, %d requests, %v", len(items), requests, err)
	}
}
