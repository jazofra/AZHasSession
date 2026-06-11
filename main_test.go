package main

import (
	"strings"
	"testing"
	"time"
)

func TestSessionQueryWindowIsHalfOpen(t *testing.T) {
	// Adjacent slices share a boundary instant, so the session query must use a
	// half-open [START, END) filter. An inclusive KQL `between` would count a
	// sign-in on the seam in both slices and double its summed counters.
	if strings.Contains(builtinSessionQuery, "between") {
		t.Errorf("session query must not use inclusive `between` across sliced windows")
	}
	if !strings.Contains(builtinSessionQuery, "Timestamp >= datetime({{START}})") ||
		!strings.Contains(builtinSessionQuery, "Timestamp < datetime({{END}})") {
		t.Errorf("session query should filter Timestamp >= START and < END")
	}
}

func TestFillReplacesPlaceholders(t *testing.T) {
	start := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2025, 12, 15, 0, 0, 0, 0, time.UTC)
	q := fill("between (datetime({{START}}) .. datetime({{END}}))", start, end)
	if strings.Contains(q, "{{START}}") || strings.Contains(q, "{{END}}") {
		t.Fatalf("placeholders not replaced: %q", q)
	}
	if !strings.Contains(q, "2025-12-01T00:00:00Z") || !strings.Contains(q, "2025-12-15T00:00:00Z") {
		t.Errorf("expected RFC3339 UTC bounds, got %q", q)
	}
}

func TestBuildSlicesSingleWindow(t *testing.T) {
	now := time.Date(2025, 12, 15, 0, 0, 0, 0, time.UTC)
	for _, sliceDays := range []int{0, 14, 30} {
		got := buildSlices(now, 14, sliceDays)
		if len(got) != 1 {
			t.Errorf("sliceDays=%d: want single window, got %d slices", sliceDays, len(got))
		}
		if !got[0].start.Equal(now.AddDate(0, 0, -14)) || !got[0].end.Equal(now) {
			t.Errorf("sliceDays=%d: window bounds wrong: %+v", sliceDays, got[0])
		}
	}
}

func TestBuildSlicesCoversWindowContiguously(t *testing.T) {
	now := time.Date(2025, 12, 15, 0, 0, 0, 0, time.UTC)
	slices := buildSlices(now, 14, 5)

	if slices[0].start.Equal(now.AddDate(0, 0, -14)) == false {
		t.Errorf("first slice must start at window start, got %v", slices[0].start)
	}
	last := slices[len(slices)-1]
	if !last.end.Equal(now) {
		t.Errorf("last slice must end at now, got %v", last.end)
	}
	// Slices must be contiguous (no gaps, no overlaps) and never run past now.
	for i := 1; i < len(slices); i++ {
		if !slices[i].start.Equal(slices[i-1].end) {
			t.Errorf("gap/overlap between slice %d and %d: %v vs %v", i-1, i, slices[i-1].end, slices[i].start)
		}
		if slices[i].end.After(now) {
			t.Errorf("slice %d ends past now: %v", i, slices[i].end)
		}
	}
}
