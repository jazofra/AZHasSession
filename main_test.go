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
	recent := time.Date(2025, 12, 8, 0, 0, 0, 0, time.UTC)
	q := fill("[{{START}} .. {{END}}] recent>={{RECENT}}", start, end, recent)
	if strings.Contains(q, "{{START}}") || strings.Contains(q, "{{END}}") || strings.Contains(q, "{{RECENT}}") {
		t.Fatalf("placeholders not replaced: %q", q)
	}
	if !strings.Contains(q, "2025-12-01T00:00:00Z") || !strings.Contains(q, "2025-12-15T00:00:00Z") || !strings.Contains(q, "2025-12-08T00:00:00Z") {
		t.Errorf("expected RFC3339 UTC bounds, got %q", q)
	}
}

func TestWithDeviceFilter(t *testing.T) {
	if got := withDeviceFilter(builtinSessionQuery, ""); got != builtinSessionQuery {
		t.Errorf("empty device should be a no-op")
	}
	got := withDeviceFilter(builtinSessionQuery, "laptop-01")
	if !strings.Contains(got, `EntraIdDeviceId =~ "laptop-01" or DeviceName =~ "laptop-01"`) {
		t.Errorf("device filter clause missing: %q", got)
	}
	// The clause must sit directly after the table reference, before the summarize.
	tableIdx := strings.Index(got, "EntraIdSignInEvents")
	clauseIdx := strings.Index(got, "EntraIdDeviceId =~")
	summarizeIdx := strings.Index(got, "summarize")
	if !(tableIdx < clauseIdx && clauseIdx < summarizeIdx) {
		t.Errorf("filter clause is not positioned after the table and before summarize")
	}
	// A double quote in the device value is escaped so it can't break out of the
	// KQL string literal.
	if !strings.Contains(withDeviceFilter(builtinSessionQuery, `a"b`), `a\"b`) {
		t.Errorf("double quotes in the device value should be escaped")
	}
}

func TestWithPartition(t *testing.T) {
	// n <= 1 is a no-op: a single partition collects the whole device space.
	if got := withPartition(builtinSessionQuery, 0, 1); got != builtinSessionQuery {
		t.Errorf("partitions=1 should be a no-op")
	}
	got := withPartition(builtinSessionQuery, 2, 4)
	if !strings.Contains(got, "hash(EntraIdDeviceId, 4) == 2") {
		t.Errorf("partition clause missing: %q", got)
	}
	// The clause must sit after the table and before the summarize so it filters
	// rows the same way the device filter does.
	tableIdx := strings.Index(got, "EntraIdSignInEvents")
	clauseIdx := strings.Index(got, "hash(EntraIdDeviceId")
	summarizeIdx := strings.Index(got, "summarize")
	if !(tableIdx < clauseIdx && clauseIdx < summarizeIdx) {
		t.Errorf("partition clause is not positioned after the table and before summarize")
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
