package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// row builds a hunting-query result row the way encoding/json would: numbers
// arrive as float64, everything else as string.
func row(m map[string]any) map[string]any { return m }

func TestAggregatorAddMergesSlices(t *testing.T) {
	a := newAggregator("")
	now := time.Now().UTC()
	earlier := now.Add(-48 * time.Hour)

	a.add([]map[string]any{row(map[string]any{
		"EntraIdDeviceId": "DEV-1", "AccountObjectId": "user-a", "AccountUpn": "a@x",
		"DeviceName": "host1", "DeviceTrustType": "AzureAd",
		"LastSeen": earlier.Format(time.RFC3339), "SignIns": float64(2),
		"Unmanaged": float64(1), "NonCompliant": float64(0), "RiskHits": float64(0),
	})})
	// Second slice for the same device/user: counters sum, lastSeen advances,
	// trust is taken from the newer slice.
	a.add([]map[string]any{row(map[string]any{
		"EntraIdDeviceId": "dev-1", "AccountObjectId": "USER-A", "AccountUpn": "a@x",
		"DeviceName": "host1", "DeviceTrustType": "ServerAd",
		"LastSeen": now.Format(time.RFC3339), "SignIns": float64(3),
		"Unmanaged": float64(2), "NonCompliant": float64(1), "RiskHits": float64(4),
	})})

	if a.count() != 1 {
		t.Fatalf("expected device/user keys to be case-folded into one row, got %d", a.count())
	}
	k := sessKey{device: "dev-1", user: "USER-A"}
	got := a.rows[k]
	if got == nil {
		t.Fatalf("row not found under normalized key %+v", k)
	}
	if got.signIns != 5 {
		t.Errorf("signIns: want 5, got %d", got.signIns)
	}
	if got.unmanaged != 3 || got.nonCompliant != 1 || got.riskHits != 4 {
		t.Errorf("counters: want unmanaged=3 nonCompliant=1 riskHits=4, got %d/%d/%d",
			got.unmanaged, got.nonCompliant, got.riskHits)
	}
	if !got.lastSeen.Equal(now.Truncate(time.Second)) && got.lastSeen.Before(earlier.Add(time.Hour)) {
		t.Errorf("lastSeen should advance to the newer slice, got %v", got.lastSeen)
	}
	if got.trust != "ServerAd" {
		t.Errorf("trust should follow the newest slice, want ServerAd got %q", got.trust)
	}
}

func TestAggregatorAddLatestSliceWinsAttributes(t *testing.T) {
	a := newAggregator("")
	now := time.Now().UTC()
	older := now.Add(-72 * time.Hour)

	// Newer slice processed first, older slice second: the newer attributes
	// (device rename + UPN change) must still win regardless of arrival order.
	a.add([]map[string]any{row(map[string]any{
		"EntraIdDeviceId": "dev-1", "AccountObjectId": "user-a",
		"AccountUpn": "new@x", "DeviceName": "host-renamed", "DeviceTrustType": "ServerAd",
		"LastSeen": now.Format(time.RFC3339), "SignIns": float64(1),
	})})
	a.add([]map[string]any{row(map[string]any{
		"EntraIdDeviceId": "dev-1", "AccountObjectId": "user-a",
		"AccountUpn": "old@x", "DeviceName": "host-old", "DeviceTrustType": "AzureAd",
		"LastSeen": older.Format(time.RFC3339), "SignIns": float64(1),
	})})

	got := a.rows[sessKey{device: "dev-1", user: "USER-A"}]
	if got.upn != "new@x" || got.deviceName != "host-renamed" || got.trust != "ServerAd" {
		t.Errorf("latest sign-in attributes should win, got upn=%q name=%q trust=%q",
			got.upn, got.deviceName, got.trust)
	}
	if got.signIns != 2 {
		t.Errorf("signIns should still sum across slices, got %d", got.signIns)
	}
}

func TestAggregatorDeviceFilter(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	rows := []map[string]any{
		row(map[string]any{"EntraIdDeviceId": "DEV-1", "AccountObjectId": "u1", "DeviceName": "laptop-01", "LastSeen": now, "SignIns": float64(1)}),
		row(map[string]any{"EntraIdDeviceId": "DEV-2", "AccountObjectId": "u2", "DeviceName": "laptop-02", "LastSeen": now, "SignIns": float64(1)}),
	}

	// Filter by device id (case-insensitive).
	a := newAggregator("dev-1")
	a.add(rows)
	if a.count() != 1 || a.rows[sessKey{device: "dev-1", user: "U1"}] == nil {
		t.Errorf("id filter should keep only DEV-1, got %d rows", a.count())
	}

	// Filter by device name (case-insensitive) keeps the same device.
	b := newAggregator("LAPTOP-02")
	b.add(rows)
	if b.count() != 1 || b.rows[sessKey{device: "dev-2", user: "U2"}] == nil {
		t.Errorf("name filter should keep only laptop-02, got %d rows", b.count())
	}

	// No filter keeps everything.
	c := newAggregator("")
	c.add(rows)
	if c.count() != 2 {
		t.Errorf("empty filter should keep all rows, got %d", c.count())
	}
}

func TestAggregatorAddSkipsIncompleteRows(t *testing.T) {
	a := newAggregator("")
	a.add([]map[string]any{
		row(map[string]any{"EntraIdDeviceId": "", "AccountObjectId": "u"}),
		row(map[string]any{"EntraIdDeviceId": "d", "AccountObjectId": ""}),
	})
	if a.count() != 0 {
		t.Fatalf("rows missing device or user must be dropped, got %d", a.count())
	}
}

func TestTargetingHitPrecedence(t *testing.T) {
	now := time.Now().UTC()
	cutoff := now.Add(-7 * 24 * time.Hour)
	ts := now.Add(-1 * time.Hour).Format(time.RFC3339) // recent, within window

	tg := newTargeting()
	tg.add([]map[string]any{
		// User-scoped alert for host1/user-a.
		row(map[string]any{"DeviceName": "host1", "AccountObjectId": "user-a", "AlertTitle": "Cookie theft", "Severity": "High", "AlertTimestamp": ts}),
		// Device-level alert (no user) for host1.
		row(map[string]any{"DeviceName": "host1", "AccountObjectId": "", "AlertTitle": "Suspicious LSASS access", "Severity": "Medium", "AlertTimestamp": ts}),
	})

	// User-scoped match wins for the named user, carrying its severity.
	titles, sev, ok := tg.hit("HOST1", "USER-A", cutoff)
	if !ok || len(titles) != 1 || titles[0] != "Cookie theft" || sev != "High" {
		t.Errorf("user-scoped hit: want [Cookie theft]/High, got %v/%q ok=%v", titles, sev, ok)
	}
	// A different user on the same device still inherits the device-level alert.
	titles, _, ok = tg.hit("host1", "someone-else", cutoff)
	if !ok || len(titles) != 1 || titles[0] != "Suspicious LSASS access" {
		t.Errorf("device-level fallback: want [Suspicious LSASS access], got %v ok=%v", titles, ok)
	}
	// Unrelated device: no hit.
	if _, _, ok := tg.hit("host2", "user-a", cutoff); ok {
		t.Errorf("unrelated device should not hit")
	}
}

func TestTargetingIgnoresStaleAlerts(t *testing.T) {
	now := time.Now().UTC()
	cutoff := now.Add(-7 * 24 * time.Hour)

	tg := newTargeting()
	tg.add([]map[string]any{
		row(map[string]any{"DeviceName": "host1", "AlertTitle": "Old theft", "Severity": "High",
			"AlertTimestamp": now.Add(-14 * 24 * time.Hour).Format(time.RFC3339)}), // before cutoff
	})
	// A theft alert older than the recency window must not corroborate a session
	// that is live now.
	if _, _, ok := tg.hit("host1", "u", cutoff); ok {
		t.Errorf("alert older than the recency window must not produce a hit")
	}

	// Add a recent alert for the same device: now it should hit.
	tg.add([]map[string]any{
		row(map[string]any{"DeviceName": "host1", "AlertTitle": "Fresh theft", "Severity": "Low",
			"AlertTimestamp": now.Add(-1 * time.Hour).Format(time.RFC3339)}),
	})
	titles, sev, ok := tg.hit("host1", "u", cutoff)
	if !ok || len(titles) != 1 || titles[0] != "Fresh theft" || sev != "Low" {
		t.Errorf("recent alert should hit with its own severity, got %v/%q ok=%v", titles, sev, ok)
	}
}

func TestTargetedBaseTracksSeverity(t *testing.T) {
	cases := map[string]int{"High": 95, "Medium": 90, "Low": 85, "Informational": 80, "": 80}
	for sev, want := range cases {
		if got := targetedBase(sev); got != want {
			t.Errorf("targetedBase(%q): want %d, got %d", sev, want, got)
		}
	}
}

// buildPayload is a small harness: one aggregated session with the given
// attributes, run through payload, returning the single edge's properties.
func buildPayload(t *testing.T, v *sessRow, tgt *targeting, cfg tierConfig, now time.Time) (string, int, map[string]any) {
	t.Helper()
	a := newAggregator("")
	k := sessKey{device: "dev-1", user: "USER-A"}
	a.rows[k] = v
	devMap := map[string]string{"dev-1": "OBJ-DEV-1"}
	if tgt == nil {
		tgt = newTargeting()
	}
	p, skipped, _ := a.payload(devMap, tgt, cfg, 14, now)
	if skipped != 0 {
		t.Fatalf("unexpected skip")
	}
	if len(p.Graph.Edges) != 1 {
		t.Fatalf("expected 1 edge, got %d", len(p.Graph.Edges))
	}
	props := p.Graph.Edges[0].Properties
	return props["tier"].(string), props["confidence"].(int), props
}

func TestPayloadTierAndConfidence(t *testing.T) {
	now := time.Now().UTC()
	recent := now.Add(-24 * time.Hour)
	stale := now.Add(-30 * 24 * time.Hour)
	cfg := tierConfig{recentDays: 7, recurringMin: 5}

	t.Run("recent clean session is likely", func(t *testing.T) {
		tier, conf, _ := buildPayload(t, &sessRow{lastSeen: recent, signIns: 1, trust: "AzureAd"}, nil, cfg, now)
		if tier != "likely" || conf != 45 {
			t.Errorf("want likely/45, got %s/%d", tier, conf)
		}
	})

	t.Run("exposure raises to exposed", func(t *testing.T) {
		tier, conf, _ := buildPayload(t, &sessRow{lastSeen: recent, signIns: 1, unmanaged: 1, trust: "AzureAd"}, nil, cfg, now)
		if tier != "exposed" || conf != 70 {
			t.Errorf("want exposed/70, got %s/%d", tier, conf)
		}
	})

	t.Run("recurring adds 5", func(t *testing.T) {
		_, conf, _ := buildPayload(t, &sessRow{lastSeen: recent, signIns: 5, trust: "AzureAd"}, nil, cfg, now)
		if conf != 50 {
			t.Errorf("want 50 (likely+recurring), got %d", conf)
		}
	})

	t.Run("multiple exposure signals add 5", func(t *testing.T) {
		tier, conf, props := buildPayload(t, &sessRow{lastSeen: recent, signIns: 1, unmanaged: 1, nonCompliant: 1, trust: "AzureAd"}, nil, cfg, now)
		if tier != "exposed" || conf != 75 {
			t.Errorf("want exposed/75, got %s/%d", tier, conf)
		}
		ev := props["evidence"].([]string)
		if !contains(ev, "unmanaged") || !contains(ev, "noncompliant") {
			t.Errorf("evidence should record both exposure signals, got %v", ev)
		}
	})

	// alertTS is a recent alert timestamp string, within the recency window.
	alertTS := recent.Format(time.RFC3339)

	t.Run("targeted high-severity alert maxes the tier", func(t *testing.T) {
		tgt := newTargeting()
		tgt.add([]map[string]any{row(map[string]any{"DeviceName": "host1", "AlertTitle": "Token theft", "Severity": "High", "AlertTimestamp": alertTS})})
		v := &sessRow{lastSeen: recent, signIns: 1, deviceName: "host1", trust: "AzureAd"}
		tier, conf, props := buildPayload(t, v, tgt, cfg, now)
		if tier != "targeted" || conf != 95 {
			t.Errorf("want targeted/95, got %s/%d", tier, conf)
		}
		if _, ok := props["alerts"]; !ok {
			t.Errorf("alerts property should be set on a targeted edge")
		}
		if props["severity"] != "High" {
			t.Errorf("severity property should be set, got %v", props["severity"])
		}
	})

	t.Run("targeted base tracks alert severity", func(t *testing.T) {
		tgt := newTargeting()
		tgt.add([]map[string]any{row(map[string]any{"DeviceName": "host1", "AlertTitle": "Heuristic", "Severity": "Low", "AlertTimestamp": alertTS})})
		v := &sessRow{lastSeen: recent, signIns: 1, deviceName: "host1", trust: "AzureAd"}
		tier, conf, _ := buildPayload(t, v, tgt, cfg, now)
		if tier != "targeted" || conf != 85 {
			t.Errorf("low-severity alert should give targeted/85, got %s/%d", tier, conf)
		}
	})

	t.Run("stale alert does not elevate a live session", func(t *testing.T) {
		tgt := newTargeting()
		// Alert fired well before the recency window; session is live now.
		tgt.add([]map[string]any{row(map[string]any{"DeviceName": "host1", "AlertTitle": "Old theft", "Severity": "High",
			"AlertTimestamp": now.Add(-20 * 24 * time.Hour).Format(time.RFC3339)})})
		v := &sessRow{lastSeen: recent, signIns: 1, deviceName: "host1", trust: "AzureAd"}
		tier, conf, props := buildPayload(t, v, tgt, cfg, now)
		if tier != "likely" || conf != 45 {
			t.Errorf("stale alert must not elevate; want likely/45, got %s/%d", tier, conf)
		}
		if _, ok := props["alerts"]; ok {
			t.Errorf("no alerts property when the only alert is out of window")
		}
	})

	t.Run("confidence caps at 99", func(t *testing.T) {
		tgt := newTargeting()
		tgt.add([]map[string]any{row(map[string]any{"DeviceName": "host1", "AlertTitle": "Token theft", "Severity": "High", "AlertTimestamp": alertTS})})
		// targeted(95) + recurring(5) + multi-exposure(5) = 105, must cap.
		v := &sessRow{lastSeen: recent, signIns: 10, unmanaged: 1, nonCompliant: 1, riskHits: 1, deviceName: "host1", trust: "AzureAd"}
		_, conf, _ := buildPayload(t, v, tgt, cfg, now)
		if conf != 99 {
			t.Errorf("want capped 99, got %d", conf)
		}
	})

	t.Run("recency gates elevation to theoretical", func(t *testing.T) {
		tgt := newTargeting()
		tgt.add([]map[string]any{row(map[string]any{"DeviceName": "host1", "AlertTitle": "Token theft", "Severity": "High", "AlertTimestamp": alertTS})})
		// Stale session, but targeted + exposed: must stay theoretical/15.
		v := &sessRow{lastSeen: stale, signIns: 10, unmanaged: 1, nonCompliant: 1, deviceName: "host1", trust: "AzureAd"}
		tier, conf, props := buildPayload(t, v, tgt, cfg, now)
		// Tier is gated to theoretical, but the additive bonuses (recurring +5,
		// multiple exposure +5) still apply: 15 + 5 + 5 = 25.
		if tier != "theoretical" || conf != 25 {
			t.Errorf("want theoretical/25, got %s/%d", tier, conf)
		}
		// Evidence tags are still recorded for history.
		ev := props["evidence"].([]string)
		if contains(ev, "recent") {
			t.Errorf("stale session must not carry the 'recent' tag, got %v", ev)
		}
		if !contains(ev, "mde_alert") {
			t.Errorf("alert evidence should still be recorded for history, got %v", ev)
		}
	})
}

// The OpenGraph payload must be edges-only: emitting nodes whose kinds overlap
// built-in kinds (AZUser/AZDevice) or that carry a reserved "objectid" property
// fails BloodHound ingest. The edge attaches to AzureHound's real nodes by id.
func TestPayloadIsEdgesOnlyAndValid(t *testing.T) {
	now := time.Now().UTC()
	a := newAggregator("")
	a.rows[sessKey{device: "dev-1", user: "USER-A"}] = &sessRow{
		lastSeen: now.Add(-1 * time.Hour), signIns: 1, trust: "AzureAd",
		deviceName: "host1", upn: "a@x",
	}
	devMap := map[string]string{"dev-1": "OBJ-DEV-1"}
	p, _, _ := a.payload(devMap, newTargeting(), tierConfig{recentDays: 7, recurringMin: 5}, 14, now)

	if len(p.Graph.Nodes) != 0 {
		t.Errorf("payload must not emit stub nodes (OpenGraph rejects built-in kinds / reserved objectid), got %d", len(p.Graph.Nodes))
	}
	if len(p.Graph.Edges) != 1 {
		t.Fatalf("expected 1 edge, got %d", len(p.Graph.Edges))
	}
	e := p.Graph.Edges[0]
	if e.Start.Value != "OBJ-DEV-1" || e.Start.MatchBy != "id" {
		t.Errorf("edge start should reference the device object id by id, got %+v", e.Start)
	}
	if e.End.Value != "USER-A" || e.End.MatchBy != "id" {
		t.Errorf("edge end should reference the user object id by id, got %+v", e.End)
	}
	if _, ok := e.Properties["objectid"]; ok {
		t.Errorf("reserved 'objectid' must never appear in properties")
	}

	// On-disk contract: metadata is top-level, graph carries nodes+edges arrays
	// (nodes serializes as [] not null), and nothing reintroduces objectid.
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("payload should marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		t.Fatalf("payload should be valid JSON: %v", err)
	}
	if _, ok := top["metadata"]; !ok {
		t.Errorf("metadata must be a top-level key")
	}
	if !strings.Contains(string(b), `"nodes":[]`) {
		t.Errorf("graph.nodes must serialize as an empty array, got %s", b)
	}
	if strings.Contains(string(b), `"objectid"`) {
		t.Errorf("serialized payload must not contain a reserved objectid property")
	}
}

func TestPayloadSkipsUnmappedDevice(t *testing.T) {
	a := newAggregator("")
	a.rows[sessKey{device: "ghost", user: "U"}] = &sessRow{lastSeen: time.Now(), signIns: 1}
	p, skipped, _ := a.payload(map[string]string{}, newTargeting(), tierConfig{recentDays: 7, recurringMin: 5}, 14, time.Now().UTC())
	if skipped != 1 {
		t.Errorf("want 1 skipped, got %d", skipped)
	}
	if len(p.Graph.Edges) != 0 {
		t.Errorf("no edge should be emitted for an unmapped device")
	}
}

func TestSessionType(t *testing.T) {
	cases := map[string]string{
		"AzureAd":   "PRT (Entra joined)",
		"azuread":   "PRT (Entra joined)",
		"ServerAd":  "PRT (hybrid joined)",
		"Workplace": "PRT (registered)",
		"":          "session (device-bound)",
		"weird":     "session (device-bound)",
	}
	for in, want := range cases {
		if got := sessionType(in); got != want {
			t.Errorf("sessionType(%q): want %q, got %q", in, want, got)
		}
	}
}

func TestHelpers(t *testing.T) {
	if num(float64(7)) != 7 || num(int64(3)) != 3 || num("x") != 0 || num(nil) != 0 {
		t.Errorf("num conversion wrong")
	}
	if str(nil) != "" || str("a") != "a" || str(42) != "42" {
		t.Errorf("str conversion wrong")
	}
	if !parseTS("").IsZero() || !parseTS("garbage").IsZero() {
		t.Errorf("parseTS should return zero on empty/invalid input")
	}
	if parseTS("2025-12-09T10:00:00Z").IsZero() {
		t.Errorf("parseTS should parse a valid RFC3339 timestamp")
	}

	got := appendUniq(appendUniq(appendUniq(nil, "a"), "a"), "")
	if len(got) != 1 || got[0] != "a" {
		t.Errorf("appendUniq should dedupe and drop empties, got %v", got)
	}
}

func contains(s []string, v string) bool {
	for _, e := range s {
		if e == v {
			return true
		}
	}
	return false
}
