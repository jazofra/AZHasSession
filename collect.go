package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	edgeKind   = "AZHasSession"
	sourceKind = "AZHasSession" // lets BloodHound track this data source for clean re-ingest
)

type tierConfig struct {
	recentDays   int
	recurringMin int64
}

// ---- session aggregation -------------------------------------------------

type sessKey struct {
	device string // lower(EntraIdDeviceId)
	user   string // upper(AccountObjectId)
}

type sessRow struct {
	lastSeen     time.Time
	signIns      int64
	unmanaged    int64
	nonCompliant int64
	riskHits     int64
	trust        string
	upn          string
	deviceName   string
}

type aggregator struct {
	rows   map[sessKey]*sessRow
	filter string // optional lower(EntraIdDeviceId) or lower(DeviceName) to restrict to
}

func newAggregator(deviceFilter string) *aggregator {
	return &aggregator{rows: map[sessKey]*sessRow{}, filter: strings.ToLower(deviceFilter)}
}

func (a *aggregator) count() int { return len(a.rows) }

// add merges rows across slices: counters sum, and the row with the newest
// LastSeen wins for the point-in-time attributes (trust, device name, UPN) so a
// later device-name or UPN change is reflected rather than whatever arrived first.
func (a *aggregator) add(rows []map[string]any) {
	for _, r := range rows {
		dev := strings.ToLower(str(r["EntraIdDeviceId"]))
		usr := strings.ToUpper(str(r["AccountObjectId"]))
		if dev == "" || usr == "" {
			continue
		}
		if a.filter != "" && dev != a.filter && strings.ToLower(str(r["DeviceName"])) != a.filter {
			continue
		}
		k := sessKey{device: dev, user: usr}
		ls := parseTS(str(r["LastSeen"]))
		cur, ok := a.rows[k]
		if !ok {
			cur = &sessRow{}
			a.rows[k] = cur
		}
		cur.signIns += num(r["SignIns"])
		cur.unmanaged += num(r["Unmanaged"])
		cur.nonCompliant += num(r["NonCompliant"])
		cur.riskHits += num(r["RiskHits"])
		if !ok || ls.After(cur.lastSeen) {
			cur.lastSeen = ls
			cur.trust = str(r["DeviceTrustType"])
			cur.deviceName = str(r["DeviceName"])
			cur.upn = str(r["AccountUpn"])
		}
	}
}

// ---- targeting (observed theft alerts) -----------------------------------

type alertHit struct {
	title    string
	severity string
	ts       time.Time // alert timestamp, used to time-correlate to the session
}

type targeting struct {
	devices map[string][]alertHit // lower(deviceName) -> alerts (device-level)
	pairs   map[string][]alertHit // lower(deviceName)|upper(objectId) -> alerts (user-scoped)
}

func newTargeting() *targeting {
	return &targeting{devices: map[string][]alertHit{}, pairs: map[string][]alertHit{}}
}

func (t *targeting) add(rows []map[string]any) {
	for _, r := range rows {
		dn := strings.ToLower(str(r["DeviceName"]))
		if dn == "" {
			continue
		}
		h := alertHit{
			title:    str(r["AlertTitle"]),
			severity: str(r["Severity"]),
			ts:       parseTS(str(r["AlertTimestamp"])),
		}
		if usr := strings.ToUpper(str(r["AccountObjectId"])); usr != "" {
			t.pairs[dn+"|"+usr] = appendHit(t.pairs[dn+"|"+usr], h)
		} else {
			t.devices[dn] = appendHit(t.devices[dn], h)
		}
	}
}

// hit returns the corroborating alert titles and their highest severity, but only
// for alerts at/after cutoff. A theft alert older than the recency window does not
// corroborate a session that is live now, so it must not elevate the tier. A
// user-scoped match wins; a device-level match (alert named no user) applies to
// every session on the device.
func (t *targeting) hit(deviceName, user string, cutoff time.Time) ([]string, string, bool) {
	dn := strings.ToLower(deviceName)
	if titles, sev, ok := recentHits(t.pairs[dn+"|"+strings.ToUpper(user)], cutoff); ok {
		return titles, sev, true
	}
	return recentHits(t.devices[dn], cutoff)
}

func recentHits(hits []alertHit, cutoff time.Time) ([]string, string, bool) {
	var titles []string
	var maxSev string
	for _, h := range hits {
		if h.ts.Before(cutoff) { // older than the recency window (or undated): ignore
			continue
		}
		titles = append(titles, h.title)
		if severityRank(h.severity) > severityRank(maxSev) {
			maxSev = h.severity
		}
	}
	if len(titles) == 0 {
		return nil, "", false
	}
	return titles, maxSev, true
}

// appendHit dedupes by title, keeping the most recent occurrence so the timestamp
// used for correlation is the latest the alert fired.
func appendHit(hits []alertHit, h alertHit) []alertHit {
	if h.title == "" {
		return hits
	}
	for i, e := range hits {
		if e.title == h.title {
			if h.ts.After(e.ts) {
				hits[i] = h
			}
			return hits
		}
	}
	return append(hits, h)
}

// ---- payload + confidence model ------------------------------------------

func (a *aggregator) payload(devMap map[string]string, tgt *targeting, cfg tierConfig, emitNodes bool, window int, now time.Time) (payload, int, map[string]int) {
	collected := now.Format(time.RFC3339)
	recentCutoff := now.AddDate(0, 0, -cfg.recentDays)
	stub := map[string]node{}
	edges := make([]edge, 0, len(a.rows))
	byTier := map[string]int{}
	skipped := 0

	for k, v := range a.rows {
		deviceObjID, ok := devMap[k.device]
		if !ok {
			skipped++
			continue
		}

		recencyOK := !v.lastSeen.IsZero() && v.lastSeen.After(recentCutoff)
		recurringOK := v.signIns >= cfg.recurringMin

		evidence := []string{}
		if recencyOK {
			evidence = append(evidence, "recent")
		}
		if recurringOK {
			evidence = append(evidence, "recurring")
		}
		var exposure []string
		if v.unmanaged > 0 {
			exposure = append(exposure, "unmanaged")
		}
		if v.nonCompliant > 0 {
			exposure = append(exposure, "noncompliant")
		}
		if v.riskHits > 0 {
			exposure = append(exposure, "risky_signin")
		}
		evidence = append(evidence, exposure...)

		// Only alerts within the recency window corroborate a live session.
		titles, severity, targeted := tgt.hit(v.deviceName, k.user, recentCutoff)
		if targeted {
			evidence = append(evidence, "mde_alert")
		}

		// Recency gates elevation: a session past the recency window is treated
		// as probably dead and stays theoretical, even if exposed/targeted (the
		// evidence tags are still recorded so the history is visible).
		tier := "theoretical"
		switch {
		case !recencyOK:
			tier = "theoretical"
		case targeted:
			tier = "targeted"
		case len(exposure) > 0:
			tier = "exposed"
		default:
			tier = "likely"
		}
		byTier[tier]++

		// Targeted base tracks the alert severity (High 95 .. Informational 80) so
		// a confirmed high-severity theft outranks a low-severity heuristic hit;
		// the other tiers are fixed.
		conf := map[string]int{"theoretical": 15, "likely": 45, "exposed": 70}[tier]
		if tier == "targeted" {
			conf = targetedBase(severity)
		}
		if recurringOK {
			conf += 5
		}
		if len(exposure) > 1 {
			conf += 5
		}
		if conf > 99 {
			conf = 99
		}

		props := map[string]any{
			"tier":            tier,
			"confidence":      conf,
			"evidence":        evidence,
			"sessiontype":     sessionType(v.trust),
			"devicetrusttype": v.trust,
			"lastseen":        v.lastSeen.UTC().Format(time.RFC3339),
			"signins":         v.signIns,
			"upn":             v.upn,
			"source":          "EntraIdSignInEvents",
			"windowdays":      window,
			"collected":       collected,
		}
		if len(titles) > 0 {
			sort.Strings(titles)
			props["alerts"] = titles
			if severity != "" {
				props["severity"] = severity
			}
		}

		edges = append(edges, edge{
			Kind:       edgeKind,
			Start:      ref{Value: deviceObjID, MatchBy: "id"}, // AZDevice
			End:        ref{Value: k.user, MatchBy: "id"},      // AZUser
			Properties: props,
		})

		if emitNodes {
			stub[deviceObjID] = node{ID: deviceObjID, Kinds: []string{"AZDevice"},
				Properties: map[string]any{"objectid": deviceObjID, "name": v.deviceName}}
			stub[k.user] = node{ID: k.user, Kinds: []string{"AZUser"},
				Properties: map[string]any{"objectid": k.user, "name": v.upn}}
		}
	}

	nodes := make([]node, 0, len(stub))
	for _, n := range stub {
		nodes = append(nodes, n)
	}
	return payload{Metadata: metadata{SourceKind: sourceKind}, Graph: graph{Nodes: nodes, Edges: edges}}, skipped, byTier
}

// sessionType labels what an attacker controlling the device would gain.
// DeviceTrustType values: AzureAd (Entra joined), ServerAd (hybrid), Workplace
// (registered). All imply a device-bound PRT.
func sessionType(trust string) string {
	switch strings.ToLower(trust) {
	case "azuread":
		return "PRT (Entra joined)"
	case "serverad":
		return "PRT (hybrid joined)"
	case "workplace":
		return "PRT (registered)"
	default:
		return "session (device-bound)"
	}
}

// severityRank orders MDE alert severities so the highest can be picked across a
// set of corroborating alerts. Unknown/blank ranks lowest.
func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "informational":
		return 1
	default:
		return 0
	}
}

// targetedBase maps the strongest corroborating alert's severity to the base
// confidence of a targeted edge. All values stay above the exposed tier (70).
func targetedBase(severity string) int {
	switch severityRank(severity) {
	case 4:
		return 95
	case 3:
		return 90
	case 2:
		return 85
	default:
		return 80
	}
}

// ---- helpers -------------------------------------------------------------

func appendUniq(s []string, v string) []string {
	if v == "" {
		return s
	}
	for _, e := range s {
		if e == v {
			return s
		}
	}
	return append(s, v)
}

func parseTS(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s) // also accepts fractional seconds
	if err != nil {
		return time.Time{}
	}
	return t
}

func str(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

func num(v any) int64 {
	switch t := v.(type) {
	case float64:
		return int64(t)
	case int64:
		return t
	default:
		return 0
	}
}
