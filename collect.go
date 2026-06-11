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

type aggregator struct{ rows map[sessKey]*sessRow }

func newAggregator() *aggregator { return &aggregator{rows: map[sessKey]*sessRow{}} }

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

type targeting struct {
	devices map[string][]string // lower(deviceName) -> alert titles (device-level)
	pairs   map[string][]string // lower(deviceName)|upper(objectId) -> titles (user-scoped)
}

func newTargeting() *targeting {
	return &targeting{devices: map[string][]string{}, pairs: map[string][]string{}}
}

func (t *targeting) add(rows []map[string]any) {
	for _, r := range rows {
		dn := strings.ToLower(str(r["DeviceName"]))
		if dn == "" {
			continue
		}
		title := str(r["AlertTitle"])
		if usr := strings.ToUpper(str(r["AccountObjectId"])); usr != "" {
			k := dn + "|" + usr
			t.pairs[k] = appendUniq(t.pairs[k], title)
		} else {
			t.devices[dn] = appendUniq(t.devices[dn], title)
		}
	}
}

// hit returns matching alert titles. User-scoped match wins; device-level match
// applies to every session on the device when the alert named no user.
func (t *targeting) hit(deviceName, user string) ([]string, bool) {
	dn := strings.ToLower(deviceName)
	if titles, ok := t.pairs[dn+"|"+strings.ToUpper(user)]; ok {
		return titles, true
	}
	if titles, ok := t.devices[dn]; ok {
		return titles, true
	}
	return nil, false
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

		titles, targeted := tgt.hit(v.deviceName, k.user)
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

		conf := map[string]int{"theoretical": 15, "likely": 45, "exposed": 70, "targeted": 95}[tier]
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
