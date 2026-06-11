package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	var (
		tenant       = flag.String("tenant", "", "Entra tenant ID")
		appID        = flag.String("app", "", "App (client) ID with ThreatHunting.Read.All + Device.Read.All (application perms)")
		secret       = flag.String("secret", "", "Client secret")
		window       = flag.Int("window", 14, "Lookback window in days (max 30, the advanced hunting retention)")
		sliceDays    = flag.Int("slice-days", 0, "Split the window into slices of this many days (0 = single query) to stay under the 100k-row / 200s-per-query limits")
		recentDays   = flag.Int("recent-days", 7, "A session is treated as plausibly live only if its last sign-in is within this many days")
		recurringMin = flag.Int("recurring-min", 5, "Sign-in count at/above which a session counts as recurring (raises confidence)")
		useAlerts    = flag.Bool("alerts", true, "Join MDE credential-theft alerts for the observed-targeting tier")
		queryPath    = flag.String("query", "", "Optional .kql file overriding the built-in session query ({{START}}/{{END}} placeholders supported)")
		out          = flag.String("output", "azhassession.json", "Output OpenGraph JSON path")
		emitNodes    = flag.Bool("emit-nodes", true, "Emit stub AZUser/AZDevice nodes so edges resolve even if AzureHound has not run")
	)
	flag.Parse()

	if *tenant == "" || *appID == "" || *secret == "" {
		fmt.Fprintln(os.Stderr, "tenant, app and secret are required")
		os.Exit(2)
	}
	if *window > 30 {
		fmt.Fprintln(os.Stderr, "window capped at 30 days (advanced hunting retention)")
		*window = 30
	}

	ctx := context.Background()
	now := time.Now().UTC()

	gc, err := newGraphClient(ctx, *tenant, *appID, *secret)
	if err != nil {
		fatal("auth", err)
	}

	sessionQuery := builtinSessionQuery
	if *queryPath != "" {
		b, err := os.ReadFile(*queryPath)
		if err != nil {
			fatal("read query", err)
		}
		sessionQuery = string(b)
	}

	// 1. Session evidence, sliced over the window.
	slices := buildSlices(now, *window, *sliceDays)
	fmt.Fprintf(os.Stderr, "running %d session slice(s) over a %dd window...\n", len(slices), *window)
	agg := newAggregator()
	for i, s := range slices {
		rows, err := gc.RunHuntingQuery(ctx, fill(sessionQuery, s.start, s.end))
		if err != nil {
			fatal(fmt.Sprintf("session slice %d", i+1), err)
		}
		if len(rows) >= 100000 {
			fmt.Fprintf(os.Stderr, "warning: slice %d hit the 100k row cap, results may be truncated. Lower --slice-days.\n", i+1)
		}
		agg.add(rows)
	}
	fmt.Fprintf(os.Stderr, "aggregated %d distinct device->user sessions\n", agg.count())

	// 2. Observed-targeting evidence from MDE alerts (single query, low volume).
	tgt := newTargeting()
	if *useAlerts {
		rows, err := gc.RunHuntingQuery(ctx, fill(builtinAlertQuery, now.AddDate(0, 0, -*window), now))
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: alert query failed (%v); continuing without targeting tier\n", err)
		} else {
			tgt.add(rows)
			fmt.Fprintf(os.Stderr, "loaded targeting from %d alert-device rows\n", len(rows))
		}
	}

	// 3. Resolve Entra deviceId -> object id.
	fmt.Fprintln(os.Stderr, "building deviceId -> object id map...")
	devMap, err := gc.DeviceMap(ctx)
	if err != nil {
		fatal("device map", err)
	}
	fmt.Fprintf(os.Stderr, "mapped %d devices\n", len(devMap))

	cfg := tierConfig{recentDays: *recentDays, recurringMin: int64(*recurringMin)}
	p, skipped, byTier := agg.payload(devMap, tgt, cfg, *emitNodes, *window, now)
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "skipped %d sessions with no matching Entra device object\n", skipped)
	}

	if err := writePayload(*out, p); err != nil {
		fatal("write", err)
	}
	fmt.Fprintf(os.Stderr, "wrote %d AZHasSession edges to %s\n", len(p.Graph.Edges), *out)
	fmt.Fprintf(os.Stderr, "  tiers: targeted=%d exposed=%d likely=%d theoretical=%d\n",
		byTier["targeted"], byTier["exposed"], byTier["likely"], byTier["theoretical"])
}

func fatal(stage string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", stage, err)
	os.Exit(1)
}

func fill(q string, start, end time.Time) string {
	q = strings.ReplaceAll(q, "{{START}}", start.UTC().Format(time.RFC3339))
	return strings.ReplaceAll(q, "{{END}}", end.UTC().Format(time.RFC3339))
}

// slice is a half-open time window [start, end).
type slice struct{ start, end time.Time }

func buildSlices(now time.Time, windowDays, sliceDays int) []slice {
	start := now.AddDate(0, 0, -windowDays)
	if sliceDays <= 0 || sliceDays >= windowDays {
		return []slice{{start: start, end: now}}
	}
	var out []slice
	step := time.Duration(sliceDays) * 24 * time.Hour
	for cur := start; cur.Before(now); cur = cur.Add(step) {
		end := cur.Add(step)
		if end.After(now) {
			end = now
		}
		out = append(out, slice{start: cur, end: end})
	}
	return out
}

// Session evidence. Gate on a present EntraIdDeviceId (device identity exists in
// Entra, so it is PRT-eligible). Exposure counters come from posture columns in
// this same table, so the exposed tier costs no extra query or license.
//
// The time filter is half-open [START, END): adjacent slices share a boundary
// instant, and KQL `between` is inclusive on both ends, so `between` would count
// a sign-in landing exactly on a boundary in both slices and double its counters
// after the aggregator sums them. Keep this half-open if you override the query.
const builtinSessionQuery = `EntraIdSignInEvents
| where Timestamp >= datetime({{START}}) and Timestamp < datetime({{END}})
| where ErrorCode == 0
| where isnotempty(AccountObjectId) and isnotempty(EntraIdDeviceId)
| summarize LastSeen = max(Timestamp), SignIns = count(),
    Unmanaged = countif(IsManaged == 0),
    NonCompliant = countif(IsCompliant == 0),
    RiskHits = countif(RiskState in (4, 5) or RiskLevelAggregated >= 50)
    by AccountObjectId, AccountUpn, EntraIdDeviceId, DeviceName, DeviceTrustType`

// Observed targeting. MDE credential/token/cookie-theft alerts mapped to the
// device, and to the user when the alert names one. Tactics: T1539 steal web
// session cookie, T1528 steal app access token, T1550 use alternate auth
// material, T1003 OS credential dumping.
const builtinAlertQuery = `let alerts = AlertInfo
| where Timestamp between (datetime({{START}}) .. datetime({{END}}))
| where Category == "CredentialAccess"
    or AttackTechniques has_any ("T1539", "T1528", "T1550", "T1003")
| project AlertId, AlertTitle = Title, Severity;
let ev = AlertEvidence
| where Timestamp between (datetime({{START}}) .. datetime({{END}}))
| join kind=inner alerts on AlertId;
let devs = ev | where EntityType == "Device" and isnotempty(DeviceName)
| distinct AlertId, DeviceName, AlertTitle, Severity;
let usrs = ev | where EntityType == "User" and isnotempty(AccountObjectId)
| distinct AlertId, AccountObjectId;
devs
| join kind=leftouter usrs on AlertId
| project DeviceName, AccountObjectId, AlertTitle, Severity`
