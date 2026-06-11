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
		partitions   = flag.Int("partitions", 1, "Split each slice into this many device-hash partitions (run as separate queries) when a single day still exceeds the 100k-row cap; the summarize cardinality, not the time range, is what overflows")
		recentDays   = flag.Int("recent-days", 7, "A session is treated as plausibly live only if its last sign-in is within this many days")
		recurringMin = flag.Int("recurring-min", 5, "Sign-in count at/above which a session counts as recurring (raises confidence)")
		useAlerts    = flag.Bool("alerts", true, "Join MDE credential-theft alerts for the observed-targeting tier")
		queryPath    = flag.String("query", "", "Optional .kql file overriding the built-in session query ({{START}}/{{END}}/{{RECENT}} placeholders supported)")
		out          = flag.String("output", "azhassession.json", "Output OpenGraph JSON path")
		device       = flag.String("device", "", "Restrict collection to a single device by EntraIdDeviceId or DeviceName (case-insensitive) — for testing one device end to end")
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
	if *partitions < 1 {
		*partitions = 1
	}

	ctx := context.Background()
	now := time.Now().UTC()
	recentCutoff := now.AddDate(0, 0, -*recentDays)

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
	if *device != "" {
		sessionQuery = withDeviceFilter(sessionQuery, *device)
		fmt.Fprintf(os.Stderr, "restricting to device %q\n", *device)
	}

	// 1. Session evidence, sliced over the window and (optionally) partitioned by
	// device hash. Each (slice x partition) is one runHuntingQuery; the aggregator
	// merges them. A device lands in exactly one partition, so partitioning never
	// double-counts (unlike a time seam, which is why slices stay half-open).
	slices := buildSlices(now, *window, *sliceDays)
	fmt.Fprintf(os.Stderr, "running %d session slice(s) x %d partition(s) over a %dd window...\n", len(slices), *partitions, *window)
	agg := newAggregator(*device)
	capped := false
	for i, s := range slices {
		for p := 0; p < *partitions; p++ {
			q := withPartition(fill(sessionQuery, s.start, s.end, recentCutoff), p, *partitions)
			rows, err := gc.RunHuntingQuery(ctx, q)
			if err != nil {
				fatal(fmt.Sprintf("session slice %d partition %d", i+1, p), err)
			}
			if len(rows) >= 100000 {
				capped = true
				fmt.Fprintf(os.Stderr, "warning: slice %d partition %d hit the 100k row cap\n", i+1, p)
			}
			agg.add(rows)
		}
	}
	fmt.Fprintf(os.Stderr, "aggregated %d distinct device->user sessions\n", agg.count())
	if capped {
		// The summarize emits one row per distinct device->user pair, so the cap is
		// a cardinality limit, not a time-range one: shortening --slice-days below a
		// day is impossible and would not help. Split the device space instead.
		fmt.Fprintf(os.Stderr,
			"results were truncated: re-run with more --partitions (e.g. --partitions %d) to keep each query under 100k rows\n",
			*partitions*2)
	}

	// 2. Observed-targeting evidence from MDE alerts (single query, low volume).
	tgt := newTargeting()
	if *useAlerts {
		rows, err := gc.RunHuntingQuery(ctx, fill(builtinAlertQuery, now.AddDate(0, 0, -*window), now, recentCutoff))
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
	p, skipped, byTier := agg.payload(devMap, tgt, cfg, *window, now)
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

func fill(q string, start, end, recent time.Time) string {
	q = strings.ReplaceAll(q, "{{START}}", start.UTC().Format(time.RFC3339))
	q = strings.ReplaceAll(q, "{{END}}", end.UTC().Format(time.RFC3339))
	return strings.ReplaceAll(q, "{{RECENT}}", recent.UTC().Format(time.RFC3339))
}

// withDeviceFilter restricts the session query to one device for testing. It
// inserts a case-insensitive (=~) filter right after the table reference so the
// service only returns that device's sign-ins. The aggregator also filters by
// device, so this stays correct even for a custom --query that this insertion
// doesn't recognize; here it is just a volume optimization.
func withDeviceFilter(q, device string) string {
	if device == "" {
		return q
	}
	d := strings.ReplaceAll(device, `"`, `\"`)
	clause := fmt.Sprintf("\n| where EntraIdDeviceId =~ \"%s\" or DeviceName =~ \"%s\"", d, d)
	return strings.Replace(q, "EntraIdSignInEvents", "EntraIdSignInEvents"+clause, 1)
}

// withPartition restricts a slice query to one device-hash bucket so a single
// high-cardinality day can be collected as n smaller queries that each stay
// under the 100k-row cap. KQL hash(col, n) returns a value in [0, n), so the n
// buckets are disjoint and cover every device exactly once; the aggregator then
// merges the partitions back together. Like withDeviceFilter, the clause is
// inserted right after the table reference, so a custom --query that renames the
// table won't be partitioned.
func withPartition(q string, p, n int) string {
	if n <= 1 {
		return q
	}
	clause := fmt.Sprintf("\n| where hash(EntraIdDeviceId, %d) == %d", n, p)
	return strings.Replace(q, "EntraIdSignInEvents", "EntraIdSignInEvents"+clause, 1)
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
//
// Exposure counters are scoped to {{RECENT}} (now - recent-days), not the whole
// window, so the exposed tier reflects CURRENT feasibility: a session whose only
// unmanaged/noncompliant/risky sign-in was days ago but is clean now is not
// flagged exposed. SignIns/LastSeen stay window-wide (recurring is a persistence
// signal). {{RECENT}} is filled by the collector alongside {{START}}/{{END}}.
const builtinSessionQuery = `EntraIdSignInEvents
| where Timestamp >= datetime({{START}}) and Timestamp < datetime({{END}})
| where ErrorCode == 0
| where isnotempty(AccountObjectId) and isnotempty(EntraIdDeviceId)
| summarize LastSeen = max(Timestamp), SignIns = count(),
    Unmanaged = countif(IsManaged == 0 and Timestamp >= datetime({{RECENT}})),
    NonCompliant = countif(IsCompliant == 0 and Timestamp >= datetime({{RECENT}})),
    RiskHits = countif((RiskState in (4, 5) or RiskLevelAggregated >= 50) and Timestamp >= datetime({{RECENT}}))
    by AccountObjectId, AccountUpn, EntraIdDeviceId, DeviceName, DeviceTrustType`

// Observed targeting. MDE credential/token/cookie-theft alerts mapped to the
// device, and to the user when the alert names one. Tactics: T1539 steal web
// session cookie, T1528 steal app access token, T1550 use alternate auth
// material, T1003 OS credential dumping. AlertTimestamp is carried so the
// collector can require the alert to fall within the recency window before it
// elevates a session to the targeted tier.
const builtinAlertQuery = `let alerts = AlertInfo
| where Timestamp between (datetime({{START}}) .. datetime({{END}}))
| where Category == "CredentialAccess"
    or AttackTechniques has_any ("T1539", "T1528", "T1550", "T1003")
| project AlertId, AlertTitle = Title, Severity, AlertTimestamp = Timestamp;
let ev = AlertEvidence
| where Timestamp between (datetime({{START}}) .. datetime({{END}}))
| join kind=inner alerts on AlertId;
let devs = ev | where EntityType == "Device" and isnotempty(DeviceName)
| distinct AlertId, DeviceName, AlertTitle, Severity, AlertTimestamp;
let usrs = ev | where EntityType == "User" and isnotempty(AccountObjectId)
| distinct AlertId, AccountObjectId;
devs
| join kind=leftouter usrs on AlertId
| project DeviceName, AccountObjectId, AlertTitle, Severity, AlertTimestamp`
