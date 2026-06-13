# AZSessionHound

A BloodHound OpenGraph collector that produces the `AZHasSession` edge:
`AZDevice -[AZHasSession]-> AZUser`, the Entra-world equivalent of SharpHound's
`HasSession`. It surfaces the "harvestable token/cookie on a device leads to user
impersonation leads to Azure resource" path that Microsoft Security Exposure
Management shows today but AzureHound cannot, because AzureHound only collects the
configuration graph and never touches runtime state.

Once the edge lands, every existing AZ edge off the user node (AZHasRole,
AZMemberOf, AZUserAccessAdministrator, managed identity, etc.) carries the path to
the resource. The collector's only job is producing that one edge, with a
confidence that reflects how real the session actually is.

## Data source

Microsoft Defender XDR advanced hunting, via the Microsoft Graph
`POST /security/runHuntingQuery` endpoint. Chosen for upstreaming: AzureHound
already speaks Graph, so this is "add one scope plus one endpoint."

- `EntraIdSignInEvents` (replaced `AADSignInEventsBeta` on 2025-12-09; the device
  column was renamed `AadDeviceId` -> `EntraIdDeviceId`).
- `AlertInfo` + `AlertEvidence` for the targeting tier (same hunting scope).

## Confidence model

The edge is not binary. It carries a `tier`, an orderable `confidence` (heuristic
ordinal, not a probability), and an `evidence` array showing exactly what fired.

| tier          | meaning                                                        | base confidence    |
| ------------- | -------------------------------------------------------------- | ------------------ |
| `targeted`    | recent session + a recent MDE credential/token/cookie alert    | 80-95 by severity  |
| `exposed`     | recent session + a feasibility signal (see below)              | 70                 |
| `likely`      | recent session, clean posture, no corroboration                | 45                 |
| `theoretical` | session older than the recency window (probably dead)          | 15                 |

`+5` for recurring, `+5` for multiple exposure signals (capped at 99).

The `targeted` base tracks the strongest corroborating alert's severity, so a
confirmed high-severity theft outranks a low-severity heuristic hit: High `95`,
Medium `90`, Low `85`, Informational/unknown `80`. The chosen severity lands on
the edge's `severity` property.

**Recency gates everything.** A session whose last sign-in is older than
`--recent-days` (default 7) stays `theoretical` no matter what else fired, because
the token/cookie is most likely gone. The evidence tags are still recorded so the
history stays visible.

**Exposure / feasibility** comes for free from posture columns already in the
sign-in query, so this tier costs no extra query or license. The counters are
scoped to the recency window (`--recent-days`), so the tier reflects *current*
feasibility: a session whose only unmanaged/noncompliant/risky sign-in was days
ago but is clean now is not flagged exposed.

- `unmanaged` - recent sign-ins from a non-Intune-managed device (weaker protections)
- `noncompliant` - recent sign-ins from a non-compliant device
- `risky_signin` - Entra ID Protection flagged the recent sign-in or user as risky

**Observed targeting** comes from MDE's own alerts rather than reinventing theft
detection: alerts in `Category == "CredentialAccess"` or carrying tactics T1539
(steal web session cookie), T1528 (steal app access token), T1550 (use alternate
auth material), or T1003 (OS credential dumping), joined to the device by name and
to the user when the alert names one. The alert title(s) land in an `alerts`
property on the edge. Only alerts that fired **within the recency window**
corroborate a session: a theft alert from three weeks ago does not mark a session
that only became live yesterday as `targeted`. If the Defender services aren't
deployed the query just returns nothing and the collector continues without the
tier (`--alerts=false` skips it entirely).

## Prerequisites

- App registration, **application** permissions, admin-consented:
  - `ThreatHunting.Read.All` (covers the sign-in and alert queries)
  - `Device.Read.All` or `Directory.Read.All` (deviceId -> object id map)
- **Microsoft Entra ID P2** plus Defender XDR. P2 is the gate for
  `EntraIdSignInEvents`, which is why this collector is opt-in, not a default
  AzureHound step.

## Build and run

```
go mod tidy
go build -o sessionhound .
./sessionhound \
  --tenant <tenant-guid> \
  --app <client-id> \
  --secret <client-secret> \
  --window 14 \
  --recent-days 7 \
  --recurring-min 5 \
  --output azhassession.json
```

### Flags

| flag             | default            | meaning                                                                                  |
| ---------------- | ------------------ | ---------------------------------------------------------------------------------------- |
| `--tenant`       | *(required)*       | Entra tenant ID                                                                          |
| `--app`          | *(required)*       | App (client) ID with `ThreatHunting.Read.All` + `Device.Read.All` (application perms)    |
| `--secret`       | *(required)*       | Client secret                                                                            |
| `--window`       | `14`               | Lookback window in days (max 30, the advanced hunting retention)                         |
| `--slice-days`   | `0`                | Split the window into slices of this many days (`0` = single query) to stay under limits |
| `--partitions`   | `1`                | Split each slice into this many device-hash partitions when a single day still exceeds the 100k-row cap (see below) |
| `--recent-days`  | `7`                | A session is plausibly live only if its last sign-in is within this many days            |
| `--recurring-min`| `5`                | Sign-in count at/above which a session counts as recurring (raises confidence)           |
| `--alerts`       | `true`             | Join MDE credential-theft alerts for the observed-targeting tier (`--alerts=false` skips)|
| `--query`        | *(built-in)*       | Optional `.kql` file overriding the built-in session query (`{{START}}`/`{{END}}`/`{{RECENT}}` placeholders) |
| `--device`       | *(all devices)*    | Restrict collection to a single device by EntraIdDeviceId or DeviceName (case-insensitive) |
| `--output`       | `azhassession.json`| Output OpenGraph JSON path                                                               |

On large tenants add `--slice-days 1` to split the lookback and stay under the
per-query limits (30-day max range, 100k rows, 200s execution, ~45 calls/min).
The collector merges slices (max lastseen, summed counters) and backs off on
HTTP 429 using Retry-After.

The session query ends in a `summarize`, so its 100k-row cap is a limit on the
number of *distinct device->user pairs in the slice*, not on the time range. On a
very busy day a single 1-day slice can still overflow, and slicing finer than a
day is neither possible nor a fix. Use `--partitions N` to split the device space
into `N` hash buckets (`hash(EntraIdDeviceId, N)`), each collected as its own
query; a device lands in exactly one bucket, so partitioning never double-counts.
Double `N` until no query reports the 100k cap — the collector prints a suggested
value when it truncates.

To smoke-test the pipeline against one device, pass `--device` with either the
EntraIdDeviceId or the device name (case-insensitive):

```
./sessionhound --tenant ... --app ... --secret ... --device laptop-01
```

It pushes a `where` filter into the session query so the service only returns
that device's sign-ins, and the aggregator filters to it as well, so the output
contains just that device's edge(s).

The payload is **edges-only**. Each edge attaches to a built-in `AZDevice` /
`AZUser` node by object id (`match_by: "id"`), so **run AzureHound first** so
those real nodes exist for the edges to land on. The collector does *not* emit
stub AZ nodes: OpenGraph rejects nodes whose `kinds` overlap built-in kinds and
rejects a reserved `objectid` property, so a stub `AZUser`/`AZDevice` node would
fail ingest (and could never be a real, path-findable AZ node anyway). Casing
footgun: AzureHound stores Azure object ids uppercase and `match_by: "id"` matches
on that, so the tool uppercases ids. Verify casing in your tenant if edges fail to
attach.

## Querying it (Cypher-only for now)

Generic OpenGraph edges are available via Cypher search only; they are not used by
the pathfinding UI until `AZHasSession` is promoted to a native AZ kind. Rank
attack paths by the confidence the collector computed:

```cypher
// Highest-confidence routes from a stealable session to an Azure role
MATCH (d:AZDevice)-[s:AZHasSession]->(u:AZUser)-[:AZHasRole]->(role)
WHERE s.tier IN ['targeted', 'exposed']
RETURN d.name, u.name, role.name, s.tier, s.confidence, s.evidence, s.alerts
ORDER BY s.confidence DESC
```

## Freshness

Every edge carries `lastseen`, `collected`, and `windowdays`, and
`metadata.source_kind` is set so BloodHound tracks this as a distinct source and
re-ingest replaces it. Prefer scheduled re-imports. CE prune fallback:

```cypher
MATCH (:AZDevice)-[r:AZHasSession]->(:AZUser)
WHERE datetime(r.collected) < datetime() - duration({days: 14})
DELETE r
```

## Limitations

- A successful sign-in proves the user authenticated from the device in the
  window, not that a live token still sits there. Recency + recurring is a strong
  proxy for joined/hybrid PRT devices, not a guarantee.
- Shared / kiosk / VDI hosts fan out to many users. Filter on privileged users in
  Cypher rather than trusting raw fan-out.
- Targeting correlates alerts to sessions by `DeviceName`. If your Entra and MDE
  device names diverge (FQDN vs hostname), some targeted edges will fall back to
  device-level or be missed. A DeviceInfo-based DeviceId bridge is the more robust
  upgrade if you hit this.

---

## Proposing this to AzureHound

Two tracks, because collection and schema live in different repos.

1. **AzureHound (collection).** A new opt-in mode (e.g. `--collect sessions`).
   Reuse the existing Graph client and device enumeration; add only the
   `ThreatHunting.Read.All` scope and the `runHuntingQuery` calls. Fail gracefully
   when the scope or tables are absent so non-Defender / non-P2 tenants are
   unaffected.

2. **BloodHound (schema).** `AZHasSession` ships first as an OpenGraph custom
   kind. Propose promoting it to a native AZ edge so it gets an icon, traversal,
   and inclusion in curated Azure attack paths. That is the change that moves it
   out of Cypher-only and into pathfinding; it is a SpecterOps-side decision.
