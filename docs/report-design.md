# Report Subcommand Design

Status: implemented report contract; the initial design belongs to bead rust_agent_network_observer-35w.2.1. Report insight repairs are tracked in reality-check task .8; their independent companion remains a separate qualification gate.

## Session Discovery

`rano sessions` exposes the identities needed by report, export, diff and new-peer
baseline selection. It opens the history database read-only and reads each page
within one SQLite snapshot. It never migrates a history database or creates a
missing file.

| Flag | Behavior | Default |
|------|----------|---------|
| `--sqlite <path>` | Existing history database | `observer.sqlite` |
| `--limit <n>` | Page size, from 1 through 1000 | 20 |
| `--offset <n>` | Nonnegative offset after filtering | 0 |
| `--name <name>` | Exact, case-sensitive session name | no filter |
| `--json` | Machine-readable catalog, schema version 1.0 | false |
| `--color <auto\|always\|never>` | Pretty-output color policy | auto |
| `--no-color` | Disable pretty-output color | false |

The catalog unions nonempty run IDs from events and session metadata using binary
identity comparisons. Metadata-only sessions remain visible, including empty runs
and runs with complete persistence loss. Null and empty event identities are
counted separately across the entire database. Names filter before pagination;
the same name may identify several runs, whose full IDs remain individually
selectable. A name that looks like an option is still a literal option value.

Ordering uses normalized session start times, with a last-event fallback only for
runs without metadata. Unknown or invalid chronology sorts after known dates;
binary run ID descending breaks ties. A legacy run with any unparseable event
timestamp has an unknown last-event time. Recorded start/end strings are preserved
alongside `order_ts` and `order_basis` (`session_start`, `last_event`, or `unknown`).
An unfinished record is not proof of live process activity. Lifecycle is `legacy`
for an event-only run, `unknown` if metadata has no end-time column, `unfinished`
for a null end time, and `ended` when an end value is recorded.

JSON contains `sessions`, database-wide `unidentified_events`, and `meta` with
`limit`, `offset`, `count`, `truncated`, `next_offset`, `name_filter`,
`ordering: "recorded_time_desc_unknown_last"`,
`quality_validation: "recorded_receipts"`, and
`unidentified_events_scope: "database"`. Each session includes its full `run_id`,
optional `session_name`, `start_ts`, `end_ts`, `last_event_ts`, `order_ts`,
`order_basis`, `lifecycle`, `event_count`, and the report `quality` object.
`next_offset` is null on the final page. An empty page is a successful empty array.
Separate pages are separate snapshots, so inserts can shift offset pagination.

Quality validates the selected runs' recorded outcome receipts, preserving
degraded and unavailable accounting. It does not compare persisted receipts with
retained event counts; `report --run-id <id> --strict` performs that check.
Malformed receipts or duplicate selected metadata fail before any catalog output.
JSON preserves exact identifiers, while pretty output escapes terminal controls.

## CLI Design

### Focused Session Comparisons

`rano diff` accepts independent recorded-identity selectors for its old and new
sessions. `--old-pid` and `--new-pid` select primary owners, `--old-root-pid` and
`--new-root-pid` select recorded process trees, and `--old-observation-id` and
`--new-observation-id` select exact episode identities. `--old-process` and
`--new-process` select exact owner generations, while `--old-root-process` and
`--new-root-process` select exact root generations using `PID:START_TICKS` pairs.
Whole identity pairs retain the shared history selector's full unsigned range.
Repeated values use OR
within a selector and AND across selector kinds. Unselected sides retain their
whole-session scope. Separate sides allow corresponding trees to have different
PIDs between runs.

The existing history-selection schema and type rules apply before aggregation.
Domain counts, process names, provider counts, endpoint openings and endpoint
attribution groups all share the side's selection in the same database snapshot.
Sparse close classification still uses the episode's recorded opening evidence.
Quality receipts and strict retained-row checks always describe complete sessions.

When either selection is active, JSON adds `metric_scope` with value
`selected_events`, `event_filters` with `old` and `new` selection objects, and
`selected_event_counts` with the old/new number of retained event rows. These
counts include every selected event type and make empty selections visible.
Pretty output identifies both selections and counts. Unfiltered output retains
its previous schema.

### Report Invocation

```bash
# Show latest session report
rano report --latest

# Show specific session by run_id
rano report --run-id "1234-1705512345000"

# Show report for time range (UTC timestamps)
rano report --since "2026-01-17T00:00:00Z" --until "2026-01-18T00:00:00Z"

# Show report for relative time range
rano report --since "1h"    # last hour
rano report --since "24h"   # last 24 hours
rano report --since "7d"    # last 7 days

# Output format
rano report --latest --json

# Limit top-N entries in lists
rano report --latest --top 10

# Discover recorded owners and monitored roots before selecting a process tree
rano report --latest --processes --top 20

# Select the exact monitored-root generation found in that inventory
rano report --latest --root-process 1234:56789 --peers --alerts

# Specify SQLite file (if not default)
rano report --sqlite /path/to/rano.sqlite --latest
```

### Flag Summary

| Flag | Description | Default |
|------|-------------|---------|
| `--latest` | Report on most recent session | - |
| `--peers` | Rank attributed TCP and UDP peer openings in the selected window | false |
| `--processes` | Inventory stored primary owners and monitored-root generations | false |
| `--run-id <id>` | Report on specific session | - |
| `--since <ts>` | Start of time range (UTC or relative) | - |
| `--until <ts>` | End of time range (UTC, exclusive) | no upper bound |
| `--pid <pid>` | Select recorded primary owners (repeatable) | all |
| `--root-pid <pid>` | Select recorded monitored roots and their attributed children (repeatable) | all |
| `--process <pid:start>` | Select an exact recorded primary-owner generation (repeatable) | all |
| `--root-process <pid:start>` | Select an exact recorded monitored-root generation and its attributed children (repeatable) | all |
| `--observation-id <id>` | Select exact stored observation IDs (repeatable) | all |
| `--json` | Output as JSON | false |
| `--strict` | Require clean final observation and SQLite receipts and matching retained event counts for every selected session | false |
| `--top <n>` | Limit top-N entries | 10 |
| `--sqlite <path>` | SQLite database path | observer.sqlite |

### Mutual Exclusivity

- `--latest` and `--run-id` are mutually exclusive
- `--since`/`--until` can combine with neither (aggregate mode), `--run-id`, or
  `--latest` (filter within the selected session)

## Recorded Identity Selection

`--pid`, `--root-pid`, `--process`, `--root-process` and `--observation-id` select
stored events consistently with `rano export`. Repeated values within one
selector are OR'd; different selectors and the run/time filters are AND'd. Numeric PIDs must be positive
32-bit integers. Observation IDs are nonempty, case-sensitive exact text and
may themselves look like a CLI flag when supplied as that flag's value.

`--pid` uses the event's primary owner. It does not recursively inspect live
processes or match additional shared socket holders. `--root-pid` uses the
recorded monitored root in `ownership_json`, independently of optional ancestry
capture. It does not infer a root from an ancestry display path. A PID selection
includes all recorded generations of that PID within the selected runs/window;
an observation ID isolates the recorded socket episode and its associated alerts.

`--process PID:START_TICKS` selects the recorded primary-owner generation;
`--root-process PID:START_TICKS` selects the monitored-root generation, including
its attributed children. Obtain both values with `report --processes`.
`START_TICKS` is the recorded unsigned 64-bit kernel start value, not a UTC time;
zero is valid. Both components accept only decimal digits, and leading zeroes
normalize before comparison. The PID must be within `1..=4294967295` and the
start value within `0..=18446744073709551615`. Repeated selectors match whole
pairs: `--process 10:100 --process 20:200` cannot match `10:200` or `20:100`.
Different selector kinds still intersect, including a numeric PID selector and
a generation selector supplied together.

Generation selectors require text JSON object metadata whose integer primary
`pid` matches the independently stored positive integer event PID. Owner start
values and root start values must be decimal JSON strings in the `u64` range;
the root selector also requires a positive integer `root_pid`. Numeric or
boolean start values, wrongly typed PIDs, and malformed, mismatched, or absent
identity evidence cannot match.
An owner selection does not require a known root, and a root selection does not
require a known owner start value. Shared holders and ancestry paths provide no
substitute evidence. The same PID/start pair can occur in several sessions or
boots; use `--run-id` or `--latest` to limit the stored session as well.

Summary counts, close durations, provider diversity, hourly bins, domain/IP
rankings, ancestry openings, peer inventory and emitted-alert groups all use
the event selection. Event-peak reconstruction uses the same identities before
the start of the window to establish its opening balance. It never borrows an
unselected process's earlier opens to explain a selected close.

When selectors are present, JSON adds `meta.event_filters` with `pids`,
`root_pids` and `observation_ids` arrays, and reports
`meta.metric_scope="selected_events"`. Pretty output identifies the selection.
When used, generation selectors add `processes` and/or `root_processes` to that
object. Each entry is `{"pid":1234,"start_time":"56789"}`; start values remain
strings throughout normalization, filtering and output, including values above
SQLite's signed-integer range. These additional arrays are absent when their
respective selector is unused. CSV and JSONL export continue to contain only
selected event rows, without an added metadata row.
Default output remains unchanged when no identity selector is requested.
Session metadata, quality receipts and `alerts.session_totals` still cover the
full sessions selected by run and time. Neither ordinary nor strict mode lets
process filters conceal an unrelated failure in that same session scope.

Requested selectors require their corresponding archive columns: `pid`,
`ownership_json` or `observation_id`. Missing columns produce explicit errors;
ordinary legacy reports without those selectors remain available. Root matches
require valid object metadata containing an integer root PID. Missing, malformed,
string, floating-point and boolean root identities do not match. Values are
bound as SQL parameters rather than interpolated into query text.
Both generation selectors require `pid` and `ownership_json`; a legacy archive
with those columns but no complete requested generation returns an empty
selection. Process inventory and ordinary reports remain available without
requesting those selectors.

## Recorded Process Inventory

`--processes` adds a **Recorded process inventory** section and a JSON
`processes` object. It discovers owner and monitored-root identities for `--pid`,
`--root-pid`, `--process` and `--root-process` from the archive itself. It does not require
`--show-ancestry`, inspect live processes, expose command lines, or count
secondary shared socket holders as additional owners.

Every group is keyed by the stored run ID, primary owner PID, owner start value,
monitored-root PID and root start value, provider, and process name (`comm`).
Equal process names do not combine different recorded owners. PID reuse and
root-generation changes remain separate. An exec or attribution change can
produce several label groups for one process generation; `distinct_groups` is
not a count of unique running processes. `distinct_roots` counts only complete
`(run_id, root_pid, root_start_time)` identities, independently of their owners
and labels.

Ownership metadata must be a valid JSON object whose integer `pid` matches the
event's positive 32-bit owner PID. Root PIDs must also be positive 32-bit
integers. Start values must be decimal text within the full unsigned 64-bit
range. Leading zeroes are normalized; values remain JSON strings and never pass
through SQLite's signed integer conversion. These are recorded kernel generation
values, not UTC timestamps. Malformed, wrongly typed, or mismatched metadata
cannot establish a generation or root. An absent start value leaves
`identity_complete=false`; an absent root PID or root start value leaves
`root_identity_complete=false`. Partially known identities use JSON nulls for
their unavailable components. The inventory does not infer those components
from ancestry display strings.

Rows with a missing or empty run ID, or an unusable owner PID, remain in
`unattributed_events` and do not form groups. Anonymous histories cannot be
merged into an invented common session. Non-text imported run IDs cannot
establish an inventory identity either; the report's existing quality query
rejects such malformed run identities before producing output. A legacy
archive with a usable run and PID still supplies groups with unknown generations
and roots. Without the PID column, `available=false`, the counters are null, and
`groups` is empty.

When available, the section contains `total_events`, `attributed_events`,
`unattributed_events`, `identity_unknown_events`, `root_unknown_events`,
`distinct_groups`, `distinct_roots`, and `groups`. The first three counts reconcile
as `total_events = attributed_events + unattributed_events`. The two unknown
counts describe attributed events missing owner-generation or complete-root
evidence. These counters and distinct totals are computed before `--top` limits
the displayed groups; `--top 0` retains the totals with an empty list.

Each group includes its identity fields, provider, `comm`, completeness flags,
`events`, `connects`, `closes`, `domains`, `ips`, `alerts`, `first_event_ts`, and
`last_event_ts`. All stored event kinds contribute to `events`; only endpoint
connects and closes contribute to those respective counts. Known-domain and
peer-IP diversity use the same endpoint classification as ordinary reports,
excluding listeners, bound UDP sockets, absent peers, and synthesized threshold
alerts. `alerts` counts flagged rows and is null when the archive has no alert
column. This inventory uses event timestamps, independently of the optional
alert section's receipt-time window. First and last timestamps are normalized
UTC event times; both are null if any selected event in that group has an
unorderable timestamp. The inventory does not report current activity or infer
unobserved lifetimes.

Run, time, and recorded identity selectors apply before grouping. Sorting is by
connects descending, events descending, then binary run ID, numeric owner PID,
binary owner start text, numeric root PID, binary root start text, provider, and
process name. SQLite performs aggregation and limiting; Rust retains at most the
requested number of groups. Quality and session receipts retain the report's
full run/time scope. Reports without `--processes` keep their existing output.

## Time Range Semantics

### Timestamp Format

- The monitor stores RFC3339 UTC. Imported history may use known offsets; queries normalize to UTC rather than comparing raw text.
- CLI accepts:
  - RFC3339 format: `2026-01-17T12:34:56Z`
  - ISO-8601 date only: `2026-01-17` (interpreted as `2026-01-17T00:00:00Z`)
  - Relative duration: `1h`, `24h`, `7d`, `30m` (from now, going backwards)

### Range Semantics

- `--since`: **inclusive** (includes events at exact timestamp)
- `--until`: **exclusive** (excludes events at exact timestamp)
- This matches standard interval notation `[since, until)`

### Relative Time Parsing

```
1h   -> 1 hour ago
24h  -> 24 hours ago
7d   -> 7 days ago
30m  -> 30 minutes ago
```

## Report Sections

### Observation and Persistence Quality

All reports include a top-level `quality` object and an **Observation and
Persistence Quality** section in pretty output. Selection combines the distinct
run identities of filtered events with overlapping session metadata. This keeps
empty sessions and sessions that lost all their event rows visible.

| State | Meaning |
|-------|---------|
| `degraded` | At least one selected final receipt records failure. |
| `unknown` | A selected session lacks final accounting, or selected events lack run identity, and no available receipt records failure. |
| `no_recorded_failures` | All selected sessions have final receipts without recorded failure. |
| `no_selected_sessions` | The selection contains no sessions and no unidentified events. |

The scope is `full_sessions_overlapping_selection`. Event counts retain the
requested `[since, until)` filter; receipt counters cover their entire sessions.
Session metadata uses normalized UTC endpoints. If a finalized session's clock
moved backward, the earlier and later recorded endpoints conservatively bound
overlap; this is selection metadata rather than an elapsed-time measurement.
Unfinished sessions have an unknown end and remain explicitly unavailable.
An imported session with no known start can overlap any window. Its recorded end
alone cannot order both endpoints across a wall-clock correction. Selected reports
render missing start times as JSON `null` and skip the duration. When several
sessions exist and any start is missing, choose an explicit run ID because the
latest session cannot be established.

`sessions`, `degraded_sessions`, `unknown_sessions`, `unfinished_sessions`,
`legacy_sessions` and `unidentified_events` describe selection and availability.
Legacy identities are event run IDs with no matching session metadata. Older
session metadata without receipts counts as unknown. Degraded and unknown counts
can overlap when one final receipt records failure and another is unavailable.

The `sqlite` and `observation` objects each report `accounted_sessions`,
`unavailable_sessions` and `failed_sessions`. SQLite sums `observed`, `persisted`,
`queue_lost`, `write_lost` and `metadata_lost`; observation sums `polls`,
`incomplete_polls` and `observation_errors`. Unfinished sessions contribute no
final counters, even if an imported archive contains stale receipts for them.
All sums are checked for integer overflow. Readers reject contradictory SQLite
accounting, including unreconciled observed/persisted/lost totals or a false
`failed` flag alongside recorded loss. Detailed capture/PTR receipts remain in
the selected session object.

### Session Info (when --run-id or --latest)

```
Session: 1234-1705512345000
Started: 2026-01-17T12:34:56Z
Ended:   2026-01-17T14:00:00Z
Host:    myhost
User:    ubuntu
Patterns: claude, codex, gemini
Duration: 1h 25m 4s
```

Source: `sessions` table

For a selected session, observation quality comes from
`session_observation_outcomes`. Its final receipt is committed atomically with
the session end marker and `session_sqlite_outcomes`, after final capture/PTR
reconciliation. `polls` counts process/socket scans that reach the poll-validity
decision; `incomplete_polls` counts those with observation errors, and
`observation_errors` counts all errors across those polls. Later successful polls
do not erase earlier failures. `failed` also covers unhealthy capture and PTR
worker failure; unresolved/deferred PTR work is reported separately in its
existing health object. These counters also appear in the live final summary.

The JSON field `session.observation` contains those counters, `failed`, and
optional full `pcap`/`ptr` summary objects. Pretty reports display observation
quality separately from SQLite persistence. Legacy archives and unfinished
sessions return `null`, never an invented successful receipt. Readers validate
counter ranges, failure consistency and the health objects before rendering;
they do not migrate history. A clean observation receipt means no recorded
monitoring failures, not complete packet history or successful final stdout/file
delivery. It remains full-session metadata when report event metrics are filtered.

### Summary Statistics

```
Total events: 2414
Connects: 1234  Closes: 1180
Observed connect-close balance: 54
Observed event peak: 89 (max per-session stored episode balance)
Close durations: avg=45200.000ms max=332000ms samples=1180
```

Source: selected `events` rows. Total events include listener/bound-UDP lifetimes and synthesized alerts. Connects, closes, the connect-close balance, peak and duration aggregates describe peer-endpoint episodes only. A listener or unconnected UDP socket emits a `listen` or `bind` opening and a `close` ending; that ending does not consume a connection or supply a connection-duration sample. Duration aggregates include only nonnegative integer endpoint-close durations; missing samples are unavailable, distinct from measured zero. Full-session metadata counters do not replace filtered event totals.

Endpoint classification uses the stored event kind, peer port and socket ownership evidence. Explicit `remote_present=false`, `socket_kind=listener`/`bound_udp`, zero peer ports and invalid non-null ports exclude a row from endpoint metrics. Legacy schemas without ownership/port fields retain their connect/close semantics unless a stored unspecified peer address establishes that no endpoint was observed. Malformed optional ownership JSON falls back to the independent endpoint columns. The `provider_counts` and `session_summary` SQLite views use the same endpoint classification; opening a database for monitoring migrates earlier view definitions without changing its event rows.

The event peak orders endpoint connect/close rows by normalized UTC and then event ID (or SQLite rowid for tables without an ID). Earlier history establishes a window's opening balance. Aggregate reports take the maximum per session, never the sum of independent observers. This is an episode-ledger peak, not the monitor's reconciled poll-boundary peak or a reconstruction of unobserved network activity. Same-timestamp opens before closes can create a transient event-order peak. Unmatched closes, invalid timestamps, missing run identity/order or no selected endpoint events return a null peak and an explicit reason.

### Provider Breakdown

```
Provider    Connects  Closes  Domains  IPs
----------  --------  ------  -------  ---
anthropic      789     750       12     8
openai         345     330        8     4
google         100      95        5     3
unknown          0       5        2     2
```

Source: filtered event aggregates plus distinct known endpoint domains and peer IPs. Empty/unknown domains and absent-peer sentinels are excluded. The displayed table also includes all stored events, so it retains local socket observations and alerts even though they do not increase its connection counts or endpoint diversity.

Imported rows whose provider is SQL `NULL` join the literal `unknown` provider
group in the breakdown, hourly activity and domain rankings. Distinct counts
and provenance are computed across the combined group. Empty and custom provider
labels remain distinct, and provider grouping preserves stored letter case.

### Top Domains

```
Top Domains:
  1. api.anthropic.com        456 events  anthropic [sni]
  2. api.openai.com           234 events  openai [dns]
  ...
```

The actual output is one ranked list of endpoint domain/provider pairs, with observed attribution provenance and its endpoint-event count. Local-only socket records and synthesized threshold alerts do not enter this ranking. It orders by count descending, then domain and provider names, and applies one global `--top` limit.

Unresolved endpoint rows remain visible as the `unknown` domain group. They do
not increase the provider breakdown's distinct-known-domain count. Groups
with several provenance kinds are labeled `mixed`; an SNI observation does
not promote the other rows in the group to SNI evidence.

### Top IPs

```
Top IPs:
  1. 34.149.66.137            567 events
  2. 34.36.57.103             123 events
  ...
```

The actual output is one ranked list of peer IPs from endpoint events across selected providers, ordered by count descending and IP text ascending with a global `--top` limit. For multiple known domains on one IP, the alphabetically first is a deterministic display representative; it is not a claim that all events belong to that domain. Ancestry roots likewise count endpoint connect observations, omitting roots with no selected connection opening.

### Hourly Activity

```
Hourly Activity:
  2026-01-17T12:00:00Z  anthropic: 45, openai: 23
  2026-01-17T13:00:00Z  anthropic: 89, openai: 56
  ...
```

Source: filtered event timestamps normalized to UTC, then grouped into hour/provider bins. Single-hour activity is included. Unfiltered reports keep malformed-time rows in totals and expose their count in `unbucketed_events`; filtered queries refuse unorderable timestamps rather than assigning them to a window.

## Queries by Section

| Section | Query/View | Filters |
|---------|-----------|---------|
| Session Info | `sessions WHERE run_id = ?` | run_id |
| Summary | `SELECT COUNT(*) ... FROM events` | run_id or ts range |
| Provider Breakdown | filtered event aggregates and distinct endpoint domain/IP counts | run_id or ts range |
| Top Domains | filtered domain/provider aggregates with provenance | run_id or ts range |
| Top IPs | filtered peer-IP aggregates and deterministic domain representative | run_id or ts range |
| Hourly Activity | normalized UTC hour/provider event aggregates | run_id or ts range |

Report queries use inline aggregates within one read transaction, so every section shares a consistent snapshot. Session metadata remains full-session; JSON labels `metric_scope` (`selected_window` or `selected_sessions`) and `session_metadata_scope` (`full_session`). Time filters use strict normalized comparisons:

```sql
-- Provider counts for time range
SELECT provider,
       COUNT(*) AS events,
       SUM(CASE WHEN event='connect' THEN 1 ELSE 0 END) AS connects,
       SUM(CASE WHEN event='close' THEN 1 ELSE 0 END) AS closes
FROM events
WHERE rano_utc(ts) >= rano_utc(?) AND rano_utc(ts) < rano_utc(?)
GROUP BY provider;
```

## Compatibility Behavior

### Missing Tables/Views

1. Check schema on connect:
   ```sql
   SELECT name FROM sqlite_master WHERE type='table' AND name='events';
   SELECT name FROM sqlite_master WHERE type='view' AND name='provider_counts';
   ```

2. If `events` table missing: error with clear message
   ```
   Error: SQLite file does not contain rano event data
   ```

3. If views missing but `events` exists: warn; report sections use inline queries
   ```
   Warning: SQLite views not found, using fallback queries
   ```

### Schema Version

Future: add `schema_version` to sessions or separate metadata table. For now, assume compatible if `events` table has expected columns.

## JSON Output Format

### Stable Keys (schema version 2.0)

Shape outline; ellipses stand for data objects, not literal JSON values.

```json
{
  "hourly_activity": [...],
  "unbucketed_events": 0,
  "meta": {...},
  "providers": [...],
  "quality": {...},
  "session": {...},
  "summary": {...},
  "top_domains": [...],
  "top_ips": [...],
  "ancestry_roots": [...]
}
```

### Session Object

```json
{
  "session": {
    "connects": 1234,
    "closes": 1180,
    "end_ts": "2026-01-17T14:00:00Z",
    "host": "myhost",
    "observation": {
      "polls": 512,
      "incomplete_polls": 0,
      "observation_errors": 0,
      "failed": false,
      "pcap": null,
      "ptr": null
    },
    "patterns": "claude, codex, gemini",
    "run_id": "1234-1705512345000",
    "start_ts": "2026-01-17T12:34:56Z",
    "user": "ubuntu"
  }
}
```

### Summary Object

```json
{
  "summary": {
    "active": 54,
    "avg_duration_ms": 45200,
    "closes": 1180,
    "connects": 1234,
    "max_duration_ms": 332000,
    "peak_active": 89,
    "duration_samples": 1180,
    "total_events": 2414,
    "peak_basis": "max_per_session_stored_episode_balance",
    "peak_order": "utc_then_event_id_or_rowid",
    "peak_unavailable_reason": null
  }
}
```

### Provider Breakdown Array

```json
{
  "providers": [
    {
      "closes": 750,
      "connects": 789,
      "events": 1539,
      "domains": 12,
      "ips": 8,
      "provider": "anthropic"
    }
  ]
}
```

### Top Domains/IPs Arrays

```json
{
  "top_domains": [
    {"domain": "api.anthropic.com", "events": 456, "provider": "anthropic", "source": "sni"}
  ],
  "top_ips": [
    {"events": 567, "ip": "34.149.66.137", "domain": "api.anthropic.com"}
  ]
}
```

### Hourly Activity Array

```json
{
  "hourly_activity": [
    {
      "hour": "2026-01-17T12:00:00Z",
      "providers": {"anthropic": 45, "google": 10, "openai": 23}
    }
  ]
}
```

## Deterministic Ordering

- Provider breakdown: event count descending, then provider name ascending
- Top domains/IPs: by event count DESC, then alphabetically
- Hourly activity: chronological (ASC by hour)
- JSON section keys: fixed schema order; hourly provider keys: alphabetical

## Disposition of the Initial Insight Promises

Close-duration average/maximum and sample counts, provider domain/IP diversity,
UTC hourly activity and stored-event peaks are implemented in the current
source. Their filtered/snapshot semantics and unavailable cases are described
above. Reality-check task .8's author evidence is separate from its open
independent companion .25; implementation presence is not qualification.

Report `summary.active` is the selected connect-minus-close ledger balance,
which may be negative in a close-only window. A held socket can remain in that
history after the observer exits; `status` uses separately validated freshness
and returns zero current activity for an ended session. No report infers
network episodes missing from polling or supplies packet/TLS payload analysis.
With `--alerts`, the report includes stored, emitted alerts grouped by kind
and severity. Each flagged event contributes once, including alerts attached
to opening and closing observations and separate threshold rows. Session and
time filters apply to the alert's emission timestamp. The first domain match
can arrive after the original opening event. Its run participates in the
quality section even if the opening occurred outside the window.

JSON `alerts` contains `available`, `total`, `event_time_fallbacks` and
`groups` sorted by count descending, then kind and severity. A missing
receipt field is shown as `unclassified`. An unusable emission timestamp
falls back to the stored event time and increments `event_time_fallbacks`.
An archive without the alert flag column reports `available: false` and
null stored counts. Suppressed alerts have no stored emission to count.

The separate `alerts.session_totals` object sums the monitor's final
`emitted` and `suppressed` counters over entire overlapping sessions.
It reports `accounted_sessions` and `unavailable_sessions`. Both totals
are null if none of the sessions supplied measurements. For example,
a session that emitted two alerts before midnight and suppressed one
repeat can contribute zero stored alerts to a window starting at midnight
while still contributing two emissions and one suppression to session totals.

The monitor writes `sessions.alerts_emitted` and `sessions.alerts_suppressed`
in the same transaction as its final observation and SQLite outcomes.
Migration leaves both columns null for older sessions. Strict history
readers compare independently recorded emissions to all flagged rows for
each measured session. A damaged receipt or an observation ID mismatch
also fails verification. The check permits a later hostname and emission
time on an earlier opening and an absent observation ID on a threshold
alert. The counters alone cannot detect every substitution.

Session `diff` domain changes compare only attributed endpoint events. Missing,
empty and `unknown` hostnames, local socket lifetimes and synthesized threshold
alerts cannot create a hostname delta. Its process and provider comparisons
continue to describe all stored event activity, including local sockets.

Peer comparisons count only stored `connect` rows with a usable TCP or UDP
peer. Each opening contributes once to a peer total and once to the group
identified by that peer, provider and process name. The two comparisons use
the same snapshot and apply the percentage threshold independently. For
example, a process switching from one peer to another can appear in
`endpoint_attribution_changes` even when another process made the opposite
switch and `remote_endpoints.changes` is empty. Unknown labels stay visible
as `unknown`. Different executables can share the same labels. The counts
can include accepted connections.

### Peer inventory

The optional `peers` section uses the same opening query as session comparison
and live peer alerts. It applies the report's run and UTC filters to the time
of each opening. An opening before the window contributes nothing even if its
close or a related alert falls inside the window. Aggregate reports combine
matching groups across selected runs. Each recorded opening contributes once.

`classified` counts openings with usable TCP or UDP peer evidence and
`unclassified` counts excluded connect rows. `distinct_groups` counts the
provider, process name, transport, canonical IP and port combinations. The
global `--top` limit applies after merging equivalent addresses. Counts are
descending with ties ordered by protocol, socket address, provider and process
name. An available empty result has zero counts. Without the required columns,
`available` is false, counts are null and `groups` is empty. The optional
query retains counts proportional to the number of distinct groups.

## Error Cases

| Condition | Behavior |
|-----------|----------|
| SQLite file not found | Error: "SQLite file not found: {path}" |
| No events table | Error: "Database does not contain rano data" |
| No matching sessions | Error: "No sessions found matching criteria" |
| Invalid time format | Error: "Invalid timestamp format: {value}" |
| Both --latest and --run-id | Error: "--latest and --run-id are mutually exclusive" |
