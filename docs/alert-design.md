> **As-built note (updated 2026-10-14):** The `alerts` table, its views, and `--alert-domain-regex`
> below were NOT implemented. Alerts denormalize onto `events.alert=1` with an
> immutable `events.alert_json` receipt (see README), and
> domain matching uses the in-tree glob matcher only. Thresholds fire at `>=` the value.
> JSON alerts go to stdout (interleaved with events); pretty alerts to stderr.
> Concurrent endpoint thresholds run after each complete poll reconciles opens
> and closes, using `stats.active` and `stats.active_per_provider`. Lifetime
> provider totals are separate. Local-only listeners/bound UDP do not count
> toward connection thresholds. Incomplete polls preserve uncertain episodes
> without evaluating thresholds, consuming cooldowns or increasing the peak;
> these decisions resume after a complete valid poll. Per-endpoint alerts can
> still use endpoints actually observed during a partial poll.
> Ongoing breaches and re-crossings can emit
> again after cooldown. `--alert-duration-ms` evaluates a closing endpoint
> episode. The separate `--alert-active-duration-ms` rule evaluates positively
> observed held endpoints and can repeat after its own per-episode cooldown.
> The remainder preserves the original design, including explicitly excluded
> regex/schema/dependency proposals and illustrative code. The as-built notes
> and compiled CLI define the implemented contract. Task .11's independent
> verification and whole-project qualification remain open.

## Grace for unresolved hostnames

`--alert-unknown-grace-ms <N>` / `alert_unknown_grace_ms` accepts a nonnegative
u64 millisecond delay. It modifies the `--alert-unknown-domain` rule without
enabling it on its own. Zero is the default and preserves immediate checks.
The first positive TCP or connected-UDP socket observation at or after N ms
from the episode's monotonic opening instant makes an unnamed episode eligible.
No DNS call runs synchronously, and expiry does not claim resolution failed:
pending/deferred work and unavailable evidence are still unnamed at that time.

Only an actual sample can mature a positive grace period. A failed poll's
retained socket, close reconciliation, `--once` finalization and shutdown do
not create that sample. Names acquired before eligibility suppress unknown
alerts; primary-domain and candidate rules remain independent. No check applies
to listeners or unconnected UDP binds. Each episode consumes one eligible
unknown check, even when its per-IP cooldown suppresses emission. This adds one
boolean to active socket state, with no lifetime map of retired observations.

Emitted `unknown_domain` JSON includes `grace_ms` and the sampled monotonic
`observed_duration_ms` (null when no age was used for an immediate reconciliation
check). The first late receipt may flag the unflagged original opening; an
already flagged opening keeps its immutable receipt and the new alert gets its
own associated row. Alert rows do not add connection or close-duration samples.
The shared configuration parser supplies validation, preset/CLI precedence and
effective-config rendering. `--no-alerts` disables this rule as usual.

## Live hostname comparison

`--alert-new-domain <session>` and `alert_new_domain` load a fixed read-only
snapshot before monitoring. Full-session observation/persistence receipts and
retained event counts must pass strict verification. Every endpoint opening
must supply a usable peer and an attributed primary hostname with consistent
source/scope metadata. Ambiguous or incomplete DNS used as primary evidence,
missing provenance, unfinished/degraded sessions and malformed names are rejected; a healthy empty
baseline is valid. The transaction closes before polling, and later writes to
the archive cannot change the loaded set.

Membership uses `(provider, process name, normalized hostname)`. DNS ASCII case
and a single terminal root dot normalize; provider/process labels retain their
stored case. IP, port, PID and transport do not affect membership. Literal IPs,
the unknown sentinel, empty/invalid labels and non-ASCII names do not qualify.
Internationalized hostnames can use their DNS ASCII form.

Opening and late-correction paths evaluate the rule independently of existing
alerts. Live evidence must be the selected SNI/DNS/PTR primary hostname with the
corresponding socket-tuple, host-IP or reverse-IP scope. A candidate list cannot
establish membership or a new-domain alert. Unresolved evidence waits for an
actual primary name. PTR remains reverse-IP evidence; no source is promoted to
application-request proof.

The last checked primary key is retained only for each active observation and
removed at retirement. Owner/capture updates, unchanged final reconciliation and
zero cooldown cannot repeat an unchanged primary key. A process-name change on
a still-held socket rechecks its hostname in the new group. Distinct observations
share the provider/process/hostname cooldown. A changed hostname on the same
observation can warn, and a known hostname at another endpoint stays known.

The first emission may occupy the original opening receipt. Simultaneous or
later alerts use associated rows so earlier payloads remain immutable. JSON
`new_domain` receipts contain `baseline_run_id`, `normalized_domain` and
`baseline_scope="provider_process_hostname"` alongside the actual primary name,
source and observation identity. Existing report groups, alert exports and final
emitted/suppressed counters include the new kind. Memory scales with distinct
baseline keys and currently active observations; there is no baseline-learning
or file/database access in a monitor poll.

## Watched DNS candidates

`--alert-domain` also checks every retained, unexpired DNS candidate for a
positively observed peer IP. The eight names sampled in ownership metadata do
not limit matching. When a matching candidate differs from the socket's
selected hostname, `dns_candidate_match` emits a warning with
`candidate_scope: "host-ip"`. This is evidence that a captured DNS answer
associated the watched name with the peer IP. It does not establish that the
monitored process queried or contacted that hostname. Independent SNI or PTR
attribution remains unchanged, and the primary `domain_match` rule keeps its
existing behavior.

The immutable receipt includes `candidate_domain`, `pattern`, the candidate's
original capture time and live/offline kind, retained candidate count,
sampled count, sample truncation and cache incompleteness. Expired answers and
answers captured after the socket's last positive sample cannot contribute.
Late capture delivery at close or shutdown uses that same historical boundary.
An unavailable capture cache supplies no candidate warning or completeness
claim. Cache eviction may discard a matching candidate; `dns_incomplete`
continues to expose that limitation.

As with the primary-domain rule, the first matching configured glob is used
for each candidate. Cooldown is independent of primary-domain alerts and uses
the canonical peer IP, candidate hostname and matched pattern. Positive polls
can warn again after the cooldown. Close and shutdown reconciliation inspect
only DNS evidence delivered since that observation's last candidate check;
an unchanged cache cannot duplicate a warning, even with cooldown zero.
One generation watermark per active observation is removed at retirement;
the observer does not retain per-socket lists of candidate names.
Local-only listeners/bound UDP do not participate. Every emission
gets a separate `event='alert'` row sharing the observation ID, preserving
simultaneous primary, unknown-domain, new-peer and duration receipts without
inventing another opening. The usual emitted/suppressed and SQLite delivery
counters include these warnings. Reports group the new kind automatically;
exports can select `alert_candidate_domain`, `alert_candidate_scope` and
`alert_pattern`. Export `--domain` keeps its primary-hostname semantics: the
immutable receipt's hostname in `--alerts` mode, and the event's current
hostname otherwise. It does not match the separate candidate fields.

## Live peer comparison

`--alert-new-peer <session>` or `alert_new_peer` resolves a run ID or
unambiguous name before opening a new session. The monitor validates
receipts and retained observations, then reads peer openings in the same
read-only transaction. The snapshot closes before polling. A set holds
one key per distinct provider, process name, protocol and canonical remote
address with port. Both the baseline and the session comparison use the
same query. Matching excludes local-only sockets and is independent of
DNS, local port and PID. Memory scales with distinct baseline keys.

Each unseen opening can emit a `new_peer` warning. Cooldown uses the entire
key. The first alert is stored on the opening, and a simultaneous additional
alert uses a separate row with the same observation ID. The additional row
counts toward SQLite delivery and report alert totals without counting as
another opening. A later hostname correction preserves all prior receipts.

## Live duration comparison

`--alert-active-duration-ms <N>` and `alert_active_duration_ms` require a
positive integer threshold. At the end of each poll, the rule checks only
endpoint episodes positively observed in that poll. A missing owner's retained
socket cannot establish a current breach. Unrelated visibility failures do
not invalidate positive evidence for another endpoint.

Elapsed time comes from the episode's monotonic opening instant. The boundary
is strictly greater than N milliseconds, matching the close-duration rule.
TCP and connected UDP endpoints participate; listeners and bound UDP sockets
do not. This measures a sampled episode, not an inferred original network
lifetime or uninterrupted visibility.

The `active_duration` alert kind has a distinct cooldown signature containing
the episode's unique observation ID. Ongoing breaches may repeat after the configured
cooldown; they cannot suppress `long_duration` receipts at closure. Every
emission becomes a separate connection-associated alert row with its original
observation ID. The elapsed measurement remains inside the alert receipt,
leaving event `duration_ms` null so live warnings do not become close-duration
samples. Receipt counts and SQLite delivery accounting include every emission.

# Alert System Design

Status: design for bead bd-1jj (parent: bd-2iu)

## Overview

The alert system transforms rano from a passive observer into an active monitoring tool. Users can set thresholds and pattern matches to be notified when suspicious or notable network activity occurs, without watching output constantly.

## CLI Design

```bash
# Supported domain pattern alerts (glob)
rano --alert-domain "*.evil.com"
rano --alert-domain "malware*" --alert-domain "*.suspicious.io"
# Historical proposal only, not accepted: --alert-domain-regex

# Connection count thresholds
rano --alert-max-connections 100
rano --alert-max-per-provider 50

# Duration threshold (flag long-lived connections)
rano --alert-duration-ms 30000

# Unknown domain alert (unresolved reverse DNS)
rano --alert-unknown-domain

# Alert output options
rano --alert-bell              # Ring terminal bell on alert
rano --alert-cooldown-ms 5000  # Suppress duplicate alerts within window
```

### Flag Summary

| Flag | Description | Default |
|------|-------------|---------|
| `--alert-domain <pattern>` | Glob pattern for domains to alert on (repeatable) | - |
| `--alert-domain-regex <regex>` | Historical proposal; unimplemented | - |
| `--alert-max-connections <n>` | Alert when concurrently observed endpoints reach N (`>= N`) | - |
| `--alert-max-per-provider <n>` | Alert when one provider reaches N concurrently observed endpoints (`>= N`) | - |
| `--alert-duration-ms <ms>` | Alert when an endpoint closes with duration greater than N ms | - |
| `--alert-unknown-domain` | Alert on connections to unresolved domains | false |
| `--alert-bell` | Ring terminal bell on alerts | false |
| `--alert-cooldown-ms <ms>` | Suppress duplicate alerts within window | 10000 |
| `--no-alerts` | Disable all alerting (useful with config file) | false |

### Config File Support

```ini
# ~/.config/rano/config.conf
alert_domain=*.evil.com,malware*
# Historical proposal only, not a supported key: alert_domain_regex
alert_max_connections=100
alert_max_per_provider=50
alert_duration_ms=30000
alert_unknown_domain=true
alert_bell=false
alert_cooldown_ms=10000
```

## Data Structures

### AlertConfig Struct

```rust
#[derive(Clone, Debug)]
struct AlertConfig {
    /// Glob patterns for domain matching (case-insensitive)
    domain_patterns: Vec<String>,

    /// Compiled regex patterns for domain matching
    domain_regexes: Vec<Regex>,

    /// Alert when total active connections exceed this
    max_connections: Option<u64>,

    /// Alert when any single provider exceeds this
    max_per_provider: Option<u64>,

    /// Alert on connections longer than this (milliseconds)
    duration_threshold_ms: Option<u64>,

    /// Alert on connections with unresolved domain
    alert_unknown_domain: bool,

    /// Ring terminal bell on alert
    bell: bool,

    /// Cooldown between duplicate alerts (milliseconds)
    cooldown_ms: u64,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            domain_patterns: Vec::new(),
            domain_regexes: Vec::new(),
            max_connections: None,
            max_per_provider: None,
            duration_threshold_ms: None,
            alert_unknown_domain: false,
            bell: false,
            cooldown_ms: 10_000,
        }
    }
}
```

### Alert Event Structure

```rust
#[derive(Clone, Debug)]
enum AlertKind {
    /// Domain matched a pattern
    DomainMatch { pattern: String },

    /// Total connections exceeded threshold
    MaxConnections { current: u64, threshold: u64 },

    /// Provider connections exceeded threshold
    MaxPerProvider { provider: Provider, current: u64, threshold: u64 },

    /// Connection exceeded duration threshold
    LongDuration { duration_ms: u64, threshold_ms: u64 },

    /// Connection to unresolved domain
    UnknownDomain,
}

#[derive(Clone, Debug)]
struct Alert {
    /// When the alert was triggered
    ts: SystemTime,

    /// Type of alert
    kind: AlertKind,

    /// Severity level
    severity: AlertSeverity,

    /// Associated connection (if applicable)
    conn_key: Option<ConnKey>,

    /// Associated connection info
    conn_info: Option<ConnInfo>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlertSeverity {
    Warning,  // Yellow - approaching threshold, unknown domain
    Critical, // Red - threshold exceeded, domain match
}
```

### Alert State Tracking (Cooldown)

```rust
#[derive(Debug)]
struct AlertState {
    /// Last alert time per alert signature
    last_alert: HashMap<AlertSignature, SystemTime>,

    /// Total alerts triggered this session
    alert_count: u64,

    /// Alerts suppressed due to cooldown
    suppressed_count: u64,
}

/// Unique signature for deduplication
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
enum AlertSignature {
    DomainMatch { domain: String, pattern: String },
    MaxConnections,
    MaxPerProvider { provider: Provider },
    LongDuration { conn_key: ConnKey },
    UnknownDomain { remote_ip: IpAddr },
}
```

## SQLite Schema Extension

### Alerts Table

```sql
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    run_id TEXT,
    kind TEXT NOT NULL,           -- 'domain_match', 'max_connections', 'max_per_provider', 'long_duration', 'unknown_domain'
    severity TEXT NOT NULL,       -- 'warning', 'critical'
    pattern TEXT,                 -- For domain_match: the pattern that matched
    threshold INTEGER,            -- For thresholds: the configured limit
    actual INTEGER,               -- For thresholds: the actual value
    provider TEXT,                -- For max_per_provider
    duration_ms INTEGER,          -- For long_duration
    -- Connection details (nullable, may not apply to all alert types)
    pid INTEGER,
    comm TEXT,
    proto TEXT,
    local_ip TEXT,
    local_port INTEGER,
    remote_ip TEXT,
    remote_port INTEGER,
    domain TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_run_id ON alerts(run_id);
CREATE INDEX IF NOT EXISTS idx_alerts_kind ON alerts(kind);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
```

### Alert Views

```sql
-- Alert counts by kind
CREATE VIEW IF NOT EXISTS alert_counts AS
    SELECT kind, severity, COUNT(*) as count
    FROM alerts
    GROUP BY kind, severity
    ORDER BY count DESC;

-- Alert timeline (hourly buckets)
CREATE VIEW IF NOT EXISTS alert_timeline AS
    SELECT
        strftime('%Y-%m-%d %H:00', ts) as hour,
        kind,
        COUNT(*) as count
    FROM alerts
    GROUP BY hour, kind
    ORDER BY hour DESC;

-- Alerts by domain pattern
CREATE VIEW IF NOT EXISTS alert_domain_patterns AS
    SELECT pattern, domain, COUNT(*) as hits
    FROM alerts
    WHERE kind = 'domain_match'
    GROUP BY pattern, domain
    ORDER BY hits DESC;
```

## Output Format

### Stderr Output (Pretty Mode)

```
[ALERT] 2026-01-21T10:30:45Z | CRITICAL | domain_match | api.evil.com matched *.evil.com | pid=12345 | claude | tcp | 127.0.0.1:54321 -> 1.2.3.4:443
[ALERT] 2026-01-21T10:30:46Z | WARNING  | max_connections | 101/100 active connections
[ALERT] 2026-01-21T10:30:47Z | WARNING  | max_per_provider | anthropic: 51/50 connections
[ALERT] 2026-01-21T10:30:48Z | WARNING  | long_duration | 35000ms > 30000ms | pid=12345 | claude | tcp | 127.0.0.1:54321 -> 1.2.3.4:443
[ALERT] 2026-01-21T10:30:49Z | WARNING  | unknown_domain | unresolved: 1.2.3.4 | pid=12345 | codex | tcp | 127.0.0.1:54322 -> 1.2.3.4:443
```

### Color Scheme

| Severity | Color | ANSI Code |
|----------|-------|-----------|
| CRITICAL | Red | `\x1b[1;31m` (bold red) |
| WARNING | Yellow | `\x1b[1;33m` (bold yellow) |
| [ALERT] prefix | Red | `\x1b[31m` |

### JSON Output

When `--json` is enabled, alerts are emitted as JSON lines to stdout (interleaved with connection events):

```json
{"ts":"2026-01-21T10:30:45Z","type":"alert","kind":"domain_match","severity":"critical","pattern":"*.evil.com","domain":"api.evil.com","pid":12345,"comm":"claude","proto":"tcp","local":"127.0.0.1:54321","remote":"1.2.3.4:443"}
{"ts":"2026-01-21T10:30:46Z","type":"alert","kind":"max_connections","severity":"warning","threshold":100,"actual":101}
```

## Pattern Matching

### Glob Patterns (--alert-domain)

- Case-insensitive matching
- Supports `*` (matches any characters) and `?` (matches single character)
- Examples:
  - `*.evil.com` matches `www.evil.com`, `api.evil.com`
  - `malware*` matches `malware.io`, `malware-host.net`
  - `*.*.evil.com` matches `www.api.evil.com`

### Historical Regex Proposal (unimplemented)

- Full regex support via the `regex` crate
- Case-insensitive by default (use `(?-i)` to disable)
- Anchored to full domain (implicitly wrapped in `^...$`)
- Examples:
  - `(api|www)\.evil\.(com|net)` matches `api.evil.com`, `www.evil.net`
  - `.*\.ru$` matches any `.ru` domain

### Historical Recommendation: Regex vs Glob (not adopted)

**Recommendation**: Support both glob and regex patterns.

**Rationale**:
1. Glob patterns are simpler and cover most use cases (`*.evil.com`)
2. Regex provides power users with full flexibility
3. Separate flags (`--alert-domain` vs `--alert-domain-regex`) make intent clear
4. The `regex` crate is already indirectly available via optional pcap dependencies

**Implementation**: Use the `glob` crate for glob matching and `regex` crate for regex patterns. Both are compiled once at startup for performance.

## Historical Alert Evaluation Sketch

The sketch below predates poll reconciliation. Production evaluates endpoint
connection/duration alerts as episodes open/close, then evaluates global and
per-provider thresholds once on the reconciled poll state. It uses
`active_per_provider`, never lifetime `per_provider`, for those breaches.

```
┌─────────────────────────────────────────────────────────────┐
│                   Per-Poll Cycle                            │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│ 1. Check max_connections threshold                          │
│    - Compare stats.active vs config.max_connections         │
│    - Emit alert if exceeded (with cooldown check)           │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│ 2. Check max_per_provider threshold                         │
│    - For each provider in stats.per_provider:               │
│      - Compare count vs config.max_per_provider             │
│      - Emit alert if exceeded (with cooldown check)         │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│ 3. For each new connection event:                           │
│    a. Check domain patterns (glob + regex)                  │
│    b. Check alert_unknown_domain if domain is None          │
│    c. Emit alerts with cooldown                             │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│ 4. For each close event:                                    │
│    - If duration_threshold_ms configured:                   │
│      - Check if duration > threshold                        │
│      - Emit alert if exceeded                               │
└─────────────────────────────────────────────────────────────┘
```

## Cooldown Logic

To prevent alert spam, duplicate alerts are suppressed within a cooldown window:

```rust
fn should_emit_alert(state: &mut AlertState, sig: &AlertSignature, config: &AlertConfig) -> bool {
    let now = SystemTime::now();

    if let Some(last) = state.last_alert.get(sig) {
        let elapsed = now.duration_since(*last).unwrap_or_default();
        if elapsed.as_millis() < config.cooldown_ms as u128 {
            state.suppressed_count += 1;
            return false;
        }
    }

    state.last_alert.insert(sig.clone(), now);
    state.alert_count += 1;
    true
}
```

**Design Questions Answered:**

1. **Per-connection or per-threshold-breach?**
   - Domain and duration alerts are per-connection
   - Max connection/provider alerts are per-threshold-breach
   - Cooldown applies to both with appropriate signatures

2. **How to handle cooldown?**
   - In-memory HashMap with `AlertSignature -> SystemTime`
   - Default cooldown: 10 seconds
   - Configurable via `--alert-cooldown-ms`
   - No persistence needed (resets each session)

3. **Track 'alert acknowledged' state?**
   - No. Alerts are informational; users can query SQLite for history.
   - Keep the system simple; acknowledgement is out of scope for v1.

4. **JSON mode interaction?**
   - Alerts emit as JSON lines with `"type": "alert"`
   - Interleaved with connection events in output stream
   - Alerts still logged to SQLite regardless of output format

## Performance Considerations

1. **Pattern matching**: Production uses the in-tree case-insensitive glob matcher; the regex compilation proposal was not adopted
2. **Cooldown check**: O(1) HashMap lookup per potential alert
3. **Threshold checks**: Run once per poll cycle, not per-connection
4. **SQLite batching**: Alerts batched with connection events (same queue)

## Testing Requirements

### Unit Tests

1. Glob pattern matching (various patterns and edge cases)
2. Regex pattern matching (valid patterns, invalid patterns)
3. Cooldown logic (suppression, expiry)
4. Threshold checks (boundary conditions)
5. Alert serialization (JSON format)

### E2E Tests

1. Generate traffic that triggers each alert type
2. Verify alert output format (stderr, colors)
3. Verify SQLite alert records
4. Verify cooldown suppression works
5. Verify alerts don't fire for normal traffic
6. Test --no-alerts flag

## Historical Dependency Proposal (not adopted)

New crate dependencies:

```toml
[dependencies]
regex = "1"          # For --alert-domain-regex
glob = "0.3"         # For --alert-domain glob matching (OR use simple custom impl)
```

**Alternative**: Implement simple glob matching inline to avoid new dependency. The glob crate is small but adds to compile time.

## Migration Path

1. Add AlertConfig struct and CLI parsing
2. Add AlertState tracking
3. Implement pattern matching
4. Add alert evaluation to main loop
5. Add stderr output formatting
6. Add SQLite alerts table and insertion
7. Add JSON alert output
8. Add config file support
9. Write tests

## Open Questions

1. **Should we add an `--alert-file` for dedicated alert log?**
   - Could be useful for integration with external tools
   - Defer to future enhancement

2. **Should alerts appear in `rano report`?**
   - `rano report --alerts` shows counts of stored emissions by kind and severity. It uses the immutable receipt time for late alerts and labels legacy event-time fallbacks.

---

*This design document addresses the deliverables specified in bd-1jj and provides the foundation for bd-291 (CLI flags) and bd-20u (implementation).*

## As-Built: Cooldown-Aware Alert Flag (bead qpc, 2026-08)

The separate `alerts` table sketched above was **not** implemented. Decision:
alert determination moved to a single cooldown-aware decision point, and the
durable record stays in `events` to preserve single-table queryability.

- `check_connection_alerts` / `check_duration_alert` /
  `check_threshold_alerts` consult `AlertState` cooldowns before emitting;
  `events.alert=1` is written **only on EMIT**. Suppressed alerts increment
  `suppressed_count` and leave the flag unset.
- Threshold breaches (`max_connections`, `max_per_provider`) have no natural
  connection row; each emitted breach synthesizes an `events` row with
  `event='alert'`, `provider=<breaching provider|unknown>`, NULL `pid`,
  zeroed endpoint columns, and `alert=1`.
- Every emitted alert carries an immutable `alert_json` receipt containing the
  exact JSON payload emitted to stdout/file logging: timestamp, kind, severity,
  and the relevant pattern, threshold/actual count, or duration. Connection
  receipts also include provider, observation identity and available domain
  evidence. The synthetic threshold row uses the receipt's emission timestamp.
- The first connection alert flags the original opening row, including when
  the first matching hostname arrives after opening. Further emitted alerts
  for that same held observation get associated `event='alert'` rows carrying
  its PID, endpoints and `observation_id`. These rows do not add connections to
  reports or change concurrent endpoint counts.
- Later hostname corrections may update the opening row's current domain and
  ownership columns, but never replace its alert receipt. For example, an
  initial unknown-domain warning and a later watched-domain match retain two
  separate receipts even though they describe the same socket observation.
- The README workflow `SELECT * FROM events WHERE alert = 1` returns exactly
  the emitted alerts across all kinds when persistence succeeds. Existing
  queue/write/metadata loss counters expose failed durability.
- `rano export` includes the selectable `alert_json` field as an encoded JSON
  string, like `ownership_json`. Older flagged rows retain NULL metadata;
  missing columns are projected as NULL when reading historical archives
  without migrating them. No unavailable historical reason is inferred.

For example, the receipt remains a stable audit record after domain correction:

```sql
SELECT json_extract(alert_json, '$.ts') AS alert_ts,
       json_extract(alert_json, '$.kind') AS kind,
       json_extract(alert_json, '$.severity') AS severity,
       json_extract(alert_json, '$.domain') AS alerted_domain,
       observation_id
FROM events
WHERE alert = 1;
```
