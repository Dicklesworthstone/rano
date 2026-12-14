# Changelog

All notable changes to [rano](https://github.com/Dicklesworthstone/rano) are documented here.

rano is a **network observer for AI CLI processes** (Claude Code, Codex CLI, Gemini CLI).
It polls Linux `/proc` or macOS libproc, maps observed sockets to PIDs, and prints
observation events with provider tags while optionally logging the sampled history
to SQLite.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added

- Warn on new primary hostnames with `--alert-new-domain <session>`. Load a
  strictly verified, fully attributed baseline and compare normalized hostname,
  provider and process name independently of changing addresses or ports.
  Delayed attribution preserves provenance and separate immutable alert receipts;
  ambiguous DNS candidates cannot become primary hostname alerts.

- Attribute inner TLS SNI through observed plaintext HTTP/1.x CONNECT tunnels on
  configured capture ports. Require a bounded, valid request and a successful
  response tied to the observed TCP handshake; preserve the inner ClientHello's
  flow and timestamp without logging proxy headers or using CONNECT authorities
  as hostname evidence.

- Discover recorded runs with `rano sessions`, including empty, all-loss and
  legacy event-only sessions. The read-only catalog provides bounded pagination,
  exact-name filtering, full run IDs, recorded lifecycle and quality, and JSON
  output for selecting report, export, diff and new-peer baseline inputs.

- Warn while positively observed TCP and connected UDP endpoints remain open
  beyond `--alert-active-duration-ms`, with monotonic timing, per-episode
  cooldowns and durable receipts. The live rule is independent of close-duration
  alerts and skips listeners, bound sockets and unobserved retained episodes.

- Reassemble out-of-order DNS and TLS segments in a tuple's first observed TCP
  epoch. Up to 32 pending ranges within 256 KiB share the existing 4 MiB payload
  budget, preserve original capture timestamps and validate overlaps before
  emitting names. Known replacement epochs retain ordered processing; unfinished
  queued data remains visible in capture rejection counters.

### Fixed

- Retire obsolete process/root/provider attribution during a failed socket-table
  read. Confirmed exits, exclusions and PID-generation changes no longer leave
  stale active sockets indefinitely; missing table evidence cannot manufacture
  retry warnings or reopen observations before table recovery.

- Count unfinished DNS/TLS stream evidence when capture ends, is cancelled or
  fails. Final capture health now includes retained partial streams exactly once;
  completed, SYN-only and previously rejected streams are not double-counted.

- Expose observation and persistence quality in aggregate reports, including
  empty sessions and runs that lost all event rows. Preserve unknown accounting
  for unfinished/legacy history, distinguish full-session receipts from filtered
  event counts, retain reversed-clock session bounds, and reject contradictory
  persistence receipts before rendering a report.
- Preserve independently verified new sockets during partial descriptor scans.
  Unrelated descriptor failures no longer hide every new endpoint of a process;
  uncertain attribution still refuses new observations, missing evidence cannot
  close prior episodes, and incomplete polls cannot establish concurrency alerts
  or peaks. Final task validation drops private sockets of vanished/reused tasks.
- Measure observed socket lifetimes, live-statistics rotation and SQLite flush
  intervals with monotonic time. Wall-clock steps no longer create false
  long-duration alerts, discard elapsed duration samples or pause live views;
  recorded timestamps and packet-capture correlation retain wall-clock time.
- Keep hostname-cache eviction responsive under sustained capture diversity.
  Bounded age indexes replace a full-cache scan per inserted mapping while
  retaining whole DNS candidate groups, ambiguity history and socket-reuse
  boundaries. Refreshes and retirements replace their index entries in place.
- Keep observing Linux worker sockets after their main thread exits. Recover
  shared arguments from a verified surviving task and skip only confirmed
  terminal task descriptor tables, preserving group identity, provider matching
  and real socket lifetimes without inventing closes during leader exit.
- Retain completed sessions' observation quality alongside SQLite accounting.
  Reports expose incomplete polls, observation errors and final capture/PTR
  health even after a later successful poll; legacy or unfinished sessions stay
  explicitly unknown. Session completion and both receipts commit atomically.
- Keep credentials in URL queries and fragments out of protected command-line
  artifacts, including parameters after an ordinary query field, percent-encoded
  credential names, OAuth codes and signed-URL signatures. Mask the complete URL
  while preserving its option or assignment prefix and ordinary URLs.
- Restrict explicit-PID descendant scans to the selected trees' and ancestors'
  command lines while retaining compact host topology. Provider inheritance,
  exclusions, PID reuse checks and out-of-scope reparenting remain observable;
  Linux and macOS preserve identity checks around the selected argument reads.
- Let SIGINT/SIGTERM cancel stalled FIFO file logs and CSV/JSONL export output.
  Readerless FIFO destinations fail promptly; a failed writer cannot replay or
  append to a partial record. Monitoring can still finalize SQLite after a log
  failure, and interrupted exports release their read snapshot with a nonzero
  status even when stderr shares the blocked output pipe.
- Prevent owner, root and provider changes on an observed socket from triggering
  false retry warnings. Retry history and TCP flow retirement now consult socket
  continuity in the current poll; attribution episodes remain recorded, and real
  TCP/UDP closures retain independent retry histories and cooldowns.
- Stop monitoring gracefully when stdout fails or its pipe consumer exits.
  Finish the current poll's persistence accounting, drain SQLite and finalize
  the session instead of panicking before observed events reach durable sinks.
  Report stdout failures in summaries and return a nonzero exit status.
- Bound SQLite shutdown retries with one five-second deadline shared by queued
  events, poll metadata and hostname corrections. A full queue can no longer
  multiply lock waits across the backlog; unfinished transactions roll back,
  lost rows/metadata remain counted, and finalization is attempted without an
  extra lock wait after expiry.
- Protect the SQLite database and its WAL, shared-memory and rollback journals
  from accidental file-log aliases, including symlinks, hard links and nested
  log directories. Conflicts fail before log writes or database initialization;
  SQLite URI paths require an ordinary filesystem path when file logging is enabled.
- Keep listener and bound-UDP closures out of connection counts, duration
  statistics, reconstructed peaks and endpoint rankings. Reports retain all
  observations in event totals, migrate the two connection-count views without
  rewriting history, and exclude local or unattributed churn from domain diffs.
- Admit supported IPv6 extension-header DNS and TLS traffic through the real
  libpcap filter, including VLAN-tagged traffic. Validate IPv6 authentication
  header framing and the entire TLS ClientHello before accepting SNI, rejecting
  duplicate names/extensions and malformed trailing data.

## [v0.2.2] -- 2026-11-21 (GitHub Release)

### Fixed

- **Installer and self-updater HTTP identification:** replaced the generic crawler
  `User-Agent` header in `install.sh` and `rano update` with honest project-named
  identifiers (`rano-installer (+https://github.com/Dicklesworthstone/rano)` and
  `rano-updater/<version> (+https://github.com/Dicklesworthstone/rano)`)
  ([27d7eda](https://github.com/Dicklesworthstone/rano/commit/27d7edaa920fab11b4d81d40330cc0e94fa796fe)).

### Security & Dependencies

- Upgraded `rusqlite` `0.40.2` → `0.43.0` (pulls in SQLite bindings updates plus
  `rusqlite` `0.43.0` use-after-free fixes in `ChangesetIter::start_strm`,
  `Connection::column_metadata`, and `Filter::in_values`, and empty/comment-only SQL
  rejection) ([b8a3732](https://github.com/Dicklesworthstone/rano/commit/b8a3732b94c4a8f27f96935ce5e076d164a5dfb2),
  [48adf7a](https://github.com/Dicklesworthstone/rano/commit/48adf7a550d7c3de16f04e477ddf0dc413fec1c8)).
- Refreshed direct and transitive lockfile dependencies with zero RustSec advisories:
  `libc` `0.2.190` → `0.2.191`, `toml` `1.1.8` → `1.2.2+spec-1.1.0`, plus 15
  semver-compatible transitive crates (`cc`, `equivalent`, `errno`, `find-msvc-tools`,
  `regex`, `regex-automata`, `regex-syntax`, `rustix`, `smallvec`, `syn`, `thiserror`,
  `thiserror-impl`, `toml_parser`, `unicode-ident`, `winnow`)
  ([6c2c76a](https://github.com/Dicklesworthstone/rano/commit/6c2c76adaa5f69cdfff0f38a61ceffe1310b026d),
  [b58a1a6](https://github.com/Dicklesworthstone/rano/commit/b58a1a659ec6ef48737fb40127b3c240bdca17f1)).
- Explicitly pinned `[profile.release] opt-level = 3` in `Cargo.toml` to keep release
  binaries performance-optimized.

### Documentation & CI

- Updated `AGENTS.md` HTTP request guidance
  ([ce7dec1](https://github.com/Dicklesworthstone/rano/commit/ce7dec1f87a77e73ea368969c118c6dd3ce20c60)),
  bumped `dtolnay/rust-toolchain` pin in CI workflow source
  ([d3fac00](https://github.com/Dicklesworthstone/rano/commit/d3fac007a364692684031e6e1cd4c533d1e507b6)),
  and refreshed stale `README.md` / `CHANGELOG.md` release links.

## [v0.2.1] -- 2026-10-14 (GitHub Release)

### Added

- **Native macOS monitoring** ([#45](https://github.com/Dicklesworthstone/rano/issues/45)).
  The v0.2.0 Darwin binary had no observer backend. Monitoring a live PID that owned a
  listener and two established sockets exited 0 with zero connections. 0.2.1 adds a
  libproc backend:
  - process records come from one `sysctl(KERN_PROC_ALL)` and arguments from
    `KERN_PROCARGS2`;
  - each target's TCP/UDP sockets come from `proc_pidinfo(PROC_PIDLISTFDS)` plus
    `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`.

  Events, SQLite rows and summaries take the same form as on Linux. The kernel's socket
  handle stands in for the inode, and TCP states use the Linux codes.

  Before monitoring, the backend decodes a loopback probe socket on the running kernel
  and refuses (`backend_unavailable`) if the record layout differs. Other users'
  processes are reported as observation errors, not as empty results.

  `status` current activity, report/export/diff and the config commands run natively on
  macOS.

### Fixed

- Session metadata recorded the host as `unknown` wherever `/etc/hostname` is absent and
  `HOSTNAME` is not exported (macOS). The host now falls back to `gethostname(3)`.
- `install.sh` read the latest release's tag from the last quoted string on the line
  containing `"tag_name":`. GitHub serves that API response as minified JSON, so the
  release name or body came back instead. Every default install, and `rano update`
  without `--version`, failed with "Invalid version". The installer now extracts and
  validates `tag_name`, falling back to the `releases/latest` redirect.
- `install.sh` fell back to installing **v0.1.0** when it could not resolve the
  latest release, silently delivering a six-month-old binary with only a warning.
  The installer now fails when it cannot resolve the requested release.

### Changed

- Sampled process/socket records preserve PID kernel start time, monitored root,
  shared holders, provider-match origin and observation identity. Listeners and
  bound UDP are distinct from peer endpoint episodes; accepted TCP direction is
  explicitly unknown. Visibility failures are surfaced instead of silently
  producing a successful empty observation.
- Durable SQLite/file failures now affect the exit status. Final counters separate
  observed/persisted events, queue/write losses and metadata correction failures;
  shutdown reconciles persisted rows rather than treating a zero queue-drop count
  as complete history.
- Redaction preserves argv boundaries, including multiword credential values;
  session metadata and durable logs share the masking policy. Machine-readable
  event/report/export output escapes hostile metadata.
- Report/export/diff resolve session references and normalize time boundaries;
  status separates historical totals from fresh observer-validated activity.
  Reports include filtered close-duration aggregates, provider diversity, UTC
  activity and an explicitly scoped stored-event peak under JSON schema `2.0`.
- Pcap SNI attribution uses full socket tuples, capture time and observed inode
  binding. DNS candidate ambiguity and original TTLs remain explicit. Late
  evidence updates the original SQLite connection; capture health/loss is visible.
- Count alerts use reconciled concurrent endpoint/provider counts. Configuration
  check/show and monitoring share ordered source/preset resolution, with invalid
  selected sources failing explicitly and inspection reporting effective values.
- Benchmarks and the soak require accepted workload progress, exact observations,
  durable-row reconciliation and a final healthy summary. Historical timings and
  a stalled-workload RSS plateau are retained with their limits, not as current
  resource qualification.
- PTR resolution runs on two background workers with bounded queued/pending
  requests and an expiring positive/negative cache. Held unknown endpoints can
  receive late corrections in live/file/SQLite/report/export statistics;
  one-poll runs can finish unresolved. Resolver health exposes pending work and
  cache/queue limits. Retry warning cooldown entries expire alongside their
  detection window.
- Installer/update preserves selected release/source provenance, validates the
  actual Cargo executable path and portable checksum/version results, and
  propagates transport/install failures. Unsupported monitoring backends refuse
  before capture or output sinks; history/config dispatch stays available.
- Public documentation describes both observer backends and their differences,
  corrects preset/default/export contracts, and links the existing LICENSE
  including its rider. General CI/distribution/release workflows remain disabled
  manually; the active nonblocking perf workflow does not qualify the complete
  product.
- Dependencies refreshed to current within their existing semver ranges:
  `libc` 0.2.186 → 0.2.190, `pcap` 2.4 → 2.5.0, `rusqlite` 0.40 → 0.40.2,
  `serde` 1.0.228 → 1.0.229, `toml` 1.1.2 → 1.1.8, `tempfile` → 3.27.0.
  No manifest constraint needed widening.
- Toolchain pinned to a dated nightly (`nightly-2026-08-31`) rather than a
  floating channel, so the compiler cannot move under the repo between builds.
- CI actions bumped (`actions/checkout` v7, `upload-artifact` v7); a stray tracked
  `observer.sqlite` was removed from the repository and ignored; the bench harness
  in `scripts/bench.sh` was corrected.

Sustained all-mode resource limits remain unqualified; see `docs/perf.md`.

## [v0.2.0] -- 2026-08-25 (GitHub Release)

115 commits since v0.1.0 (2026-03-19). The headline is the completion of the rano v2 epic —
connection alerting, pcap capture, and a substantially reworked CLI — alongside the removal
of the vestigial Windows build.

**Packaging targets: Linux and macOS; native monitoring: Linux only.** The original
release described both as supported, but a Darwin binary does not supply the
Linux `/proc` observer backend. A physically executed published v0.2.0 Darwin
binary can exit successfully with zero observations; that is not native
monitoring capability. Windows was already
unsupported in practice (rano reads Linux-only `/proc` and Unix libc APIs) and the dead
`self_update_windows` code and stale install-path references are gone. This release ships
exactly the four targets `install.sh` can request — `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin` — and, unlike
v0.1.0, does **not** ship `install.ps1`, which advertised a Windows artifact that never
existed (see #42).

Both Linux binaries are built with a pinned glibc floor (2.28) rather than inheriting the
build host's, so they run on Debian 12, Ubuntu 22.04, RHEL 9 and Amazon Linux 2023 as well
as current distributions.

### Fixed (release gate)

- Three call sites in `alert_would_trigger_connection_alert` still referenced the
  pre-rename boolean helper; they now call `connection_alert_trigger(..).is_some()` /
  `.is_none()`, which preserves the assertions exactly.
- A `SqliteEvent` test fixture passed a bare integer after `pid` became `Option<u32>`.
- Removed a dead `triggers_alert` binding superseded by `close_alert_emitted`, which is
  the cooldown-aware single decision point for duration alerts.


### Removed

- Dropped dead `self_update_windows` code that lingered after the Windows build removal
  ([961cad8](https://github.com/Dicklesworthstone/rano/commit/961cad89a9fa99e2d2aae0b1587579c2a310aeb8))
- Cleaned up stale Windows install path references from docs and CI scripts
  ([7ebc740](https://github.com/Dicklesworthstone/rano/commit/7ebc74072e58d4f866914d2e27a81505a4d5c62b))

### Fixed

- Style cleanup: removed extra blank lines left behind by Windows code removal
  ([d6175dd](https://github.com/Dicklesworthstone/rano/commit/d6175dd43eac98ac0aca06a99588f92df681614e))
- Pcap-to-PTR fallback no longer silent: domain-mode notes (capture unavailable,
  privilege hint) are emitted on stderr under `--json`/`--no-banner`, and the
  privilege hint now recognizes libpcap's "CAP_NET_RAW may be required" wording
- Legacy SQLite databases (pre `session_name` / missing newer `events` columns)
  are migrated in a dedicated phase before index/view creation, instead of
  failing schema init or disabling SQLite logging entirely
- Alert JSON lines escape `pattern`/`domain`/`comm`, so hostile process names can
  no longer produce malformed JSON on the alert stream
- Retry warnings honor a per-source cooldown (equal to the detection window) and
  prune expired endpoint entries each close, bounding memory over long sessions
### Changed

- JSON retry warnings moved from stderr to stdout to join events/alerts as one
  machine-readable stream; pretty-mode retry warnings remain on stderr
- Every SQLite connection (writer and readers) sets `busy_timeout=5000`;
  concurrent `status`/`report` during monitoring no longer risk SQLITE_BUSY errors
- E2E harness resolves binaries via `CARGO_TARGET_DIR`-aware defaults; CI now runs
  all 14 E2E suites (including pcap-attribution with a feature build) plus a new
  sqlite-concurrency suite, uploading logs on failure
- report-output golden comparison uses stdout only, with the schema-compat
  warnings positively asserted on stderr

---

## [v0.1.0] -- 2026-03-19 (GitHub Release)

> First official release. Published to GitHub Releases with pre-built binaries for
> Linux (x86\_64, aarch64) and macOS (x86\_64, aarch64). Windows is intentionally
> excluded -- rano depends on Unix-only `/proc` and libc APIs.
>
> **Install:** `curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/rano/main/install.sh | bash`

Tag [`v0.1.0`](https://github.com/Dicklesworthstone/rano/releases/tag/v0.1.0)
covers the full development history from the initial commit on 2026-01-17 through
release prep on 2026-03-19 (105 commits on `main`). Release assets include
compressed binaries with SHA256 checksums for four targets, plus the `install.sh`
and `install.ps1` (WSL stub) scripts.

### Network Monitoring Engine

The foundational poll-based observer that gives rano its reason to exist.

- **`/proc` polling loop** -- reads `/proc/net/tcp` and `/proc/[pid]/fd` to map
  open sockets to PIDs and command lines without ptrace, eBPF, or elevated
  privileges
  ([dcecf6c](https://github.com/Dicklesworthstone/rano/commit/dcecf6ce04482c99d57bb1bc38e7935ddf82722c))
- **Provider attribution** -- classifies each connection as `anthropic`, `openai`,
  `google`, or `unknown` based on reverse DNS and known domain/IP patterns
- **Descendant tracking** -- follows child processes automatically via
  `/proc/[pid]/children`; disable with `--no-descendants`
- **UDP and listening sockets** -- opt-in via `--include-udp` and
  `--include-listening` (off by default to reduce noise)
- **`--once` mode** -- single poll and exit, useful for scripting and cron jobs
- **Process pattern matching** -- `--pattern` (repeatable) and `--exclude-pattern`
  to filter by process name or command-line substring; `--pid` for explicit PID targeting
  ([252ffa7](https://github.com/Dicklesworthstone/rano/commit/252ffa75b5a8d0aeb15bdb39cdcdd57d0f3697ce))

### Domain Attribution Modes

Two strategies for resolving IP addresses to domain names, selectable at runtime.

- **PTR mode** (default) -- reverse DNS lookups via `getnameinfo`; no root or
  capabilities required
- **pcap mode** (feature-gated, `cargo build --features pcap`) -- libpcap-based
  capture of DNS responses and TLS SNI for high-fidelity domain attribution;
  requires root or CAP\_NET\_RAW
  ([759b7c5](https://github.com/Dicklesworthstone/rano/commit/759b7c5d30ebfc5bc6cd392cc8e2169713d01bd8))
- Automatic pcap-to-PTR fallback when capture initialisation fails
- Offline verification via `RANO_PCAP_FILE` environment variable (no root needed)
- Improved pcap capture reliability
  ([9bedb85](https://github.com/Dicklesworthstone/rano/commit/9bedb859012c6ec107a74f63ae93415160b5f36e))
- `--domain-mode <auto|ptr|pcap>`, `--pcap`, `--no-dns` CLI flags

### SQLite Event Logging

Durable, queryable event history with built-in aggregate views.

- Events written to SQLite (default `observer.sqlite`); customise path with
  `--sqlite <path>` or disable with `--no-sqlite`
- Built-in SQL views: `provider_counts`, session summaries
- Configurable write batching for high-throughput scenarios:
  `--db-batch-size`, `--db-flush-ms`, `--db-queue-max`
  ([2761765](https://github.com/Dicklesworthstone/rano/commit/2761765e6867e2b891dd8c3aac99782e54b6ddc4))

### Live Stats Panel

In-terminal summaries refreshed on a configurable cadence.

- Top IPs and domains with provider tags and ASCII bar charts
- `--stats-interval-ms` (0 disables), `--stats-width`, `--stats-top`
- Unit tests for stats panel rendering
  ([fdbcebe](https://github.com/Dicklesworthstone/rano/commit/fdbcebe100831beb0d1b5c931ad5ded27388debd))

### Output and Logging

Flexible output pipelines for both humans and machines.

- Pretty-printed terminal output with ANSI colour by default
- `--json` for JSON-lines to stdout
- `--summary-only` to suppress per-event output
- `--log-file <path>` for append-mode file logging
- `--log-dir <path>` for per-run log files with automatic naming
- `--log-format <auto|pretty|json>` to control file output format
  ([dcecf6c](https://github.com/Dicklesworthstone/rano/commit/dcecf6ce04482c99d57bb1bc38e7935ddf82722c),
   [a377be0](https://github.com/Dicklesworthstone/rano/commit/a377be032030cd57d711dc6d747749772485a2c7))

### Provider Config via TOML

User-extensible provider definitions beyond the built-in `anthropic`/`openai`/`google`.

- `rano.toml` or `~/.config/rano/rano.toml` for custom provider definitions and
  domain-to-provider mappings
  ([e2d167f](https://github.com/Dicklesworthstone/rano/commit/e2d167f52eb36ed0e0578a66ae66dcfc31a309f9))
- Provider config unit tests and documentation
  ([a8cdfef](https://github.com/Dicklesworthstone/rano/commit/a8cdfef06a38119fd9e0bee990729bdca307debb),
   [e10667f](https://github.com/Dicklesworthstone/rano/commit/e10667f8aa472731318648c84ad7cad006c73004))

### `rano report` Command

Generate session reports from SQLite event history.

- `--latest`, `--run-id`, `--since` / `--until` (relative durations, dates, or
  RFC 3339 timestamps), `--json`, `--top`
  ([8278547](https://github.com/Dicklesworthstone/rano/commit/8278547b2401cd28d830b4958b5e72cf53002693))
- Report sections: session metadata (run ID, start/end, duration, host, patterns),
  summary (total events, connects, closes, active connections), provider breakdown,
  top domains, top IPs
- Null-safe report summary query
  ([4de07d3](https://github.com/Dicklesworthstone/rano/commit/4de07d39c36847381667cf6757aa7efe9dc5947c))
- E2E tests for report and batching features
  ([9e9d091](https://github.com/Dicklesworthstone/rano/commit/9e9d0919fbf641690baa23ca58ff84ca88dfdd48))

### `rano diff` Command

Compare two monitoring sessions and surface behavioural changes.

- `rano diff --old <run-id> --new <run-id>` with `--threshold` and `--json`
  ([5834863](https://github.com/Dicklesworthstone/rano/commit/58348636fb9b3c489c156f996f71105a5c3474cd))
- Diff sections: new/removed/changed domains, new processes, provider count shifts
- E2E test coverage
  ([ade5805](https://github.com/Dicklesworthstone/rano/commit/ade5805b7a174b993d87fae1435228d40185ff3c))

### `rano status` Command

One-line status output for shell prompt integration.

- Customisable format template: `rano status --format '{active}/{total}'`
- Template variables: `{active}`, `{total}`, `{anthropic}`, `{openai}`,
  `{google}`, `{session_name}`
- Optimised for prompt use (<50 ms typical)
  ([5e7c445](https://github.com/Dicklesworthstone/rano/commit/5e7c445385ca3a12b10ca44e912d9dac84331b9e))
- E2E test and CI pipeline integration
  ([daee398](https://github.com/Dicklesworthstone/rano/commit/daee3980ac0e8e6aaf46c4ded39ec0fbb7e0ac21))

### `rano update` (Self-Updater)

In-place binary update from GitHub Releases.

- `rano update` downloads the latest release binary
- Supports `--version`, `--system`, `--owner`, `--repo`, `--branch` flags

### `rano export` Command

Export SQLite event history to CSV or JSONL for external tools.

- `--format csv|jsonl`, `--since`, `--until`, `--run-id`, `--provider`,
  `--domain`, `--fields`, `--no-header`
- Ancestry path included in exports
- RFC 4180 compliant CSV; LF-delimited JSONL with null-field omission
  ([4d0ae2f](https://github.com/Dicklesworthstone/rano/commit/4d0ae2f158dae693769fdadd421c47dcb0588e23),
   [130122e](https://github.com/Dicklesworthstone/rano/commit/130122e64bac6bba45ee9f2e8f10a470e9f9703f))

### `rano config` Command

Configuration validation and introspection.

- `rano config check` -- validate all config files
- `rano config show` / `rano config show --json` -- display resolved config
- `rano config paths` -- list search paths
- Separate `config_validation.rs` module
  ([35f71ea](https://github.com/Dicklesworthstone/rano/commit/35f71eaef91eb1d6ad69107ec4c30403c93440fc))
- Unit tests for validation edge cases
  ([539deff](https://github.com/Dicklesworthstone/rano/commit/539deff45704ed958a4d6e944b477a5138eacd8a))
- Clippy-clean match guards in config validation
  ([cad677a](https://github.com/Dicklesworthstone/rano/commit/cad677af6e434e500aa62515a6f5e97ea493459f))

### Alert System

Proactive notifications for suspicious patterns and threshold breaches.

- `--alert-domain <glob>` (repeatable), `--alert-max-connections`,
  `--alert-max-per-provider`, `--alert-duration-ms`, `--alert-unknown-domain`,
  `--alert-bell`, `--alert-cooldown-ms`, `--no-alerts`
  ([b799083](https://github.com/Dicklesworthstone/rano/commit/b799083f1589f023906ebee70d7ae2b6e08d139d))
- Alerts written to stderr with timestamps and severity levels; JSON mode
  emits structured JSON alert objects
- SQLite alert tracking (`alert=1` column) for post-hoc analysis
  ([8c5bc42](https://github.com/Dicklesworthstone/rano/commit/8c5bc42c3f767c642f68ac2f81273f056c84f9ea))
- Retry/reconnection pattern detection for connection-churn alerting
  ([5e24270](https://github.com/Dicklesworthstone/rano/commit/5e24270f11926bfc59d2ae5d1cf74979e171cdf0))

### Preset System

Bundled configuration profiles for common use cases.

- Built-in presets: `audit`, `quiet`, `live`, `verbose` via `--preset <name>`
  ([2a49a35](https://github.com/Dicklesworthstone/rano/commit/2a49a35bc22ce8c2860aa123b66590e2010e57eb))
- Custom presets in `~/.config/rano/presets/*.conf` with `key=value` format
- `--list-presets` to enumerate available presets
- Multiple presets composable (later wins); CLI flags always override presets

### Process Ancestry Tracking

Full process-tree lineage for every connection.

- Walks `/proc` from PID 1 to the socket-owning process; stores
  `comm:pid,comm:pid,...` chains in SQLite `ancestry_path` column
- Ancestry cache with configurable TTL and staleness detection
  ([4d0ae2f](https://github.com/Dicklesworthstone/rano/commit/4d0ae2f158dae693769fdadd421c47dcb0588e23))

### Themes and Accessibility

- `--theme <vivid|mono|colorblind>` for colour accessibility
- `--color <auto|always|never>` / `--no-color` for ANSI control
- `--no-banner` to suppress the startup banner
  ([1de487a](https://github.com/Dicklesworthstone/rano/commit/1de487a534ab1e468e1ed6461874480c97268209))

### Cross-Platform Fixes

- BSD/macOS support for `reverse_dns` socket structures (4.4BSD `sin_len`
  field differences)
  ([876f5f4](https://github.com/Dicklesworthstone/rano/commit/876f5f45d03f7afaea19c90300fcfaffe81b7f6a))
- Reverse DNS byte order: use `from_ne_bytes` instead of `from_be_bytes`
  ([6bede31](https://github.com/Dicklesworthstone/rano/commit/6bede31ca157b714ccd93a211ac163d773382f32))
- ARM64 compatibility: use `libc::c_char` instead of hardcoded `i8`
  ([10ab758](https://github.com/Dicklesworthstone/rano/commit/10ab758bc598d06593429b8539fad8f64641441f))
- Prevent potential panic from bare division with `checked_div`
  ([18d3762](https://github.com/Dicklesworthstone/rano/commit/18d3762d4eaad210e8751039cafcca9431a773e0))

### Installer

- `install.sh`: curl-pipe-bash installer with `--version`, `--system`,
  `--easy-mode` options; architecture auto-detection; SHA256 verification
- `install.ps1`: PowerShell stub that directs Windows users to WSL 2

### CI / Release Infrastructure

- **ci.yml** -- build + test matrix, `cargo clippy -D warnings`,
  `cargo fmt --check`, E2E test suite
- **dist.yml** -- cross-compile for four targets (x86\_64-linux,
  aarch64-linux, x86\_64-darwin, aarch64-darwin)
- **release-automation.yml** -- push-triggered (main) version-drift tagging that
  publishes GitHub Releases when Cargo.toml version moves past the latest `v*` tag
- pcap feature CI matrix
  ([bf77dbc](https://github.com/Dicklesworthstone/rano/commit/bf77dbcd38526e1355d7aa1e35914d1cb37e7bef))
- Workflow lint job with actionlint
  ([3c699f9](https://github.com/Dicklesworthstone/rano/commit/3c699f909f50032f0c6c75b5b6d0a9f4951f3acd))
- E2E tests: help-command discoverability, diff-command, status-command,
  report-output, batching-under-load, provider-config-override, stats-views
  ([7f58080](https://github.com/Dicklesworthstone/rano/commit/7f580804550d09eeb43b7089ce330229a7502416),
   [ade5805](https://github.com/Dicklesworthstone/rano/commit/ade5805b7a174b993d87fae1435228d40185ff3c),
   [daee398](https://github.com/Dicklesworthstone/rano/commit/daee3980ac0e8e6aaf46c4ded39ec0fbb7e0ac21))
- ACFS notification workflows for installer changes
  ([1c2bf9f](https://github.com/Dicklesworthstone/rano/commit/1c2bf9fe42d9e09aa5e7853900f847334b8cca16),
   [dd96c14](https://github.com/Dicklesworthstone/rano/commit/dd96c14bc2c6371b38c29e26f46d3bb3715c8282))
- Windows target dropped from dist.yml (Unix-only libc APIs)
  ([2875f46](https://github.com/Dicklesworthstone/rano/commit/2875f46d17eadea5da2211150d3169a237564721))
- Bumped GitHub Actions to latest major versions
  ([31481c1](https://github.com/Dicklesworthstone/rano/commit/31481c10cd3d96eb870831076db9155cd7e327f3))
- Fixed upload/download-artifact action versions
  ([0d90b25](https://github.com/Dicklesworthstone/rano/commit/0d90b2508a345deb9800622da64444b6267f640c))

### Build and Toolchain

- Switched from stable to nightly Rust toolchain (edition 2024)
  ([a2c0056](https://github.com/Dicklesworthstone/rano/commit/a2c00564a7d212a17be06a1bf052d38fc7c9c28f))
- Dependency upgrades: toml 0.9 to 1.0, libc, tempfile, rusqlite, and others
  ([6c98869](https://github.com/Dicklesworthstone/rano/commit/6c988690dea3eeb8c817ffe9baf636ee4c595e4b),
   [ca3b4ba](https://github.com/Dicklesworthstone/rano/commit/ca3b4baa3bad69e7156415c8ae4e6f4aff23c6c0))
- Clippy and rustfmt clean
  ([fe112bc](https://github.com/Dicklesworthstone/rano/commit/fe112bc1f675db7fcc67a97acb7b3f84c9617e80),
   [494f259](https://github.com/Dicklesworthstone/rano/commit/494f259ac11f8a1fec23bf34db9ab571684fea68))

### Other

- MIT License with OpenAI/Anthropic Rider
  ([b725a13](https://github.com/Dicklesworthstone/rano/commit/b725a136077ebd3bb129338b4b1283bd3620d252),
   [79a3ed4](https://github.com/Dicklesworthstone/rano/commit/79a3ed4dd66ec992807a65a71b3ff56236acd75c))
- Replaced `lumera-ai` references with `Dicklesworthstone`
  ([f1941a0](https://github.com/Dicklesworthstone/rano/commit/f1941a09f5ee6c4068b96ff965a1d2017a984078))
- GitHub social preview image (1280x640)
  ([64fcdf9](https://github.com/Dicklesworthstone/rano/commit/64fcdf9a6accdf273e4245fd4345361293f52bca))
- Removed stale macOS resource fork file
  ([cbb39d5](https://github.com/Dicklesworthstone/rano/commit/cbb39d588963401cc4b4b6acc2d9745843f9e18f))

---

<!-- link definitions -->
[Unreleased]: https://github.com/Dicklesworthstone/rano/compare/v0.2.2...HEAD
[v0.2.2]: https://github.com/Dicklesworthstone/rano/releases/tag/v0.2.2
[v0.2.1]: https://github.com/Dicklesworthstone/rano/releases/tag/v0.2.1
[v0.2.0]: https://github.com/Dicklesworthstone/rano/releases/tag/v0.2.0
[v0.1.0]: https://github.com/Dicklesworthstone/rano/releases/tag/v0.1.0
