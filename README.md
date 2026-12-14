# rano

<div align="center">
  <img src="rano_illustration.webp" alt="rano - network observer for AI CLI processes">
</div>

<div align="center">

[![Release](https://img.shields.io/github/v/release/Dicklesworthstone/rano?sort=semver)](https://github.com/Dicklesworthstone/rano/releases)

</div>

rano is a **network observer for AI CLI processes** that tracks observed sockets owned by Claude Code, Codex CLI, Gemini CLI, and their descendants—live in your terminal and durably in SQLite when logging is enabled.

This README describes the current `v0.2.2` release (and development source on `main`; see [GitHub Releases](https://github.com/Dicklesworthstone/rano/releases)). Independent verification and whole-project sustained resource qualification remain open; see [the dated reality check](docs/reality-check.md) for the original failures and proof requirements.

<div align="center">

### Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/rano/main/install.sh | bash
```

</div>

---

## TL;DR

**The Problem**: AI CLI tools spawn subprocesses and open sockets you can’t easily attribute back to a provider or process in real time.

**The Solution**: rano polls Linux `/proc` (or macOS libproc), maps sockets to PIDs, and prints observation events with provider tags while logging the observed history to SQLite. Connections that open and close between polls can be missed.

### Why Use rano?

| Feature | What It Does |
|---------|--------------|
| **Provider-aware** | Tags observed endpoint episodes as `anthropic`, `openai`, `google`, or `unknown`. |
| **Descendant-aware** | Follows child processes automatically. |
| **Live stats** | In-terminal summaries with top IPs/domains and provider totals. |
| **SQLite logging** | Queryable history with built-in aggregate views. |
| **Flexible output** | Pretty or JSON output + optional file logging. |

---

## Quick Example

```bash
# Observe default AI CLIs (claude/codex/gemini)
./rano

# Narrow to Codex + log JSON
rano --pattern codex --json --log-file /tmp/rano.log

# Run with per-run log files
rano --log-dir /tmp/rano-logs --log-format json

# Track a specific PID (no descendants)
rano --pid 1234 --no-descendants

# Emit a single poll and exit
rano --once

# View SQLite aggregates
sqlite3 observer.sqlite "select * from provider_counts;"
```

---

## Design Philosophy

1. **Explicit attribution**: preserve observed socket owners, monitored roots and provider-match origins; a shared owner does not prove who initiated a socket.
2. **Low overhead**: polling `/proc` (Linux) or libproc (macOS) avoids ptrace or intrusive hooks; workload measurements and their limits are documented below.
3. **Human-first output**: readable live output with clear provider tags and colors.
4. **Durable observed history**: enabled SQLite logging reports persistence and loss explicitly; polling can miss sockets between observations.

---

## How rano Compares

| Feature | rano | lsof + grep | ss/netstat | tcpdump/wireshark |
|---------|------|-------------|------------|-------------------|
| PID → socket mapping | ✅ Built-in | ✅ but manual | ⚠️ limited | ❌ not PID-aware |
| Provider attribution | ✅ tags | ❌ | ❌ | ❌ |
| Live stats | ✅ | ❌ | ⚠️ basic | ⚠️ manual |
| Durable history | ✅ SQLite | ❌ | ❌ | ✅ (pcap) |
| Low privileges | ✅ (PTR mode) | ✅ | ✅ | ❌ (often root) |

**When to use rano:** monitor AI CLI network behavior during dev or audits.

**When it might not fit:** you need full packet capture, payload inspection, or decrypted TLS analysis.

---

## Installation

### Quick Install (Recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/rano/main/install.sh | bash
```

**With options:**

```bash
# Specific version
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/rano/main/install.sh | bash -s -- --version v0.1.0

# System-wide (requires sudo)
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/rano/main/install.sh | sudo bash -s -- --system

# Auto-update PATH in shell rc files
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/rano/main/install.sh | bash -s -- --easy-mode

# Build the exact release tag from source
bash install.sh --from-source --version v0.2.0 --verify

# Explicit development source ref; resolved commit and binary checksum are reported
bash install.sh --from-source --ref main --verify
```

An unresolved latest release or failed archive download exits unsuccessfully; the installer never invents a prerelease version or silently substitutes a different source HEAD. `--from-source --version` selects that exact tag, while `--ref` explicitly selects a source branch, full ref (such as `refs/tags/v0.2.0`) or commit and cannot combine with `--version`. A bare non-commit name denotes a branch. Source builds use Cargo's emitted executable path, including redirected `CARGO_TARGET_DIR` and target triples. They require Git, Cargo and Python 3 for artifact metadata parsing.

Archive installation requires a valid SHA256 using `sha256sum` or stock macOS `shasum`, a supported regular-file archive layout and a binary whose reported version matches the selected release. `--artifact-url`, `--checksum` and `--checksum-url` support explicit archives and checksum sidecars. Candidates are verified before installation, and verification failures return nonzero; prior destination bytes and temporary/source files are retained for recovery. `--quiet` suppresses ordinary output, and startup files are changed only with explicit `--easy-mode`. The updater completes its installer download before execution and passes custom OWNER/REPO and literal arguments to the installer process.

Both archive and source installs stage the executable beside the destination,
verify the staged bytes and version, and run the requested self-test before an
atomic rename activates it. A failed copy, failed verification, or interruption
before activation leaves the installed executable untouched. A previous
executable is copied into retained recovery files before replacement, and failed
staging files are also retained. Readers of the installed path see a complete
old or new executable throughout activation.

### Platform support

Native monitoring has two backends with the same events and output:

- **Linux** reads `/proc`: process records, each target thread's `/proc/<pid>/task/<tid>/fd` socket links and the `/proc/net/{tcp,tcp6,udp,udp6}` tables.
- **macOS** (since 0.2.1) reads the whole process table with `sysctl(KERN_PROC_ALL)` and arguments with `KERN_PROCARGS2`. For each target it lists socket descriptors with `proc_pidinfo(PROC_PIDLISTFDS)` and reads each socket's TCP/UDP endpoints and state with `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`.

The monitor checks its backend before starting capture or creating SQLite/file output, and refuses with an actionable error (`backend_unavailable` in JSON diagnostics) if the check fails:

- **Linux:** readable self process identity, descriptors, network namespace and the selected TCP/UDP tables. IPv4-only kernels may omit `tcp6`/`udp6`; missing IPv4 tables, unreadable tables and invalid headers still fail explicitly. Socket-table headers are checked on every poll so a failed read cannot masquerade as all sockets closing.
- **macOS:** its own process record, plus a loopback UDP probe socket (connected, never sent on) that must decode with the expected addresses, ports and protocol. A future kernel with a different socket record layout therefore fails closed instead of reporting zero sockets.

Target-specific visibility failures during monitoring remain explicit observation errors and may coexist with valid observations of other targets. On macOS, an unprivileged observer cannot list the descriptors of other users' processes (root daemons, for example). Each such target is reported as an observation error, like an unreadable `/proc/<pid>/fd` on Linux.

To observe a Linux process inside a container or network sandbox, use a PID
visible in the observer's procfs, for example `rano --pid 1234 --pid-netns --json`.
Rano joins that PID's network namespace before reading socket tables, starting
live capture or making PTR queries. Joining a different namespace requires
`CAP_SYS_ADMIN` in the observer's user namespace and the user namespace that
owns the target network namespace. The current namespace works without that
capability. The selected network namespace stays fixed for the session. The
observer keeps its own filesystem, resolver configuration and PID visibility.
If the target's main thread has already exited, rano selects the network
namespace shared by its surviving workers. If the workers occupy different
namespaces, pass the intended worker's thread ID to `--pid`.
The startup banner and the session's SQLite report identify the selected kernel
network namespace, for example `net:[4026532801]`.

During a Linux monitoring session, a failed TCP or UDP table read marks the poll incomplete. Rano retains earlier sockets for that protocol and address family while the observed process generation, selected root and provider attribution still match. If a complete descriptor scan shows that the process released its last fd for a socket, rano retires that observation even while the endpoint table is unavailable. An incomplete descriptor scan preserves uncertain ownership. A confirmed exit, exclusion or attribution change also retires the old observation. These retirements supply neither a measured close duration nor a network retry. Healthy tables continue processing; restored selection cannot create socket observations until their table is readable again. Complete polls resume peak and concurrency checks. The final observation receipt and exit status retain the earlier failure, even after recovery.

A pattern match can become uncertain between reading a process's arguments and
checking its identity again. Rano marks the poll incomplete when this hides a
live matching process or its selected descendants, even on their first poll.
Only verified process metadata can create a socket event. `--no-descendants`
limits this check to the selected roots.

Selecting a Linux process includes sockets in all its worker threads, including
threads with independent descriptor tables. A socket shared by several threads
is counted once for that process, and provider attribution stays with the process.
If the main thread exits while workers continue, rano reads the shared command
line from a verified surviving thread and keeps observing sockets under the
original process PID. An exited thread's absent descriptor and namespace links
do not make the surviving workers unobservable.
An explicit nonleader thread ID keeps its narrower, single-thread descriptor
scope. Detected task changes or inaccessible tables make the poll incomplete;
earlier socket episodes remain open until a later complete observation can
establish their closure. If the only interruption is a descriptor that vanishes
between enumeration and inspection, rano rescans all selected tasks of that
process once in the same poll. A complete second scan with the same task
identities and states supplies the socket evidence, including sockets moved
to a different descriptor slot. Further churn still marks the poll incomplete.
Successfully read sockets can still create new events
during an incomplete descriptor scan, provided their process and supporting
thread identities remain verified. An unreadable unrelated descriptor therefore
does not hide every other socket in the process. Uncertain process, ancestry or
provider metadata still prevents new attribution, and incomplete polls cannot
establish concurrent thresholds or a new active-connection peak. A verified
change of provider or monitored root ends the earlier attribution even when a
descriptor is unreadable. Visible sockets start an episode under the new
attribution immediately. A hidden socket's earlier episode ends with unknown
duration, and its new episode starts when the socket is observed again.
If a UDP socket keeps the same inode and changes peers or returns to a local
binding, a positive sample retires its previous endpoint even during a partial
descriptor scan. The same holds for a Linux TCP socket that disconnects and
reconnects to a different endpoint on the same file descriptor, including in
TCP-only monitoring. If the descriptor still holds the inode after disconnect,
a complete TCP table can retire the old endpoint before any reconnect. When
the descriptor scan cannot confirm the inode, its prior episode stays open.
When several workers expose the same socket and its first observed holder
disappears or changes identity before validation completes, rano scans the
process once more. A surviving holder can establish that the socket is still
open. Only the later scan supplies socket observations, and the poll retains
the earlier visibility failure. A socket seen only through an unverified task
remains unreported.

If a selected process's command line becomes unreadable, a complete
descriptor scan still establishes when that process releases its last copy
of a socket. A verified co-owner can take over immediately, even before the
former primary's arguments become readable. An incomplete descriptor scan
keeps the old ownership uncertain. The transfer alone cannot trigger a
network retry, and the metadata failure stays visible in session health.

The running observer always excludes its own PID from monitored targets, including explicit PID selection and descendant expansion. Its `--pattern` arguments and PTR lookup sockets therefore cannot create apparent AI traffic. Monitored parents, siblings and other descendants remain observable.

| Command | Linux | macOS |
|---------|-------|-------|
| Monitor (default command) | Requires readable Linux procfs and target visibility | libproc backend; targets must belong to the observing user (or run rano as root) |
| report/export/diff | SQLite history, independent of procfs | SQLite history |
| status | Current activity requires a fresh observable Linux process; history remains available | Same contract, with the macOS process record as the observer identity |
| config commands | Independent of procfs | Same |

Backend differences in recorded fields:

- The ownership JSON's `inode` field holds the kernel's opaque socket handle on macOS; there are no socket inodes there.
- `start_time` is the process start time in clock ticks since boot on Linux, and in microseconds since the Unix epoch on macOS.
- TCP states use the Linux codes on both platforms (`01` established, `0A` listen, ...).
- An IPv6 socket carrying IPv4 traffic is reported as an IPv4-mapped IPv6 address, as Linux `tcp6`/`udp6` do.

WSL2 runs the Linux backend; targets must be visible inside that Linux environment and its network namespace.

### Windows

Windows is not supported. rano's observer backends use Linux `/proc` or macOS
libproc, and Unix libc functions (`getnameinfo`, `localtime_r`) that have no
Windows equivalents. On Windows, use
[WSL 2](https://learn.microsoft.com/en-us/windows/wsl/) and install the Linux
binary inside the WSL environment.

### From Source

```bash
git clone https://github.com/Dicklesworthstone/rano
cd rano
cargo build --release
cp target/release/rano ~/.local/bin/
```

### Cargo Install

```bash
cargo install --git https://github.com/Dicklesworthstone/rano --locked
```

---

## Quick Start

1. **Run with defaults** (auto-monitors claude/codex/gemini):
   ```bash
   rano
   ```
2. **Target a process name**:
   ```bash
   rano --pattern codex
   ```
3. **Log to SQLite** (default `observer.sqlite`):
   ```bash
   rano --sqlite /tmp/rano.sqlite
   ```
4. **See aggregates**:
   ```bash
   sqlite3 /tmp/rano.sqlite "select * from provider_counts;"
   ```

---

## Commands

### `rano`

Monitor observed sockets and print events/stats. TCP peer ownership does not distinguish an outgoing connection from an accepted connection.

```bash
rano --pattern claude --pattern codex
rano --exclude-pattern browser
rano --pid 1234 --no-descendants
rano --stats-interval-ms 2000 --stats-width 60
rano --log-dir /tmp/rano-logs --log-format json
rano --once
```

**Common flags**

```bash
--pattern <str>           # Repeatable process/cmdline substring
--exclude-pattern <str>   # Repeatable exclusion filter
--pid <pid>               # Repeatable PID targeting
--pid-netns               # Observe the network namespace of one --pid target (Linux)
--no-descendants          # Only exact PIDs
--interval-ms <ms>        # Polling interval
--json                    # Emit JSON lines to stdout
--summary-only            # Suppress live events
--domain-mode <auto|ptr|pcap>
--pcap                    # Force pcap mode (falls back)
--pcap-interface <name>   # Capture interface for pcap mode (default: auto)
--pcap-cache-max <n>      # DNS/SNI cache cap, >= 100 (default: 10000)
--pcap-sni-ports <ports>  # Comma-separated TLS server ports (default: 443; max 64)
--no-dns                  # Disable PTR lookups (pcap evidence can still apply)
--include-udp             # Include UDP sockets (default: enabled)
--no-udp                  # Exclude UDP sockets
--include-listening       # Include TCP listening sockets
--log-file <path>         # Append output to a file
--log-dir <path>          # Per-run log files
--log-format <auto|pretty|json>
--sqlite <path>           # SQLite file for event logging
--no-sqlite               # Disable SQLite
--db-batch-size <n>       # SQLite batch size (events per transaction)
--db-flush-ms <ms>        # SQLite flush interval in ms
--db-queue-max <n>        # SQLite queue capacity (events)
--stats-interval-ms <ms>  # Live stats cadence (default: 5000; 0 disables)
--stats-width <n>         # ASCII bar width
--stats-top <n>           # Top-N lists size
--stats-view <name>       # Stats view provider|domain|port|process (repeatable)
--stats-cycle-ms <ms>     # Rotate stats views at this interval (0 disables)
--show-ancestry           # Capture/display process ancestry chains (off by default)
--session-name <name>     # Override auto-generated session name
--retry-threshold <n>     # Connections within window before retry warning (default 3)
--retry-window-ms <ms>    # Retry detection window in ms (default 60000)
--once                    # Single poll and exit
--color <auto|always|never>
--no-color                # Disable ANSI color
--theme <vivid|mono|colorblind>
--no-banner
--config <path>           # Load key=value config
--config-toml <path>      # Load provider TOML config
--no-config
```

### Domain Attribution Modes

rano can resolve domains in two modes:

- **PTR (default)**: reverse DNS lookups on Asupersync's bounded blocking pool. No elevated privileges required; target process descriptors must still be readable.
- **pcap**: uses libpcap to capture DNS responses + TLS SNI. Requires a build with `--features pcap` and root/CAP_NET_RAW for live capture.
  If capture fails, rano logs a warning and falls back to PTR automatically.

TLS capture selects port 443 by default. Use `--pcap-sni-ports 443,8443,9443`
for HTTPS proxies, gateways or self-hosted services on other TCP ports. The
list replaces the previous setting, so include 443 to keep standard HTTPS
coverage. Config files and presets accept `pcap_sni_ports=443,8443,9443`;
`config show --json` exposes the sorted, deduplicated numeric list. Up to 64
distinct ports are accepted, from 1 through 65535 except port 53, which remains
reserved for DNS. DNS capture on UDP/TCP 53 is always retained. Port selection
applies to both live capture and offline replay, with the same bounded stream
reassembly and per-flow association checks on every selected port. This option
does not enable capture by itself or inspect encrypted application payloads.

PTR lookup never waits on the polling thread. A new endpoint initially has
`unknown` hostname evidence; a completed lookup can emit `domain_update` for a
held endpoint and correct its original SQLite row, reports and exports. A
one-poll `--once` run can finish before PTR completes. Queue saturation or an
unresolved lookup leaves the hostname unknown. The final `ptr` health object
reports requests, completions, unresolved/deferred work, cancelled jobs, pending
age, cache occupancy and `shutdown_complete`. Scratch state is limited to 64
queued requests, two resolver workers and 1,024 cached positive/negative results
with a 600-second TTL. One Asupersync scheduler worker owns the runtime; the
blocking workers start on demand and the unused I/O reactor is disabled.
Accurate lifetime statistics still grow with distinct observed identities and
names. Shutdown cancels queued work and waits at most 100 ms for runtime
teardown. A blocked system call can outlive that wait; `shutdown_complete: false`
reports this explicitly while Asupersync retains ownership of unfinished work.
Worker panics and admission failures appear as failed PTR health, separately
from an ordinary unresolved DNS answer. `--alert-unknown-domain` includes
pending PTR results. Add `--alert-unknown-grace-ms 1500` to give asynchronous
hostname discovery time before checking a still-observed unnamed endpoint.

Every resolved domain carries a **provenance source** so you can weigh
attribution confidence:

| `domain_source` | Meaning | Observation scope |
|-----------------|---------|------------|
| `sni` | Visible hostname in a captured TLS ClientHello | Full local/remote socket tuple; observed inode and capture time checked |
| `dns` | One unexpired hostname candidate from captured DNS answers | Host-global answer IP; does not prove this process queried that name |
| `ptr` | Reverse DNS on the remote IP | IP-level fallback; CDN/shared hosts may be misleading |
| *(absent)* | Unresolved or attribution unavailable | — |

The source appears as `"domain_source"` in `--json` events, in SQLite
(`events.domain_source`), in exports, and as a `[sni]`-style suffix on report
Top Domains rows.
Socket ownership metadata includes `domain_evidence`: observation scope, `capture_kind`
(`live`, `offline`, or `none`), the original capture timestamp, ambiguity flags,
the number of retained valid DNS candidates, and a sorted sample of up to eight names.
Multiple DNS candidates remain ambiguous; PTR can still provide a separately labeled
fallback. If cache pressure discards valid DNS evidence, `dns_incomplete: true`
marks candidate sets that may be missing names. A remaining single candidate then
cannot establish DNS attribution. The cache retains a bounded expiry watermark,
so newly seen IPs can also be conservative until the discarded evidence expires;
complete groups already retained in the cache stay usable. Independently observed
SNI and labeled PTR fallback remain available. DNS records expire at their observed TTL, capped at five minutes; SNI
cache entries expire after ten minutes. Expired/future captures, older reordered
SNI messages, known inode changes and retired tuples cannot supply an old association.
A hostname already observed on the same held inode remains historical evidence
after cache expiry. Sockets that disappear entirely between polls remain outside
the observer's coverage.
Each held observation also remembers the time of its latest TLS evidence or
conflict, independently of DNS/PTR fallback timestamps. Cache eviction cannot let
an older ClientHello replace a newer observed name, or make a same-time conflict
disappear. An eligible, strictly newer TLS capture can resolve a dated conflict;
a conflict with unknown timing remains ambiguous.
Report domain/provider groups containing multiple provenance kinds are labeled
`mixed`; a single SNI row does not promote other DNS/PTR/unresolved observations
in that group to SNI evidence.

Late associations emit `domain_update` records to live output and file logs, linked
by the observation ID inside decoded `ownership_json`. SQLite corrects that
original connect row rather than inserting another connection. The correction changes
its hostname evidence and preserves the socket holders and kernel state sampled at
opening. Later alert and close rows carry their own sampled ownership. Exports and reports see the corrected
provenance with unchanged connect/close/provider counts; metadata-write failure is
reported separately and makes the run unsuccessful.

A completed PTR lookup is also applied when a previously observed socket closes
before the next poll. Its opening row, close row and any late domain alert retain
the same observation ID and explicitly use `ptr` / `reverse-ip` provenance.
Closing observations do not start another lookup.

Delayed capture can correct a closing observation only within its recorded
observation interval. TLS evidence must have an original capture timestamp at
or after the first successful socket observation and at or before the last one;
reconciliation never binds an absent inode or changes a replacement socket's
cache entry. A newly observed inode reusing an active TCP tuple must wait for
fresh evidence after reuse is observed, even if the old cache binding was absent
or evicted. Retiring a TCP connection records a boundary even when its hostname
mapping has not arrived, so a packet queued during the closing poll cannot name
a replacement in a later poll. These records share the configured cache cap;
when a recorded boundary is evicted or cleaned up, newly created flow records
inherit a conservative time floor. A backward clock does not erase that boundary.
DNS evidence remains IP-scoped and is evaluated at the last socket
observation. Forgotten DNS versions, expired-history cleanup and cache eviction
make historical candidate sets incomplete rather than establishing a unique name.

On shutdown, rano stops capture and drains accepted mappings, then collects
already completed PTR results before finalizing SQLite. Eligible corrections and
late domain alerts reach live output, file logs and the original durable rows.
This final reconciliation preserves observation times and connection counts;
it does not invent close events for sockets still held at exit. An unfinished
lookup can still leave a one-poll run unresolved.

Pcap capture supports Ethernet and Linux cooked SLL/SLL2 frames, including up to
two VLAN tags. This enables `--pcap-interface any` for host-wide Linux capture and
offline replay of captures made with `tcpdump -i any`. BSD NULL/LOOP and headerless
RAW/IPV4/IPV6 formats also support DNS/SNI attribution. NULL replay handles either
capture byte order and the documented BSD IPv6 family values; LOOP requires
network byte order. Offline checks cover real DNS observations and SNI mapping
delivery. Real TLS socket association through these new formats, native macOS
capture and individual live interfaces still require runtime qualification.
Capture filters select DNS/TLS traffic for the actual datalink; the bounded
parsers validate packet framing and IP version before accepting hostname
evidence. Other datalink types produce an
actionable startup warning and fallback. Live idle timeouts keep
the capture worker running. Final summaries expose `pcap` packet/mapping/delivery/
drain/loss counters, kernel/interface drop snapshots, state and errors. Mapping
loss or a runtime capture failure warns, falls back to PTR (or unresolved names
with `--no-dns`) and ends with a nonzero status while preserving valid socket
observations. Offline EOF is successful completion; truncated-file read errors
are failures. Queue delivery/drain counters describe parsed messages, not a
guarantee that every message contains unexpired hostname evidence.

When replaying `RANO_PCAP_FILE`, choose a separate filesystem path for the
SQLite history. Rano checks the database and its WAL, shared-memory and
rollback-journal files before opening outputs. It rejects a collision even
through a symbolic link or hard link, including when the input is invalid
and capture would otherwise fall back. Use a filesystem path or `:memory:`
for `--sqlite` during offline replay, or select `--no-sqlite`.

DNS-over-TCP capture processes coalesced replies and can reassemble length prefixes
and message bodies split across TCP segments after an observed SYN. TLS capture
can likewise assemble the first visible ClientHello across consecutive TLS records
and TCP segments. In a tuple's first observed connection epoch, later segments can
arrive before earlier ones: up to 32 disjoint ranges within a 256 KiB forward
window wait for the missing bytes. Every queued overlap is checked before any
hostname is emitted. Each completed DNS message or ClientHello retains its
first-byte capture time, so delayed replay does not refresh old evidence.

Reassembly tracks at most 128 directional flows and reserves at most 4 MiB of
payload buffers, including queued ranges and temporary copies while they drain,
with a 30-second idle limit in both processing and capture time.
DNS buffers are bounded by the DNS length field. Each TLS record is limited to
16 KiB; a ClientHello can span at most 256 handshake records and 256 KiB of handshake
content. All retained TLS record headers count against the shared wire-buffer
budget; completed multi-record decoding uses one temporary copy of at most
256 KiB. Identical retransmissions are accepted; unfilled gaps cannot supply
assembled hostname evidence, and conflicting overlaps reject the affected stream.
FIN/RST still retires an incomplete direction immediately.
Starting capture midstream permits complete messages in one packet for previously
unseen directions; fragmented messages require a captured SYN. Connection history
retains up to 4096 directions independently of payload buffers, so retiring a
known stream cannot restore midstream fallback. When that history fills, SYN-less
fallback stops for the rest of the capture, while observed SYNs can still establish
streams. A separate history of up to 4096 observed directions restricts queueing
to the first observed epoch. Replacement, retired or previously observed tuples
retain ordered processing; history exhaustion disables new queue grants while
existing eligible streams may finish. If a replacement TLS connection's server
handshake was missed, ClientHello pieces must agree on the peer acknowledgement.
With a captured server handshake, observed contiguous response bytes can support
acknowledgement changes up to and including the server's FIN. Rejected payloads and discarded unfinished
buffers, including pending-only streams at shutdown, are counted in
`rejected_frames`. These limits are separate from the DNS/SNI cache controlled by
`--pcap-cache-max`.

On configured TLS ports, rano also recognizes plaintext HTTP/1.0 and HTTP/1.1
CONNECT upgrades in a first observed, SYN-anchored TCP epoch. A valid request and
a contiguous successful (2xx) proxy response must be observed before the inner
TLS ClientHello can supply SNI. Request and response headers are each limited to
16 KiB and share the capture payload budget. CONNECT authorities and header
values are never used as hostnames or written to output. Incomplete, rejected or
reused tunnel preludes remain unresolved and contribute to capture rejection
accounting. TLS-encrypted proxy headers remain opaque.

Examples:

```bash
# Prefer pcap attribution (falls back if unavailable)
rano --domain-mode pcap
rano --pcap --pattern claude

# Observe Linux interfaces together, including loopback and VPN traffic
rano --pcap --pcap-interface any

# Include an HTTPS proxy on an alternate port
rano --pcap --pcap-sni-ports 443,8443

# Include a plaintext HTTP CONNECT proxy listening on port 3128
rano --pcap --pcap-sni-ports 443,3128

# Force PTR mode (no packet capture)
rano --domain-mode ptr
```

Offline replay requires a pcap-enabled build and a regular capture file; it does
not require root. It preserves original capture timestamps and streams all
messages through a bounded queue, including with `--once`. Old fixture records
may be expired and never become fresh evidence simply because they are replayed:

```bash
RANO_PCAP_FILE=tests/fixtures/pcap/dns-fixture.pcap \
  rano --pcap --once --json --no-banner
```

Ctrl-C interrupts replay between mappings and during idle queue waits. Shutdown
stops the capture worker and drains the mappings it already delivered; any mapping
abandoned under backpressure remains visible in capture loss counters. An
uninterrupted replay consumes the complete queue through producer disconnection,
so a completion-state race cannot discard its final mappings.

The pcap E2E scripts generate current packet fixtures for real held sockets and
also test real live capture inside a private Linux network namespace. TLS
extraction requires one complete visible ClientHello within the bounded record
and stream assembly limits above. Reordering outside these bounds, encrypted ClientHello
inner names and encrypted DNS
are not reconstructed; an outer SNI name is not proof of an ECH inner name.

### `rano update`

Update the installed binary.

```bash
rano update
rano update --version v0.1.0
rano update --system
rano update --owner your-org --repo rano --branch main
```

The update source defaults to `Dicklesworthstone/rano` in every working directory.
A project's Git remotes do not select the installer that rano downloads and runs.
To select a different source, provide both `--owner` and `--repo`, or set both
`RANO_OWNER` and `RANO_REPO`. A complete CLI pair takes precedence over environment
settings; incomplete or invalid selected overrides fail before any download.

The installer ref comes from `--branch`, then `RANO_BRANCH`, then `main`.
Slash-containing refs such as `feature/routing` and full tag refs are supported.
Literal URL characters and UTF-8 ref names are encoded as part of the ref;
traversal, empty components and invalid Git ref syntax are rejected before
transport. `--version` still selects the release installed by that installer.

### `rano sessions`

Discover the run IDs available for reports, exports, session comparisons and
new-peer baselines without querying SQLite yourself.

```bash
# Show the 20 most recent recorded sessions
rano sessions --sqlite observer.sqlite

# Browse another page or find sessions with an exact, case-sensitive name
rano sessions --limit 50 --offset 50
rano sessions --name "before-upgrade" --json

# Use a returned run ID to inspect or compare recorded history
rano report --run-id "12345-1705512345000" --strict
rano diff --old "12345-1705512345000" --new "12345-1705512355000"
```

The catalog includes sessions with no stored events, sessions that lost all their
events, and older runs found only in event rows. It shows full run IDs, names,
recorded start/end times, stored event counts and observation/persistence quality.
`--limit` accepts 1–1000 entries (default 20); `--offset` skips entries after the
optional exact `--name` filter. JSON includes `meta.truncated` and
`meta.next_offset` for paging.

Known session start times sort newest first. Runs without session metadata use
their last event time; missing or invalid chronology sorts last. JSON identifies
this basis through `order_basis` and provides the normalized `order_ts`, while
preserving recorded start/end strings. Each page uses one read-only snapshot;
concurrent inserts can shift offsets between separate commands.

Lifecycle labels describe the record: `ended`, `unfinished`, `legacy` (event rows
only), or `unknown` (metadata without an end-time column). An unfinished record
does not establish that a monitor is running. Catalog quality summarizes recorded
receipts; use `report --run-id <id> --strict` to check retained event counts against
those receipts. Events with null or empty run IDs appear as a database-wide
`unidentified_events` count, even when a name filter or page is selected.

### `rano report`

Generate reports from SQLite event history.

```bash
# Show latest session report
rano report --latest

# Show specific session by run_id
rano report --run-id "12345-1705512345000"

# Filter by time range
rano report --since 24h                    # Last 24 hours
rano report --since 7d                     # Last 7 days
rano report --since 2026-01-17             # Since date
rano report --since 2026-01-17T10:00:00Z   # Since timestamp

# Combine filters
rano report --since 2026-01-17 --until 2026-01-18

# Output options
rano report --latest --json                # JSON output
rano report --latest --strict --json       # Verify the archive before reporting
rano report --latest --peers --top 30      # Rank peer openings by provider and process
rano report --latest --processes --top 20 # Discover recorded owners and monitored roots
rano report --since 24h --alerts --json    # Count stored alert emissions by kind and severity
rano report --latest --top 5               # Top 5 domains/IPs
rano report --sqlite /path/to/rano.sqlite  # Custom database

# Color control
rano report --latest --color always
```

**Investigating one recorded process tree**

Start with `rano report --latest --processes` to discover the recorded primary
owners and monitored roots. Each group includes the run ID, owner PID and start
value, root PID and start value, provider, and process name. Reused PIDs and
different root generations stay separate. An exec or provider change can create
separate label groups for the same process generation. The report reads stored
identities without consulting live processes or exposing command lines; it
works even when ancestry capture was disabled.

Start values are canonical decimal strings covering the full unsigned 64-bit
range, not UTC timestamps. Missing or invalid ownership evidence leaves the
corresponding generation/root fields null, with explicit completeness flags
and unknown counters. Events without a usable run/owner identity remain in the
unattributed count. A legacy archive without the PID column reports the whole
inventory as unavailable.

Reports and exports accept the same identity selectors:

```bash
# All recorded children attributed to this monitored agent root
rano report --run-id audit-session --root-pid 4100 --peers --alerts --json

# One recorded primary socket owner
rano export --run-id audit-session --pid 4123 --format jsonl

# One monitored-root generation and its recorded children
rano report --run-id audit-session --root-process 4100:56789 --processes --peers --alerts

# One primary-owner generation, using start_time from the inventory
rano export --run-id audit-session --process 4123:56810 --format jsonl

# The opening, later alerts and close belonging to one exact observation
rano export --run-id audit-session --observation-id 'audit-session:17' --format csv
```

Use the actual observation ID stored in the event or its `ownership_json`.
`--pid` matches the stored primary owner; `--root-pid` matches the recorded
monitored root, including its attributed children. These selectors inspect
history, so they do not consult today's process tree or match every shared
socket holder. Numeric PID selectors include all recorded generations of that
PID within the run/window. Use `--process PID:START_TICKS` or
`--root-process PID:START_TICKS` to select one exact recorded generation.
Take `START_TICKS` from the inventory's `start_time` or `root_start_time`,
respectively. It is a decimal unsigned 64-bit kernel value, including zero;
leading zeroes normalize, and large values retain their exact identity.
The same PID/start pair may occur in different sessions or boots, so also use
`--run-id` or `--latest` when investigating one stored session.
Repeat a selector to include any of its values. Different selector kinds and
existing filters must all match. Generation selectors match whole pairs:
`--process 10:100 --process 20:200` does not select `10:200` or `20:100`.
Observation IDs are case-sensitive exact text.

Report event counts, durations, domains, peers, alerts and event peaks follow
the selection. Peaks still include matching history before the window to
establish its opening balance. JSON identifies the selected identities in
`meta.event_filters` and uses `metric_scope="selected_events"`. Session metadata,
quality receipts and session alert totals retain their full-session scope;
`--strict` cannot hide a failed session by selecting a different process.
When generation selectors are used, `meta.event_filters` includes `processes`
and/or `root_processes` arrays of `{"pid":4123,"start_time":"56810"}` objects.
These arrays are absent otherwise. CSV and JSONL exports remain selected event
rows without an added metadata row.
Legacy archives remain readable, but requesting a selector whose identity
column is absent returns an explicit error. Malformed or wrongly typed root
metadata never establishes a root match. Exact-generation selection additionally
requires ownership metadata to belong to the independently stored primary PID;
missing, mismatched, or wrongly typed generation evidence cannot match. Owner
and root completeness are independent, so a known root can be selected even
when its child's own start value is unavailable.

**Report sections**

- **Observation and Persistence Quality**: failed sessions, unavailable final accounting, and full-session observation and SQLite loss totals
- **Session**: run ID, start/end times, duration, host, patterns
- **Summary**: total events, connects, closes, filtered connect-close balance, observed event peak, and average/maximum valid close duration with sample count
- **Providers**: event/connect/close counts and distinct observed domains and peer IPs per provider
- **Top Domains**: most observed domain/provider groups, including unresolved `unknown` groups
- **Top IPs**: most observed peer IPs with a stored representative domain when available
- **Remote peer openings** (`--peers`) show which provider and process name
  used each TCP or UDP peer, including IP and port, even without DNS.
  Use this section to review a baseline before enabling `--alert-new-peer`.
  It counts each stored `connect` once and excludes closes, alerts and
  local-only sockets. Accepted TCP clients can also appear. JSON `peers`
  includes `classified` and `unclassified` opening counts and `distinct_groups`
  before the global `--top` limit. Its `groups` list is ranked by openings.
  Missing peer or process columns produce `available: false`.
- **Recorded process inventory** (`--processes`) groups primary owners and
  monitored-root generations with event/connect/close counts, endpoint domain/IP
  diversity, alert flags, and first/last event times. Local-only sockets do not
  inflate endpoint metrics. Unknown and unattributed counts, distinct groups,
  and distinct complete root identities cover the whole selection before
  `--top` limits the displayed list; `--top 0` retains these totals. JSON uses
  the optional `processes` object. Invalid timestamps make the affected group's
  first/last times unavailable. See [the inventory schema](docs/report-design.md#recorded-process-inventory)
  for identity validation and legacy behavior.
- **Hourly Activity**: UTC hour bins with event counts per provider
- **Stored alerts** (`--alerts`) count emissions by kind and severity within the
  requested window. A hostname can resolve after the opening, so the alert
  timestamp determines which window contains the match. Older flags without a
  usable receipt fall back to event time and report the number of fallbacks.
  An archive without alert flags reports stored alert history as unavailable.
  JSON `alerts.session_totals` also shows how many alerts the monitor emitted
  and how many it suppressed during cooldown across the full selected sessions.
  Check `accounted_sessions` and `unavailable_sessions` for coverage. Missing
  measurements yield null totals when no session supplied counters.

All report sections use one database read snapshot. JSON schema `meta.version = "2.0"` labels filtered metrics separately from full-session metadata. Durations include only nonnegative integer `duration_ms` values on close rows; absent samples produce `null`, while a measured zero remains zero. Domain/IP counts exclude unknown domains and absent peer addresses. Count ties sort by name, and an IP with several known domains uses the alphabetically first as its display representative.

Observed socket durations use a monotonic clock. Adjusting the system date or
time does not inflate duration alerts or erase a close's elapsed-time sample.
If a socket disappears during a visibility gap, its close has no measured duration
and does not contribute to duration alerts or retry counts.
Live-statistics rotation and SQLite batch-flush deadlines also use elapsed time.
Event timestamps and capture correlation retain wall-clock time; timestamps
across a clock adjustment can therefore be nonmonotonic even when the measured
duration is valid.

Completed sessions also retain `session.observation`: total `polls`,
`incomplete_polls`, `observation_errors`, a `failed` flag, and optional `pcap` and
`ptr` health objects matching the final monitor summary. An unreadable or missing
requested process can leave valid connection rows and healthy SQLite persistence
while observation quality is degraded. A later complete poll does not erase that
earlier gap. Incomplete polls, capture loss or runtime capture failure, and PTR
worker failure make the monitor exit unsuccessfully; ordinary unresolved PTR
lookups remain explicit health counters. A capture startup fallback is still
reported by the startup warning and the session's effective domain mode.

Observation accounting, the session end marker and SQLite accounting commit
together after final hostname reconciliation. Legacy and unfinished sessions
report `observation: null` (final accounting unavailable). Reports remain read-only
and reject corrupt health metadata. Observation quality describes recorded
monitoring failures, separately from final stdout/file delivery and the limits
of polling; it does not certify that every network connection was observed.

Every report also includes aggregate `quality`, including reports without
`--latest` or `--run-id`. A session that lost every event still contributes its
recorded failure receipts. The state is `degraded` when a selected session has
recorded failure, `unknown` when accounting is unavailable, `no_recorded_failures`
when all selected final receipts are available without recorded failure, or
`no_selected_sessions` when the selection contains no sessions or unidentified
events. Legacy and unfinished sessions retain explicit unavailable counts;
events without a run identity are counted separately.

`report --strict` checks each selected session's retained event count against its
final SQLite receipt in the same snapshot as the report. Strict report, export
and diff also reconcile retained endpoint openings and closures against each
available finalized session total. Listener and bound UDP lifetimes are counted
separately. For an imported close missing peer fields, the report, diff, and
strict receipt checks use its observation ID to find matching openings in the
same session, including openings before the selected window. When all matching
openings are listeners or bound UDP sockets, the close contributes only to raw
event counts. When its kind remains unknown or conflicting, report metrics
count the close as an endpoint by convention and strict receipt checks allow
either classification. These checks cover the
entire session even when the report shows a smaller time window. A count
mismatch, a missing or failed final receipt, an unidentified event in the
selection, or a selection with no sessions causes a nonzero exit before any
pretty or JSON output. A finalized, lossless session with zero events passes.

Strict report, export and diff also check socket identities when the ownership
metadata contains an observation ID. Each ID within a run must have one opening
and at most one close. The embedded ID must agree with the event column. A
different peer, socket inode or process generation on the close invalidates
the episode even when all counts still match. Changes to process names,
arguments, co-owners, kernel state and hostname evidence are allowed. Extra
alert rows can share the same ID. Archives without these identities retain the
count checks. These checks cannot detect every consistent rewrite of history.

New sessions record their emitted and suppressed alert counts when monitoring
ends. Strict readers compare the emitted count with the number of flagged rows
and check the stored alert timestamps, kinds, severities and observation IDs.
An opening that lost its alert can still leave the right number of events.
That session now fails strict checks, even if the missing alert falls outside
the requested window. Older sessions without alert counters remain readable.

Quality receipts cover full sessions overlapping the selection, even when
event metrics use a narrower time window. Selection includes both contributing
event identities and overlapping session metadata, including empty sessions.
Recorded UTC start/end times bound finalized sessions conservatively when a
clock rollback reverses them. Receipt totals are never prorated to the window.
Degraded and unknown session counts can overlap when one receipt records failure
and another is missing. Contradictory persistence totals or invalid failure flags
are rejected instead of being rendered as successful accounting.

Connection counts, durations, peaks, endpoint rankings and ancestry connection counts exclude listener and bound-UDP lifetimes, including their `close` rows. Those observations and synthesized alerts remain in total events, provider event totals and hourly activity. Domain comparisons in `diff` likewise use known endpoint hostnames, so local socket or alert activity cannot manufacture a hostname change. Existing `provider_counts` and `session_summary` SQLite views adopt the corrected connection counts when monitoring next opens the database; stored observations are preserved.

`summary.peak_active` reconstructs the stored connect/close ledger in UTC timestamp and event-ID order, carrying earlier history into a selected window. Aggregate reports take the maximum per session; they never add separate observers together. This event-order peak can differ from the monitor's reconciled poll-boundary peak and cannot recover connections missed by polling. Missing opening history, invalid timestamps, absent run identity or event ordering, and windows with no endpoint events produce a typed `peak_unavailable_reason`. Unfiltered reports count malformed-time rows in `unbucketed_events`; time-filtered queries refuse timestamps they cannot order. The filtered connect-close balance is historical arithmetic and can be negative when a window contains only closes.

Finalized session reports also include `session.observation.sampled_peak_active`,
the highest number of active peer connections measured at the end of a complete
poll. Replacing a connection within one poll can produce two adjacent opening
records before the old close record, yet the sampled peak can remain one. A
complete poll with zero connections measures zero. An archive that predates this
measurement, or a run with no complete poll, has no measured peak. Time filters
retain this full-session value. In `quality.observation`,
`max_sampled_peak_active` is the largest available measurement across the
selected sessions, and `sampled_peak_sessions` counts the sessions supplying it.

Time-filtered reports and exports reject a selected archived event with a
missing timestamp. An undated event could fall on either side of a time bound.
Unfiltered reports retain it in `unbucketed_events`. A strict time-filtered
export checks every candidate session before emitting data, including events
without a run identity.

**Time range formats**

- Relative: `1h`, `24h`, `7d`, `30m`, `1w`
- Date: `2026-01-17` (interpreted as midnight UTC)
- RFC3339: `2026-01-17T10:00:00Z`

Dates are checked against the Gregorian calendar. Timestamps accept a known numeric offset or `Z`, lower-case `t`/`z`, and up to nine fractional digits; query comparisons normalize both stored timestamps and boundaries to fixed nanosecond UTC precision. Leap-second inputs and the unknown offset `-00:00` are rejected explicitly. Relative arithmetic is checked, and `--since` must precede `--until`; the start is inclusive and the end exclusive.

New event, session, and heartbeat timestamps retain nine fractional UTC digits.
Relative windows retain the fraction of their reference instant. Same-second
sessions can therefore be ordered by their recorded start times, and fractional
report/export boundaries select the corresponding recorded events. Historical
whole-second rows remain readable at their stored precision.

`--latest` selects the newest session by metadata start time, including a valid empty session, with run ID as a deterministic tie-breaker. An events-only legacy database falls back to each run's latest normalized event. Explicit run IDs and unambiguous session names are accepted by report/export/diff; a missing reference or duplicate name fails with an actionable error. Diff thresholds must be finite and within `0..100`, and lists/count ties have stable ordering.

### `rano diff`

Compare the stored observations of two monitoring sessions. Both pretty and JSON
output identify the comparison basis as `stored_observations` and include validated
quality accounting for the old and new sessions. A lost event can make a process or
domain disappear from stored history while its connection remains open; a set
difference therefore does not establish actual appearance or disappearance.

Session resolution, final quality receipts, and all domain, endpoint, process, and provider
counts share one database snapshot, so an active monitor can keep writing while the
comparison remains consistent.

```bash
# Compare two run IDs
rano diff --old "abc123" --new "def456"

# Lower significance threshold and output JSON
rano diff --old "abc123" --new "def456" --threshold 25 --json

# Compare named sessions
rano diff --old "morning-claude-audit-2026-01-20" --new "afternoon-claude-audit-2026-01-20"

# For automation: require finalized receipts with no recorded failures on either side
rano diff --old "abc123" --new "def456" --strict --json

# Compare corresponding agent trees whose root PIDs changed between sessions
rano diff --old "abc123" --new "def456" --old-root-pid 4100 --new-root-pid 5200 --json

# Select exact root generations when a PID was reused within a session
rano diff --old "abc123" --new "def456" --old-root-process 4100:56789 --new-root-process 5200:67890 --json
```

Diff can select recorded events independently on each side using
`--old-pid` / `--new-pid`, `--old-root-pid` / `--new-root-pid`, and
`--old-observation-id` / `--new-observation-id`. Use `--old-process` /
`--new-process` or `--old-root-process` / `--new-root-process` with
`PID:START_TICKS` to select exact owner or root generations. Repeat a flag to include several
values. Values within one selector are OR'd, while different selector kinds
are AND'd. A side with no selectors includes its entire session.

PID selectors match the recorded primary owner and include all its recorded
generations in that session. Root selectors use the stored monitored root,
including its attributed descendants. Exact-generation selectors match the whole
PID/start pair, retaining the full unsigned start-value range. Observation IDs match exact, case-sensitive
episode identities within the corresponding session. These choices use the same
archive rules as report and export, including explicit errors for missing columns.

All domain, process, provider and endpoint differences use the selected events.
When either side is filtered, JSON includes `metric_scope: "selected_events"`,
`event_filters.old` and `event_filters.new`, and `selected_event_counts.old` /
`selected_event_counts.new`. Pretty output also identifies both selections and
their stored row counts. Zero matches are shown explicitly. Session quality and
strict validation still cover each complete session, so selecting one healthy
tree cannot hide lost observations or failures elsewhere in the same run.

The default comparison remains available for degraded, unfinished, and legacy
histories. In JSON, `quality.old` and `quality.new` use the report quality schema:
`state`, session counts, final SQLite persistence counters, and observation counters.
`degraded` means at least one final receipt records a failure; `unknown` means final
accounting is unavailable. An absent `end_ts` column in an older archive is unknown
finalization evidence, not proof that its session is unfinished. A session with an
explicit NULL end timestamp is unfinished, and imported receipts for it are not
treated as final.

`--strict` requires both sessions to have finalized, validated observation and SQLite
receipts with no recorded failures. It compares each session's persisted count
with the number of event rows still present in the archive. A mismatch, or unknown or degraded quality, returns a nonzero
status before any stdout, with the affected side, run ID, accounting details, and
guidance to select a finalized session, rerun monitoring, or omit `--strict` for
inspection. Corrupt or inconsistent receipts are errors in either mode. Passing
strict mode means no failures were recorded; polling still cannot prove that every
short-lived connection was observed.

**Stored observation differences**

- **Domains observed only in new/old history**: set differences between retained
  endpoint observations (`new_domains` and `removed_domains` in JSON).
- **Domain count changes**: changes in retained endpoint event counts at or above
  `--threshold` (`changed_domains`).
- **Remote endpoint openings**: compare TCP and UDP peers by protocol, IP and
  port even when DNS is off. Each stored `connect` counts once. A later close
  does not count again. Remote peers can include clients of an accepted
  connection. Local listeners, UDP binds and alert rows do not count.
  JSON `remote_endpoints.changes` lists `proto`, `remote_ip`, `remote_port`,
  `old_count` and `new_count`. Peers observed on only one side always appear.
  Shared peers appear when their count changes by at least `--threshold`
  percent of the old count. IPv4-mapped IPv6 addresses compare as IPv4.
  `old_unclassified` and `new_unclassified` count excluded openings without
  a usable peer. An archive missing a required peer column returns
  `remote_endpoints: null`.
- **Which processes used each peer**: two providers can swap peers while
  every peer total and provider total stays the same. The comparison also
  groups openings by peer, stored provider and process name (`comm`). It
  applies `--threshold` independently to each group. JSON
  `endpoint_attribution_changes` adds `provider` and `comm` to the peer
  change fields and is `null` when peer comparison is unavailable. PIDs
  can change between runs, so processes with the same labels share a
  count. A label change alone can also produce a difference.
- **Processes observed only in new/old history**: process-name set differences in
  retained event rows (`new_processes` and `removed_processes`).
- **Stored provider event counts**: all per-provider count changes in retained
  event rows (`provider_changes`). The threshold does not filter these.

When no differences meet those rules, the result describes the stored observations
at the selected threshold. Equal stored history does not establish unchanged behavior.

### `rano status`

One-line status output for shell prompt integration (PS1, starship, etc.).

```bash
# Default one-line format
rano status

# Custom format template
rano status --format '{active}/{total}'

# Custom SQLite database
rano status --sqlite /path/to/rano.sqlite
```

**Template variables**

| Variable | Description |
|----------|-------------|
| `{active}` | Endpoint count in a fresh valid poll from the live observer |
| `{total}` | Historical endpoint observations this session |
| `{anthropic}` | Historical Anthropic endpoint observations |
| `{openai}` | Historical OpenAI endpoint observations |
| `{google}` | Historical Google endpoint observations |
| `{session_name}` | Current session name (if available) |
| `{state}` | `fresh`, `ended`, `stale`, `degraded`, `unverified`, or `unavailable` |

**Default format**: `{active} active | anthropic:{anthropic} openai:{openai}`

Activity comes from the monitor's published poll count, with its host and PID/kernel-start-time identity checked. Its observation timestamp must be no older than the greater of five seconds or three configured poll intervals; a blocked or stopped monitor cannot refresh it by publishing old observations later. Finalized sessions always return zero current activity without inventing close events. Legacy history lacks this proof and returns zero activity with `unverified`; its totals and name remain available. A newer empty session still takes precedence. Counts and metadata are read from one SQLite snapshot while the monitor keeps writing. Database/query errors are returned explicitly.

A poll published after SQLite loses an event or metadata reports `degraded` and
zero current activity, even if the queue has since drained. Later successful
writes cannot restore missing history. Accepted events still waiting to be
written do not by themselves indicate loss. A temporary process-visibility
failure can recover to `fresh` after a complete valid poll when SQLite has lost
no data; the final summary still records the earlier observation failure.

**Shell integration examples**

```bash
# Bash PS1
PS1='$(rano status 2>/dev/null) \$ '

# Zsh RPROMPT
RPROMPT='$(rano status 2>/dev/null)'

# Starship custom command
[custom.rano]
command = "rano status 2>/dev/null"
when = "command -v rano"
```

**Performance**: Status reads a consistent database snapshot and checks observer identity. Query time depends on the database and host; the original <50 ms design target is not a current latency qualification.

---

## Alert Thresholds

rano can alert when observed endpoint episodes match domain patterns or reach concurrent-count thresholds. Pretty alerts appear on stderr; JSON alerts share stdout with observation records.

### Quick Examples

```bash
# Watch for connections to suspicious domains
rano --alert-domain "*.evil.com" --alert-domain "*.malware.org"

# Save a normal run, stop it with Ctrl-C, then watch for new peers
rano --sqlite team.sqlite --session-name approved-run
rano --sqlite team.sqlite --alert-new-peer approved-run

# Warn when this provider/process observes a hostname absent from a baseline
rano --sqlite team.sqlite --pcap --alert-new-domain approved-run

# Alert when concurrently observed endpoints reach 100
rano --alert-max-connections 100

# Alert when any provider reaches 50 concurrently observed endpoints
rano --alert-max-per-provider 50

# Alert when an endpoint closes after more than 30 seconds
rano --alert-duration-ms 30000

# Alert while an observed endpoint remains open beyond 30 seconds
rano --alert-active-duration-ms 30000

# Alert on endpoints without resolved hostname evidence
rano --alert-unknown-domain

# Give PTR or captured DNS/SNI 1.5 seconds before checking an unnamed endpoint
rano --alert-unknown-domain --alert-unknown-grace-ms 1500

# Combine multiple alerts for security monitoring
rano --alert-domain "*.suspicious.com" \
     --alert-max-connections 200 \
     --alert-unknown-domain \
     --alert-bell
```

### Alert Flags

| Flag | Description |
|------|-------------|
| `--alert-domain <pattern>` | Watch primary hostnames and retained DNS candidates with distinct alert kinds (repeatable glob) |
| `--alert-new-peer <session>` | Warn on an opening absent for this provider and process name in a finalized run ID or unambiguous session name |
| `--alert-new-domain <session>` | Warn on primary hostnames absent for this provider and process name in a fully attributed finalized session |
| `--alert-max-connections <N>` | Alert when total active connections reach N (fires at >= N) |
| `--alert-max-per-provider <N>` | Alert when any provider reaches N concurrently observed connections (fires at >= N) |
| `--alert-duration-ms <N>` | Alert when an endpoint closes with duration greater than N ms |
| `--alert-active-duration-ms <N>` | Alert while a positively observed endpoint remains open for more than N ms |
| `--alert-unknown-domain` | Alert on connections to unresolved IPs |
| `--alert-unknown-grace-ms <N>` | Wait until an unnamed endpoint is positively observed at least N ms after its first observation (default: 0) |
| `--alert-bell` | Ring terminal bell on alert |
| `--alert-cooldown-ms <N>` | Suppress duplicate alerts within N ms (default: 10000) |
| `--no-alerts` | Disable all alerting |

Global and provider thresholds are evaluated once after each complete, valid
poll has reconciled new and closed sockets. A replacement in the same poll does
not create a transient breach. If process or socket visibility is incomplete,
previous episodes are retained, but those uncertain counts cannot trigger a
threshold alert, consume its cooldown, or raise the peak. Evaluation resumes
when visibility recovers. Alerts tied to an individual endpoint actually
observed in a partial poll can still fire. Ongoing breaches and re-crossings can
alert again after the configured cooldown; `per_provider` retains lifetime
totals, while `active_per_provider` in the final JSON summary reports retained
endpoint counts. Peak activity is sampled only at valid poll boundaries;
`observation_errors` identifies a run that encountered incomplete observations.

Live duration alerts use monotonic elapsed time from the episode's first
observation. Each TCP or connected UDP endpoint can emit `active_duration`
when a poll positively observes it still open beyond the configured threshold.
Listeners, bound UDP sockets and earlier observations merely retained through
a visibility gap cannot trigger this rule. An independently observed endpoint
can still warn when an unrelated process makes the overall poll incomplete.
Polling does not establish the socket's original creation time or continuous
visibility between samples.

A close-duration sample also requires evidence that the selected ownership ended
between consecutive observations. When a live process leaves the selected scope,
its retirement has no measured duration unless the socket is positively observed
under continuing ownership. Scope loss alone cannot trigger a close-duration
alert or contribute a duration sample to reports.

The live rule can warn again after `--alert-cooldown-ms`; its cooldown applies
separately to each endpoint episode. It is independent of the close-only
`--alert-duration-ms` rule, so both can use different thresholds and produce
their own receipts. In config files and presets, use
`alert_active_duration_ms=30000`. The value must be at least one millisecond,
and `--no-alerts` disables both duration rules.

### Waiting for hostname discovery

`--alert-unknown-domain --alert-unknown-grace-ms 1500` checks an unnamed TCP or
connected UDP endpoint on the first positive socket observation at or after
1,500 ms from the episode's first observation. The default grace is zero,
which keeps the immediate check. A grace setting alone does not enable the
rule. Config files and presets use `alert_unknown_domain=true` and
`alert_unknown_grace_ms=1500`; the CLI can override the delay, including zero.

The delay uses monotonic time and does not block DNS work or polling. A name
resolved before the check prevents the unknown-domain alert, while a watched
name can still trigger its own domain alert immediately. Pending, deferred or
failed resolution remains unknown when the grace expires; the alert is not a
claim that a DNS query failed. PTR and capture health remain the source of that
diagnostic detail.

Each episode gets one eligible unknown-domain check. The existing per-IP
cooldown can suppress another episode's check, and later polls do not retry
that suppressed check. A short episode that closes before the grace is reached
does not warn. Neither `--once`, shutdown reconciliation nor a retained socket
through a visibility gap can mature a deferred check without a positive sample.
Listeners and unconnected UDP binds do not participate. This is sampled
observation age, not the socket's original creation time or proof of continuous
visibility between polls.

The immutable `unknown_domain` receipt includes `grace_ms` and
`observed_duration_ms`. A delayed receipt marks the original opening if it has
no prior alert; otherwise it gets a separate associated alert row. This keeps
stdout, file logs, report alerts and exported `alert_json` aligned without
inventing another connection or overwriting an earlier peer/domain receipt.

### Watching ambiguous DNS evidence

`--alert-domain '*.watched.example'` also examines every retained DNS candidate
for a peer IP, including names beyond the eight-name sample shown in ownership
metadata. A matching candidate that differs from the endpoint's primary hostname
emits a **warning** with `kind="dns_candidate_match"` and
`candidate_scope="host-ip"`. The first matching configured glob is used for
each candidate. The existing primary-hostname match remains a separate alert.

A candidate warning means a captured DNS answer associated the watched name
with the peer IP. It does not establish that the monitored process queried or
contacted that hostname. Existing SNI/PTR attribution stays intact. The receipt
records `candidate_domain`, `candidate_source`, the original capture timestamp
and live/offline kind, candidate count, sample truncation, and cache
incompleteness. Expired candidates and evidence newer than the endpoint's last
positive observation cannot trigger this rule. Evicted candidates cannot be
matched; `dns_incomplete` continues to identify incomplete cache history.

These warnings have independent cooldowns for each peer IP, candidate and
matched pattern. Positive polls can warn again after cooldown; finalization
only checks evidence delivered since the last evaluation, avoiding duplicate
warnings from unchanged evidence even with a zero cooldown. Every emission has
its own immutable SQLite receipt and observation ID, so simultaneous hostname,
peer, duration and candidate alerts remain separately queryable.

### Watching for new peers

`--alert-new-peer` compares each observed TCP or connected UDP opening
with a fixed baseline from the `--sqlite` archive. It uses the same provider,
process name, protocol, IP and port grouping as `rano diff`. A helper using a
peer previously seen only under another provider therefore triggers an alert.
The rule works with `--no-dns`. Process restarts and local port changes alone
do not trigger it. Listeners and bound UDP sockets have no peer and are skipped.

The baseline is read once before monitoring starts. Rano checks the full
session using the strict history checks and rejects any opening without a
usable peer. A healthy empty baseline makes every observed peer new. With
`--no-sqlite`, Rano reads the baseline and skips recording the new run.
`--no-alerts` disables the baseline lookup entirely. In configuration files
and presets use `alert_new_peer=approved-run`.

The cooldown applies separately to each provider, process name and peer.
A later opening can alert again after cooldown. The baseline stays fixed
throughout the run. JSON alerts have `kind="new_peer"`, the resolved
`baseline_run_id`, `remote_ip` and `remote_port` alongside the process and
observation ID. A domain alert on the same opening gets its own receipt.

Use comparable monitoring scopes. Polling can miss connections and accepted
TCP clients can appear as peers. Different applications may share a process
name, and different addresses can serve the same hostname. A warning
describes a difference from recorded history and does not block traffic.

### Watching for new hostnames

`--alert-new-domain <session>` compares each primary attributed hostname with
a fixed baseline from the `--sqlite` archive. The key is the hostname, provider
and process name. ASCII letter case and a single trailing DNS root dot are
normalized. IP addresses, ports, transport and PIDs are absent from the key:
a known service moving to another CDN address stays known, while a new hostname
on an existing IP can warn. Process/provider labels remain case-sensitive.

The baseline must pass strict full-session receipt and retained-row checks.
Every recorded endpoint opening must have a usable peer, a primary hostname
and consistent SNI, DNS or PTR provenance metadata. Unresolved openings,
unusable primary evidence, malformed metadata and older unmeasured baselines
fail before a new log or session is opened. A healthy empty baseline is valid.
Configuration files and presets use `alert_new_domain=approved-run`. `--no-sqlite` still reads that
baseline; `--no-alerts` skips the lookup.

Live unknown or candidate-only observations do not trigger this rule. A
hostname arriving later can alert while the socket is held or during final
reconciliation within its observed lifetime. Candidate DNS names are never
promoted into primary attribution. An SNI alert retains socket-tuple evidence;
DNS remains host-IP evidence and PTR remains reverse-IP evidence. This rule
reports a change in those observed labels, not proof of an application request.

Each changed primary key is checked once per socket observation, including
with zero cooldown. A held socket whose process name changes also rechecks the
key. Another observation uses the shared provider/process/hostname cooldown.
JSON receipts have `kind="new_domain"`, `baseline_run_id`,
`normalized_domain`, `baseline_scope="provider_process_hostname"` and the
original `domain`/`domain_source`. Simultaneous watch-pattern, peer and duration
alerts keep separate immutable receipts and participate in the same strict
report/export accounting.

### Alert Output Format

Alerts print to stderr with timestamps and details:

```
[ALERT] 2026-01-20T10:00:00Z | CRITICAL | domain_match | evil.malicious.com matched *.malicious.com
[ALERT] 2026-01-20T10:00:01Z | WARNING | max_connections | 101/100 active connections
[ALERT] 2026-01-20T10:00:02Z | WARNING | long_duration | 45000ms > 30000ms
```

In JSON mode, alerts are JSON objects on **stdout**, interleaved with connection events so machine consumers read a single stream (pretty-mode alerts go to stderr):

```json
{"type":"alert","ts":"2026-01-20T10:00:00Z","kind":"domain_match","severity":"critical","pattern":"*.malicious.com","domain":"evil.malicious.com"}
```

### SQLite Alert Tracking

Rows are flagged with `alert=1` only when an alert actually **emitted**. Each
emission stores its original JSON alert in `alert_json`, including its timestamp,
kind, severity and the values that triggered it. Cooldown-suppressed alerts do
not create receipts. These durable counts match emitted alerts when SQLite
reports no event or metadata loss.

The first connection alert uses its opening row; a duration alert uses its close
row. Later hostname evidence can trigger additional alerts for the same held
connection. Each additional emission gets a connection-associated `event='alert'`
row, preserving the original receipt while the opening row's hostname is
corrected. Each live duration warning also uses a separate associated alert row.
Its receipt contains the sampled `duration_ms` and `threshold_ms`; it does not
change the opening receipt, connect/close counts or measured close-duration
statistics. Threshold alerts (`--alert-max-connections`,
`--alert-max-per-provider`) also use dedicated `event='alert'` rows, with NULL
`pid`. Alert rows do not increase connect/close counts. Historical databases may
have `alert=1` without a receipt; their missing details remain unavailable.

```sql
-- Find all durable alert receipts, including alerts on later hostname evidence
SELECT * FROM events WHERE alert = 1;

-- Count alerts by domain
SELECT domain, COUNT(*) as alerts FROM events WHERE alert = 1 GROUP BY domain;

-- Inspect the reason and values recorded at the moment of emission
SELECT json_extract(alert_json, '$.ts') AS alert_ts,
       json_extract(alert_json, '$.kind') AS kind,
       json_extract(alert_json, '$.severity') AS severity,
       alert_json
FROM events WHERE alert = 1;
```

### Use Cases

**Security audit**: Watch for unexpected outbound connections during a code review session.

```bash
rano --pattern claude \
     --alert-domain "*.unknown-cdn.com" \
     --alert-unknown-domain \
     --alert-max-connections 50
```

**Rate limit detection**: Identify when AI CLI tools are making too many connections.

```bash
rano --alert-max-per-provider 100 \
     --alert-duration-ms 60000
```

**Compliance monitoring**: Log all connections that match suspicious patterns.

```bash
rano --alert-domain "*.cn" \
     --alert-domain "*.ru" \
     --sqlite /var/log/rano-audit.sqlite
```

### Troubleshooting

**Alerts aren't firing**

1. Verify the pattern matches: `rano --alert-domain "*.example.com" --once` should show the flag is accepted
2. Check cooldown: default is 10 seconds. Use `--alert-cooldown-ms 1000` for more frequent alerts
3. Ensure `--no-alerts` is not set
4. For domain alerts, ensure hostname evidence is available (`--no-dns` disables PTR only; pcap may still supply DNS/SNI)

**Too many alerts (spam)**

1. Increase cooldown: `--alert-cooldown-ms 60000` (60 seconds)
2. Narrow patterns: use more specific domain patterns
3. Raise thresholds: increase `--alert-max-connections` value

---

## Performance

rano's second design pillar is low overhead. [docs/perf.md](docs/perf.md) separates historical results from the repaired counted benchmark and a progressing 600-second default/no-DNS soak. `scripts/bench.sh` measures complete invocations with and without DNS/SQLite; its paced durable workload is not maximum writer capacity. Broader PID/endpoint diversity, PTR, ancestry and pcap resource qualification remains open. A performance win requires candidate and incumbent in the same invocation.

As checked on 2026-10-14, the general CI, distribution, release automation and installer-notification workflows are disabled manually. The active perf workflow is nonblocking and cannot establish a current whole-project gate. Their source files or historical green jobs are not evidence of a currently qualified release.

---

## Retry Detection

rano watches for connection-churn storms (rapid reconnects to the same endpoint from the same process) and warns once per source per window. TCP and UDP have separate histories and cooldowns. Process identity includes the kernel start time, so a reused PID cannot inherit an earlier process's retry history.

Changes to a socket's owner, monitored root or provider can create new attribution
episodes in the event history. Those changes do not enter retry history while
the same kernel socket, transport and local/remote endpoints remain observed.
Leaving pattern or exclusion scope also ends an attribution episode without
proving a network close; retry history requires readable socket observations
or a confirmed exit/replacement of the owning process.
Retry detection uses sampled socket closures; reconnects entirely between polls
can still be missed.

```bash
# Warn when 5+ closes to one endpoint occur within 30 seconds
rano --pattern claude --retry-threshold 5 --retry-window-ms 30000
```

| Flag | Default | Description |
|------|---------|-------------|
| `--retry-threshold <n>` | 3 | Connections within the window that trigger a warning |
| `--retry-window-ms <ms>` | 60000 | Detection window; also acts as the per-source re-warn cooldown |

- Warnings print as yellow `⚠ Retry pattern:` lines on stderr in pretty mode.
- In `--json` mode they are emitted as `{"type":"retry_warning","count":N,"endpoint":"ip:port","window_seconds":S,"proto":"tcp","pid":P,"process_start_time":"T"}` on stdout, alongside events and alerts. Pretty warnings also identify the protocol, PID, and process start time.
- The triggering close event persists `retry_count` in SQLite (`events.retry_count`) for post-hoc queries.

---

## Secrets & Privacy

AI CLI invocations routinely embed credentials in argv — `ANTHROPIC_API_KEY=sk-... claude`, wrapper scripts passing tokens, CI jobs echoing keys. By default rano records full cmdlines into SQLite, log files, and exports, which turns a security-audit tool into a credential sink.

`--redact-cmdline` masks cmdlines **in durable stores only** (SQLite rows, log files, exports). Live terminal display and provider attribution always see the original argv, so classification and on-screen output are unchanged.

Masking preserves `/proc` argument boundaries, including empty arguments and values with spaces or newlines. A separate `--password` value is masked in full. Invalid UTF-8 is displayed with replacement characters. Session argument snapshots use the same masking; stored patterns and session names also mask recognized credential tokens, and `all` removes their values.

| Mode | Behavior |
|------|----------|
| `off` *(default)* | Store cmdlines verbatim |
| `secrets` | Mask `KEY=value` assignments whose key mentions key/token/secret/password/credential, named credential flags, HTTP authentication options and headers, URLs and JSON bodies containing named credentials, known token prefixes (`sk-`, `ghp_`, `xox`, `AKIA`), JWT-shaped blobs, and high-entropy arguments |
| `all` | Replace the whole cmdline with `<redacted:N args>` |

For HTTP headers, `secrets` recognizes `Authorization`, `Proxy-Authorization`,
`Cookie`, `Set-Cookie`, `X-API-Key`, and `API-Key` case-insensitively. It masks
the complete field value in a header argument, including attached forms such as
`-HAuthorization: …` and `--proxy-header=Proxy-Authorization: …`.
Inline cookie values passed with curl’s `-b` or `--cookie` are masked in full,
including multiple cookies in one argument. A cookie-file operand such as
`--cookie cookies.txt` remains visible.

OAuth credential options such as `--client-secret`, `--refresh-token` and
`--oauth2-bearer` also mask the complete value in both separate and
`--option=value` forms.
Provider-qualified credential names such as `--openai-api-key`,
`--azure-client-secret` and `--aws-session-token` follow the same rule,
including underscore spellings. A multiline key passed as one argument stays
masked in its entirety.

When a single argument, match pattern or session name contains several words
and a recognized credential flag or assignment, masking covers the complete
value, including spaces and newlines. Configuration inspection also withholds
such values.

HTTP credentials in `--user`, `--proxy-user`, `--http-password`,
`--ftp-password`, and `--proxy-password` are masked in both separate and
attached forms. Short `-u` and `-U` options are masked when their separate or
attached value contains `username:password`; ordinary `python -u` arguments
remain intact. URLs with userinfo, such as `https://user:password@host/path`,
are replaced in full, preserving any option or assignment prefix. An `@` in
the URL's path, query or fragment alone does not trigger this rule.
Git authorization and cookie headers supplied through `-c http.extraHeader=…`
or `-chttp.extraHeader=…`, including URL-scoped keys, are also masked.

Named credentials in URL queries and fragments also mask the complete URL,
including when ordinary parameters precede them. This covers credential names
containing key/token/secret/password/credential, authentication fields, OAuth
`code`, and signed-URL `sig`, `signature`, `x-amz-signature` and
`x-goog-signature` fields. Parameter names are percent-decoded once; values are
not decoded or treated as extra parameters. For example,
`--url=https://example.test/?page=one&access_token=…` becomes
`--url=<redacted>`. URLs containing only ordinary parameters remain unchanged.

In `secrets` mode, a credential field also masks the entire inline form body for
curl's `-d`, `--data`, `--data-ascii`, `--data-binary` and `--data-raw` options.
For example, `--data-raw 'grant_type=authorization_code&code=…'` is stored as
`--data-raw <redacted>`. URL and form field names include OAuth `code_verifier`,
`device_code`, `assertion` and `client_assertion`. With `--data-urlencode name=value`,
curl encodes one field, so masking checks that field's name.

Literal JSON arguments, including request bodies passed with `--json` or
`--data-raw`, are masked in full when an object contains a recognized credential
field such as `client_secret`, `api_key`, `password`, `token` or `Authorization`.
Nested objects and arrays are scanned, and JSON escapes in field names are
decoded. A quoted example inside a string value does not become a field name.
Literal shell operands with single or double quoting are decoded without
executing the command or expanding variables. Numeric token settings such as
`max_tokens` do not identify credential fields.
The same detection protects session metadata and configuration inspection;
other arguments continue through the ordinary redaction heuristics.

```bash
# Audit preset enables this by default; equivalently:
rano --preset audit
rano --pattern claude --redact-cmdline            # = secrets
rano --pattern claude --redact-cmdline all        # maximum paranoia
```

**Threat model**: redaction protects readers of rano's own artifacts (a shared observer.sqlite, an exported CSV attached to a ticket, log archives) from inheriting every secret that transited a monitored shell. It cannot protect against the monitored processes leaking their own secrets elsewhere.

`secrets` uses named credential flags, assignments, known prefixes and token-shape heuristics. It cannot recognize arbitrary credentials embedded in scripts, free text, filenames or unrecognized flags; use `all` when the entire command line must be hidden. Live stdout remains unmasked, so capturing terminal output creates an unprotected artifact.

The built-in `audit` preset enables `redact_cmdline=secrets`.

## Presets

rano includes built-in configuration presets for common use cases. Presets bundle multiple settings into a single flag, making it easy to switch between monitoring styles without remembering individual options.

### Built-in Presets

| Preset | Description | Key Settings |
|--------|-------------|--------------|
| `audit` | Security review / minimal noise | `summary_only=true`, `stats_interval_ms=0`, `include_udp=true`, `no_dns=false`, `log_format=json`, `redact_cmdline=secrets` |
| `quiet` | Reduce terminal output | `stats_interval_ms=0`, `no_banner=true`, `summary_only=true` |
| `live` | Real-time monitoring focus | `stats_interval_ms=500`, `stats_top=10`, `stats_view=provider,domain`, `stats_cycle_ms=5000` |
| `verbose` | Maximum detail | `include_udp=true`, `include_listening=true`, `stats_interval_ms=1000`, `stats_top=10` |

### Quick Examples

```bash
# Security audit preset - sampled observations with minimal output noise
rano --preset audit --pattern claude

# Quiet mode - background monitoring
rano --preset quiet --log-file /tmp/rano.log

# Live monitoring - see stats frequently
rano --preset live

# Verbose mode - show all details including UDP and listening sockets
rano --preset verbose

# List available presets
rano --list-presets

# Combine presets - later preset wins for conflicting settings
rano --preset audit --preset verbose

# Override preset values with CLI flags
rano --preset verbose --stats-interval-ms 5000
```

### Preset Flags

| Flag | Description |
|------|-------------|
| `--preset <name>` | Load a preset configuration (repeatable) |
| `--list-presets` | Show all available presets and exit |

### Creating Custom Presets

Create custom presets in `~/.config/rano/presets/`:

```bash
mkdir -p ~/.config/rano/presets

# Create a custom preset
cat > ~/.config/rano/presets/myaudit.conf << 'EOF'
# Description: Custom audit for my workflow
include_udp=true
include_listening=true
stats_interval_ms=2000
stats_top=20
summary_only=false
EOF
```

The first line comment `# Description: ...` becomes the preset description shown in `--list-presets`.

**Preset file format:**
- One `key=value` per line
- Lines starting with `#` are comments
- Uses the same keys as config files (see Configuration section)
- Boolean values: `true`/`false`, `yes`/`no`, `on`/`off`, or `1`/`0`

### Preset Merging

When multiple presets are specified, they're applied in order. Later presets override earlier ones:

```bash
# audit sets stats_interval_ms=0
# verbose sets stats_interval_ms=1000
# Result: stats_interval_ms=1000 (verbose wins)
rano --preset audit --preset verbose
```

CLI flags always override preset values:

```bash
# verbose sets stats_interval_ms=1000
# CLI sets stats_interval_ms=5000
# Result: stats_interval_ms=5000 (CLI wins)
rano --preset verbose --stats-interval-ms 5000
```

### Troubleshooting

**Preset not found**

```
error: Unknown preset 'mypreset'. Available: audit, live, quiet, verbose
```

1. Check the preset name spelling
2. Ensure the preset file exists: `ls ~/.config/rano/presets/`
3. Verify file extension is `.conf`
4. Run `rano --list-presets` to see available presets

**Preset not loading values**

1. Check file format: must be `key=value`; whitespace around the key and value is trimmed
2. Verify key names match config options (see Configuration section)
3. For boolean values, use `true`/`false`, `yes`/`no`, `on`/`off`, or `1`/`0`

---

## Process Ancestry

rano can record the observed process ancestry chain with `--show-ancestry`. It helps identify a socket owner's monitored tree; shared ownership does not prove which process initiated the connection.

### How It Works

For each tracked process, rano walks visible parent identities and reverses the result into root-to-owner order. The chain can stop before PID 1 when an ancestor is unavailable. The ancestry is stored as a comma-separated path:

```
init:1,systemd:500,sshd:1200,bash:1500,tmux:1600,bash:1700,claude:2000
```

Each entry is `comm:pid` where `comm` is the process name and `pid` is the process ID.

### Display Format

In live output, long ancestry chains are truncated to keep output readable:

```
init(1) → systemd(500) → bash(1700) → claude(2000)
```

Chains longer than 5 levels show ellipsis: `... → bash(1700) → claude(2000)`

### SQLite Storage

The full ancestry path is stored in the `ancestry_path` column:

Ancestry capture is gated behind `--show-ancestry` (off by default for
performance). When it is disabled — or cannot be resolved — `ancestry_path`
is stored as SQL `NULL`, so filter with plain null checks:

```sql
-- Ancestry present (works regardless of --show-ancestry)
SELECT * FROM events WHERE ancestry_path IS NOT NULL;
```

```sql
-- Find all connections from processes spawned by tmux
SELECT * FROM events WHERE ancestry_path LIKE '%tmux%';

-- Group connections by their spawn path
SELECT ancestry_path, COUNT(*) as connections
FROM events
GROUP BY ancestry_path
ORDER BY connections DESC;

-- Find connections from a specific process tree
SELECT * FROM events WHERE ancestry_path LIKE '%claude:1234%';
```

### Export Support

The ancestry path is included in CSV and JSONL exports:

```bash
# Export with ancestry
rano export --format csv > connections.csv

# Filter and analyze ancestry in JSON
rano export --format jsonl | jq 'select((.ancestry_path // "") | contains("tmux"))'
```

### Use Cases

**Attribution**: Determine which terminal session or tmux pane initiated a connection.

**Security audit**: Verify that AI CLI processes are being launched from expected parent processes.

**Debugging**: Trace why a particular subprocess made an unexpected connection.

**Process tree analysis**: Identify patterns in how AI CLIs spawn their network-making children.

### Performance

Each poll uses a process snapshot with kernel start times. Sockets owned by the same process share that poll’s ancestry. The next poll resolves ancestry from a new snapshot, so PID reuse, reparenting and renamed ancestors are reflected in subsequent observations. Ancestry capture is active when `--show-ancestry` is passed; without it the stored `ancestry_path` is null. Display truncates chains deeper than five levels to `... → grandparent → leaf`, while JSON and SQLite retain the full chain. Reserved path characters (`%`, comma, colon and line breaks) in comm names use percent escapes so process names remain unambiguous.

Linux parent links must also respect process birth order: a visible parent that
started after its child is an inconsistent snapshot, often caused by PID reuse.
Such a link cannot select or exclude the older subtree, supply its provider, or
extend its ancestry. Equal start ticks remain valid. If a required ancestor is
inconsistent, existing possible socket observations are preserved with a visible
observation error instead of fabricating a close; reused root/provider identities
are never retained. This monotonic comparison is Linux-specific because macOS
process identities use wall-clock time.

When monitoring explicit PIDs without name patterns, descendant discovery keeps
compact process topology for the host and reads full command lines only for the
selected trees and their ancestors. This preserves provider inheritance,
exclusions and ancestry without retaining unrelated argv on every poll.
Selected identities are rechecked after argument reads; inconsistent observations
follow the same visibility-error handling. Pattern-based discovery still reads
host process arguments, and compact topology still scales with process count.

Exclusions prune the matching process and its descendants, including explicitly selected PIDs and nested pattern matches. The nearest selected ancestor defines each monitored root. For a socket shared by multiple monitored processes, the lowest PID is the primary owner. `ownership_json` in JSON events, SQLite and exports contains the socket inode, owner/root PID and kernel start time, and all observed monitored holders; decode this field as JSON to inspect shared ownership. PID reuse, inode replacement or a change of monitored root starts a new observation episode rather than reusing stale metadata. These records describe sampled ownership; they do not prove which holder initiated a shared socket.

When an owner runs another executable and retains its socket under the same attribution, the opening event preserves the original process name and command line. Later events use the name and arguments from the last poll that verified the owner still held that socket. Durable records apply the selected command-line redaction mode to each sample.

Provider matching uses original comm/argv before redaction. A unique direct match wins even when the monitored ancestor belongs to another provider. An unmarked or ambiguous process inherits the nearest uniquely matched ancestor within the monitored tree; an unclassifiable root stays `unknown`. Nested roots and simultaneous providers are resolved per process. `ownership_json.provider_origin` identifies the supplying PID/start time and whether the match was `direct` or inherited from an `ancestor`; the owner and monitored root remain separate identities. Changes of provider or origin start a new observation episode.

TCP endpoint episodes emit `connect`/`close`, but `/proc` does not establish whether the process initiated or accepted them: `ownership_json.direction` is `unknown`. `--include-listening` admits TCP listeners with a `listen` event. UDP is included by default; connected UDP has a known peer, while a bound/sendto socket emits `bind` with no observed remote endpoint (`remote="none"`, `remote_present=false`). The kernel's zero remote address/port remain in SQLite/export, alongside this explicit absence flag. A sendto destination is not recoverable from `/proc`; no hostname is inferred for local-only observations. `--no-udp` excludes both UDP kinds.

`ownership_json.socket_kind` is `endpoint`, `listener` or `bound_udp`, and `kernel_state` preserves the sampled hexadecimal state. Summary `connects`, `closes`, `active`, provider counts and connection alerts concern endpoint episodes; `listens`/`binds` count local-only observations and `socket_active`/`socket_closes` include all kinds. Namespace or socket-table/read-permission failures produce visible diagnostics, increment `observation_errors`, and make the final exit unsuccessful. This backend observes the observer's network namespace and reports when a selected process is elsewhere. A successful empty poll proves only that no admissible sockets were observed in that poll.

---

## Exporting Data

rano can export SQLite event history to CSV or JSONL for use with external tools like Excel, Pandas, jq, or data pipelines.

### Quick Examples

```bash
# Export all events to CSV (Excel-compatible)
rano export --format csv > connections.csv

# Export to JSONL for shell pipelines
rano export --format jsonl | jq '.domain' | sort | uniq -c

# Filter by time range
rano export --format csv --since 24h > daily.csv
rano export --format csv --since 2026-01-20 --until 2026-01-21 > jan20.csv

# Filter by provider
rano export --format csv --provider anthropic > anthropic.csv

# Filter by domain pattern
rano export --format csv --domain "*.openai.com" > openai.csv

# Recover alerts emitted in the last day, including late hostname matches
rano export --alerts --since 24h --strict --format jsonl --output alerts.jsonl

# Inspect each alert alongside the affected peer without parsing nested JSON
rano export --alerts --format csv \
  --fields alert_ts,alert_kind,alert_severity,provider,comm,remote_ip,remote_port,observation_id

# Custom SQLite file
rano export --format csv --sqlite /path/to/observer.sqlite > export.csv
```

### Export Flags

| Flag | Description |
|------|-------------|
| `--format csv\|jsonl` | Output format (required) |
| `--sqlite <path>` | SQLite database (default: observer.sqlite) |
| `--since <timestamp>` | Events after timestamp (RFC3339, date, or relative like `24h`) |
| `--until <timestamp>` | Events before timestamp |
| `--run-id <id>` | Filter by session run ID |
| `--provider <name>` | Filter by provider (anthropic, openai, google, unknown) |
| `--domain <pattern>` | Filter by domain glob pattern (repeatable) |
| `--fields <list>` | Override default field list (comma-separated) |
| `--no-header` | Omit CSV header row |
| `--alerts` | Export emitted alerts in chronological order using the alert timestamp |
| `--strict` | Require finalized observation and SQLite receipts with no recorded failures for all sessions selected by run ID and time |
| `--output <path>` / `-o <path>` | Write to a file instead of stdout; replaces an existing destination |

With `--alerts`, each flagged row contributes once. This includes alerts
attached to a connection opening or close and separate threshold alerts.
Suppressed alerts have no flag. A hostname match can arrive hours after its
connection opened. The alert timestamp determines window membership and sort
order, with the event time as fallback. The original `ts`, `domain` and
`alert_json` fields stay intact. Decode `alert_json` to inspect the emitted
values. The `--domain` filter matches the receipt's hostname or `unknown`
when it has none. Legacy rows without a usable receipt use the event domain.
An archive without alert flags cannot supply this export.

File exports protect the input SQLite database and its WAL, shared-memory, and
rollback-journal files, including symbolic-link and hard-link aliases. Choose a
separate destination for shell redirection too: the shell opens `>` targets before
rano starts.

For a regular file, `--output` stages the export in a private directory beside
the resolved destination. After every row is encoded and the file is synced,
rano publishes it with an atomic rename. Readers can keep using the previous
complete file during the export. A decoding error, disk write failure or
interruption before publication leaves the previous file in place. A new
destination appears only on success. Staging requires write access to the
parent directory and space for the complete new file.

An output symlink continues to point at its target. Other hard links to the
previous file keep the previous data. Replacement preserves Unix ownership and
access mode. If rano cannot preserve the existing file's access controls or
extended attributes, it reports an error and leaves the existing file in place.

`rano export --strict --format jsonl --since 24h --output daily.jsonl`
checks the receipts in the same SQLite snapshot as the exported rows. An
unrecorded interval (no selected sessions), unidentified events, unfinished
sessions, unavailable receipts or recorded failures cause the command to exit
before writing output. The command also checks the full archived row count
against the persisted count for each selected session. A missing or extra
event count is reported with its run ID, even when a row filter would hide the
discrepancy. A finalized, healthy session with zero matching rows
can still produce an empty export. Stream filters such as `--provider` and
`--domain` apply after the quality check because lost rows have no recoverable
provider or domain. Use `--output` to preserve an existing file on rejection.

SIGINT or SIGTERM interrupts an export with a nonzero exit and an
`Export interrupted; output may be partial` diagnostic. This includes stdout
and named-pipe destinations whose readers remain open but stop consuming data.
Cancellation releases the SQLite read snapshot so a stalled consumer cannot
keep it pinned after shutdown. Diagnostics are best effort if stderr is also
blocked. Ordinary backpressure remains in effect while the export is running.

On Unix, a named-pipe output needs an active reader when the export starts.
Standard output, named pipes and explicit descriptor paths such as
`/dev/stdout` receive a stream. Rano flushes formatted records while the
destination remains writable. A cancelled stream can end partway through a
large record that exceeds the pipe's atomic-write size. Its retained records
represent a partial export even when they parse successfully.

### Output Fields

Both CSV and JSONL include these fields (in order for CSV):

| Field | Type | Description |
|-------|------|-------------|
| `ts` | string | ISO 8601 timestamp |
| `run_id` | string | Session identifier |
| `event` | string | `connect`, `close`, `listen`, `bind`, or a dedicated `alert` receipt |
| `provider` | string | anthropic, openai, google, unknown |
| `pid` | integer | Process ID; absent on synthesized threshold alerts |
| `comm` | string | Process command name |
| `cmdline` | string | Stored command line, subject to the monitor's redaction mode |
| `proto` | string | `tcp` or `udp` |
| `local_ip` | string | Local IP address |
| `local_port` | integer | Local port |
| `remote_ip` | string | Remote IP address |
| `remote_port` | integer | Remote port |
| `domain` | string | Resolved domain name (if available) |
| `domain_source` | string | `sni`, `dns`, or `ptr` when attributed |
| `ancestry_path` | string | Process ancestry chain (`comm:pid,comm:pid,...`); NULL unless `--show-ancestry` is enabled |
| `duration_ms` | integer | Connection duration in ms (close events only) |
| `alert` | integer | `1` when an alert emitted for this event (cooldown-suppressed alerts stay `0`) |
| `alert_json` | string | Original emitted alert as encoded JSON; includes its reason and trigger values; decode separately |
| `retry_count` | integer | Connections-in-window at retry-warning trigger time (close events only) |
| `ownership_json` | string | Encoded JSON with observation/owner/root identity, socket kind, peer presence, direction and hostname evidence; decode separately |

Use `--fields` to select additional columns without changing the default
export layout. `observation_id` links an opening, associated alerts and its
close within a run. `alert_ts`, `alert_kind`, `alert_severity`, `alert_domain`
and `alert_baseline_run_id` read the corresponding text from the original
alert receipt. A missing value is empty in CSV and omitted from JSONL.
These columns preserve what was recorded even when the filter falls back
to the event time or the connection's current hostname has changed.

`alert_candidate_domain`, `alert_candidate_scope` and `alert_pattern` expose
DNS candidate warnings without decoding nested JSON. The `--domain` filter
continues to select the primary hostname; it does not filter the separate
candidate field. For example:

```bash
rano export --format jsonl --alerts \
  --fields observation_id,alert_kind,alert_domain,alert_candidate_domain,alert_candidate_scope,alert_pattern
```

### Format Notes

**CSV**
- RFC 4180 compliant with CRLF line endings
- Fields with commas, quotes, or newlines are properly escaped
- UTF-8 encoded, compatible with Excel

**JSONL**
- One JSON object per line
- LF line endings
- Null fields are omitted
- UTF-8 encoded, ideal for `jq` pipelines

### Use Cases

**Daily summary to spreadsheet**
```bash
rano export --format csv --since 24h > "$(date +%Y-%m-%d)-connections.csv"
```

**Find unique domains by provider**
```bash
rano export --format jsonl --provider anthropic | jq -r '.domain // empty' | sort -u
```

**Count connections per domain**
```bash
rano export --format jsonl | jq -r '.domain // "unknown"' | sort | uniq -c | sort -rn | head -20
```

**Import to Pandas**
```python
import pandas as pd
df = pd.read_csv("connections.csv")
df.groupby("provider")["event"].count()
```

---

## Configuration Validation

rano provides built-in configuration validation to catch errors and typos before runtime. The `config` subcommand helps you verify, inspect, and troubleshoot your configuration.

### Quick Examples

```bash
# Validate all config files
rano config check

# Validate every source a run would load, including overrides
rano config check --config-toml /path/to/custom.toml
RANO_CONFIG_TOML=/path/to/custom.toml rano config check
rano config check --config /path/to/rano.conf

# Show resolved configuration
rano config show

# Show configuration as JSON
rano config show --json

# Inspect the same presets and overrides a monitor would use
rano config show --json --preset live --interval-ms 100
rano config check --preset live --interval-ms 100

# List config file search paths
rano config paths
```

### Config Subcommands

| Subcommand | Description |
|------------|-------------|
| `config check` | Resolve and validate the same selected files, ordered presets and monitor options; report errors/warnings |
| `config show` | Display effective monitor settings, provider matcher and source origins |
| `config show --json` | Typed `effective` settings, `providers`, `origins`, `sources` and `warnings`; recognized credentials are masked |
| `config paths` | Show where rano looks for config files |

Both `check` and `show` accept monitor options. `show --json` selects the inspection
format; use `show --json -- --json` to also inspect JSON monitoring. Inspection
does not open output sinks or start capture. Runtime file/database permissions and
capture availability are checked when monitoring starts.

Settings resolve as defaults, the selected KV file, presets in their given order,
then CLI options. A later source replaces a list setting; repeated list keys or
flags within that source append. An invalid selected source fails even if a later
option would replace its value. Unknown file keys remain visible warnings.
`--no-config` suppresses KV/TOML discovery and explicit/env file overrides;
explicitly requested presets still load. Missing explicit or environment-selected
sources are errors.

Inspection omits raw source contents and masks recognized credential flags,
assignments, credential-bearing headers and token shapes even when monitoring uses `redact_cmdline=off`.
Original values still drive matching. Arbitrary credentials embedded in unrecognized
free text or filenames remain outside this heuristic policy.

### Validation Output

**Errors** (prevent rano from starting):
```
1 error(s) found:
  ✗ /home/user/.config/rano/config.conf:3: 'interval_ms' must be a non-negative integer, got 'abc'
```

**Warnings** (rano will run but may not behave as expected):
```
1 warning(s) found:
  ⚠ /home/user/.config/rano/config.conf:5: unknown key 'intervall_ms' (possible typo?)
```

### What Gets Validated

| Check | Example Error |
|-------|---------------|
| Unknown keys | `unknown key 'intervall_ms' (possible typo?)` |
| Invalid numbers | `'interval_ms' must be a non-negative integer, got 'abc'` |
| Invalid booleans | `'json' must be a boolean (true/false/yes/no/1/0), got 'maybe'` |
| Invalid enum values | `'domain_mode' must be one of [auto, ptr, pcap], got 'invalid'` |
| Zero where >= 1 required | `'db_batch_size' must be >= 1, got 0` |
| Invalid stats_view | `'stats_view' contains invalid value 'invalid'` |
| TOML syntax errors | Invalid table or array syntax |
| Invalid provider mode | `providers.mode must be one of [merge, replace], got 'bad'` |
| Missing parent directory | `log_file parent directory '/nonexistent' does not exist` |

### Workflow

1. **Create or edit config**:
   ```bash
   vim ~/.config/rano/config.conf
   ```

2. **Validate before running**:
   ```bash
   rano config check
   ```

3. **If errors, fix and re-validate**:
   ```
   1 error(s) found:
     ✗ config.conf:3: 'json' must be a boolean...
   ```

4. **Once valid, run rano**:
   ```bash
   rano --pattern claude
   ```

### Common Issues and Fixes

| Issue | Fix |
|-------|-----|
| `unknown key 'intervall_ms'` | Fix typo: `interval_ms` |
| `must be a boolean` | Use `true`, `false`, `1`, `0`, `yes`, `no`, `on`, or `off` |
| `must be one of [auto, ptr, pcap]` | Use a valid value from the list |
| `TOML parse error` | Check TOML syntax (missing quotes, brackets) |
| `must be >= 1` | Use a positive integer (not 0) |

### E2E Testing

Config validation is tested via the E2E harness:

```bash
scripts/e2e/run.sh config-validation scripts/e2e/config-validation.sh
```

Logs are written to `logs/e2e/config-validation-*.log`.

---

## Configuration

The KV path is `--config <path>`, then a set `RANO_CONFIG`, then
`$XDG_CONFIG_HOME/rano/config.conf` (or `~/.config/rano/config.conf` when XDG is unset).
User presets use the same configuration directory under `rano/presets/` and override
builtins with the same name.

```ini
# Process matching
pattern=codex,claude
exclude_pattern=browser

# Polling
interval_ms=1000

# Output
json=false
summary_only=false
color=auto
log_dir=/tmp/rano-logs
log_format=pretty

# Domains
no_dns=false
include_udp=true
include_listening=false

# SQLite
sqlite=/tmp/rano.sqlite
no_sqlite=false
db_batch_size=200
db_flush_ms=1000
db_queue_max=10000

# Stats
stats_interval_ms=2000
stats_width=50
stats_top=5

# UI
no_banner=false
theme=vivid
```

File logging requires a separate destination from the SQLite database and its
`-wal`, `-shm` and `-journal` files. Monitoring rejects direct paths, symlink or
hard-link aliases, and log directories nested under those protected paths before
writing. When using file logging, pass a filesystem path to `--sqlite`; SQLite
`file:` URIs are rejected because their filename and VFS semantics cannot be
checked as ordinary paths. `--no-sqlite` and `--sqlite :memory:` do not reserve a
persistent database path.

When requesting pcap mode, file logging also protects the offline capture named
by `RANO_PCAP_FILE`, including its symlink and hard-link aliases and planned log
directories under that path. This applies with `--no-sqlite`, in-memory SQLite,
and capture fallback. Use a separate log destination so startup diagnostics or
events cannot be appended to the capture input.

Pretty events, alerts, reports and file logs render external field values
literally: newlines, carriage returns and tabs appear as `\n`, `\r` and `\t`;
other control characters, terminal escape characters and Unicode direction
controls use `\u{...}`. Literal backslashes are doubled so these representations
remain distinguishable. Rano's own color styling remains available. JSON and
SQLite retain the original field values, subject to the selected command-line
redaction mode.

### SQLite Batching Performance

Graceful shutdown gives the SQLite writer one five-second retry budget for its
entire accepted backlog, including poll metadata and hostname corrections. The
budget starts before the shutdown message enters the queue. If contention
outlasts that budget, unfinished batches roll back, unsaved events count as write
loss, unsaved metadata counts as metadata loss, and the final summary and exit
status report failure. After expiry, session finalization is still attempted
without another lock wait. This bounds SQLite contention and application retries; it cannot
interrupt an operating-system filesystem operation already in progress.

SQLite writes use an async batching system for better performance under high event rates.

**Default settings:**

| Flag | Default | Description |
|------|---------|-------------|
| `db_batch_size` | 200 | Events per transaction |
| `db_flush_ms` | 1000 | Maximum time before flush |
| `db_queue_max` | 10000 | Event queue capacity |

**Tuning guidance:**

- **High event rate** (>500 events/sec): Increase `db_batch_size` to 500-1000, increase `db_queue_max` to 50000
- **Low latency queries**: Decrease `db_flush_ms` to 100-500
- **Memory constrained**: Decrease `db_queue_max` to 1000-5000
- **SSD storage**: Defaults work well
- **HDD storage**: Increase `db_batch_size` to 500+

When DNS or SNI evidence arrives for several open sockets, the SQLite writer
commits consecutive queued hostname corrections together, up to `--db-batch-size`.
A heartbeat or event between corrections preserves their order. If a correction
has no unique opening row, the writer counts that metadata loss and still
applies valid corrections to other sockets in the batch.

If the queue fills, events are dropped with a warning. The final JSON summary reports `sqlite.observed`, `persisted`, `queue_lost`, and `write_lost`; after shutdown, observed events equal persisted events plus both loss counts. Synthesized alert rows are included. `sqlite_dropped` includes queue and failed-batch losses. Any loss, database startup/finalization failure, or requested file creation/write failure produces a nonzero exit status. Database degradation remains visible in the final summary even when monitoring continues.

The monitor refuses SQLite statements whose triggers write back to `events`,
`sessions` or either session outcome table. SQLite checks this when preparing
the statement, even if a trigger's condition would be false. Triggers can
still read history and append to separate audit tables. A rejected event batch
rolls back and counts as write loss. This guard applies to the monitor's own
connection. Other database clients can still change stored history.

For imported databases, the writer checks the four history tables at startup
and rejects foreign-key actions that could update those records indirectly.
A uniqueness conflict cannot silently replace an earlier event, session or
receipt. A conflicting hostname correction leaves both original rows intact
and counts as metadata loss. Updates use SQLite's abort policy, which also
applies to conflicting writes in their audit triggers.

After SQLite finalizes a run, `rano report --latest --json` and `report --run-id ID --json` expose its full-session writer counts under `session.sqlite`, including `metadata_lost` and `failed`. The counts remain available when a report selects a shorter time window. An older session, a running monitor, or a failed finalization has no final accounting and returns `null`. The session's `connects` and `closes` fields also return `null` when their final totals have never been recorded. The report's `summary` counts stored events in the selected window.

A failed stdout destination, including a closed pipe, requests graceful shutdown.
Events already observed in the current poll finish their normal file logging and
SQLite accounting before the writer drains and the session finalizes. The final
summary includes `stdout_failed`, and an output failure returns a nonzero exit
status. If stdout first fails while printing the final summary, an available file
log receives a separate `stdout_error` record after its single summary. File logs
are finalized first so stdout can still report a file error discovered while
writing the summary.

If a pipe stays open but its reader stops consuming output, SIGINT or SIGTERM
cancels a display write that cannot make progress. This also applies to stderr
diagnostics, so a blocked diagnostic pipe cannot prevent durable finalization.
Immediately writable shutdown output still proceeds normally. Cancelling a
blocked stdout write may leave a partial terminal record; its complete file and
SQLite records still follow the normal current-poll accounting, and the run
reports `stdout_failed` with a nonzero exit status. While monitoring continues,
slow readers retain ordinary backpressure without an unbounded output queue.

On Unix, a requested `--log-file` that names a FIFO requires a reader to be open
before startup. Without one, monitoring fails promptly with an actionable error.
If that reader later stops consuming data, SIGINT or SIGTERM cancels a blocked
log write. The failed sink stops receiving records, the summary reports
`log_failed`, and the run exits unsuccessfully. Already observed events still
finish their SQLite accounting and session finalization; writable stdout still
receives the final summary. A cancelled file-log write can leave a partial
record in the failed stream.

### Provider Configuration (`rano.toml`)

Customize provider pattern matching without recompiling. rano searches for config at:

1. `~/.rano.toml`
2. `~/.config/rano/rano.toml`
3. `./rano.toml`
4. `--config-toml <path>` (CLI)
5. `RANO_CONFIG_TOML` (env)

These TOML sources apply in the listed order; an environment-selected file has the highest precedence. Missing default files are ignored. Missing explicit/env sources, unreadable selected files, invalid TOML or invalid values fail resolution. `--no-config` suppresses all TOML sources. The XDG location replaces `~/.config/rano/` when `XDG_CONFIG_HOME` is set.

**Example `rano.toml`:**

```toml
[providers]
# "merge" extends defaults; "replace" clears and uses only specified patterns
mode = "merge"

# Patterns are case-insensitive substrings matched against comm+cmdline
anthropic = ["acme-claude", "internal-claude"]
openai = ["company-codex"]
google = ["corp-gemini"]
```

**Merge mode (default):** Adds your patterns to the built-in defaults (`claude`, `codex`, `gemini`, etc.).

**Replace mode:** Clears all defaults and uses only your specified patterns. Useful for strict environments.

**Default patterns:**

| Provider | Default patterns |
|----------|------------------|
| anthropic | `claude`, `anthropic` |
| openai | `codex`, `openai` |
| google | `gemini`, `google` |

Built-in provider rules ignore an interpreter's installation directory.
For example, `/opt/codex/bin/python3 worker.py` can inherit its monitored
Claude parent's provider. A script path such as `node /opt/codex/cli.js`
still supplies a direct match. Explicit TOML patterns can match the full
interpreter path, even when they repeat a built-in marker. Process selection
and exclusions still see the entire command line.

**Inspection:** Run with `--once` while the selected process owns a held socket to see provider attribution. A successful empty poll is not proof of attribution:

```bash
rano --pattern myprocess --once --json
```

---

## Architecture

```
┌──────────────────────────────┐
│        Target Processes       │
│  claude / codex / gemini PIDs │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│    /proc or libproc Poller    │
│  sockets ↔ inodes ↔ PIDs      │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│     Provider Attribution      │
│  comm/cmdline → provider tag  │
└──────────────┬───────────────┘
               │
     ┌─────────┴─────────┐
     ▼                   ▼
┌──────────────┐  ┌────────────────┐
│ Live Output  │  │ SQLite Logger  │
│ pretty/json  │  │ events + views │
└──────────────┘  └────────────────┘
```

---

## Troubleshooting

### "warning: pcap capture requires elevated privileges"

You requested pcap mode. Run as root or grant `CAP_NET_RAW`, or switch to PTR mode.
rano will log the warning and fall back to PTR automatically.

```bash
rano --domain-mode ptr
```

### "no matching processes"

Your patterns didn’t match any running processes. List processes or add `--pid`.

```bash
ps aux | rg -i codex
rano --pid <pid>
```

### "SQLite file is locked"

Read-side commands (`status`, `report`, `export`) use a five-second SQLite busy timeout. When a new or older database first enters WAL mode, the monitor retries transient lock conflicts for up to five seconds. It then uses the normal busy timeout for schema migration and limits event writes to three attempts with a 250ms busy timeout and 25ms/50ms backoff. Permanent errors are not retried; exhausted transactions count the whole rolled-back batch as write loss, preserve the error, and make the final status nonzero. If another process holds a long write lock, use a separate database file or coordinate access:

```bash
rano --sqlite /tmp/rano-$(date +%s).sqlite
```

### "domains are unknown"

PTR lookups are disabled or reverse DNS doesn’t resolve for that IP.

Edit your config:

```ini
no_dns=false
```

### "stats aren't printing"

Stats are suppressed when JSON output is enabled or when `--stats-interval-ms 0`.

```bash
rano --stats-interval-ms 2000
```

---

## Live Stats Views

rano provides four live stats views that display accumulated observation counts as colorized bar charts. Views can cycle automatically or be displayed individually. Provider/domain/IP totals describe observations since startup; the separate active/peak figures describe reconciled poll counts, and neither recovers traffic missed between polls.

### Available Views

| View | Description | Use Case |
|------|-------------|----------|
| `provider` | Connections grouped by AI provider (anthropic, openai, google, unknown) | See which AI services are being used |
| `domain` | Top domains by accumulated endpoint observation count | Identify frequently observed endpoints |
| `port` | Top destination ports | Monitor protocol distribution |
| `process` | Top process names (comm) | See which executables are connecting |

### Quick Examples

```bash
# Single view - provider stats only
rano --stats-view provider

# Multiple views - cycle between them
rano --stats-view provider --stats-view domain --stats-cycle-ms 5000

# All views cycling every 3 seconds
rano --stats-view provider --stats-view domain --stats-view port --stats-view process --stats-cycle-ms 3000

# Customize display
rano --stats-view domain --stats-top 10 --stats-width 60 --stats-interval-ms 1000
```

### Stats Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--stats-view <view>` | provider | View to display (repeatable for cycling) |
| `--stats-interval-ms <ms>` | 5000 | How often to refresh stats (0 disables) |
| `--stats-cycle-ms <ms>` | 0 | Cycle between views (0 = no cycling) |
| `--stats-top <n>` | 5 | Number of items to show in domain/port/process views |
| `--stats-width <n>` | 40 | Width of bar charts in characters |

### Output Examples

**Provider View** (`--stats-view provider`):

```
Live Stats [provider]
  anthropic   █████████████████████████████████████░░░ 42 (domains=3, ips=2)
  openai      ████████████████░░░░░░░░░░░░░░░░░░░░░░░░ 18 (domains=2, ips=2)
  google      ██████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ 6 (domains=1, ips=1)
  unknown     ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ 0 (domains=0, ips=0)
  active=12 peak=45 avg_dur=250ms
```

**Domain View** (`--stats-view domain --stats-top 5`):

```
Live Stats [domain]
    42 ████████████████████████████████████████ api.anthropic.com
    18 █████████████████░░░░░░░░░░░░░░░░░░░░░░░ api.openai.com
     6 █████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ generativelanguage.googleapis.com
     3 ██░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ www.google.com
     1 █░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ github.com
```

**Port View** (`--stats-view port`):

```
Live Stats [port]
    65 ████████████████████████████████████████ 443
     4 ██░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ 80
     1 █░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ 8080
```

**Process View** (`--stats-view process`):

```
Live Stats [process]
    35 ████████████████████████████████████████ claude
    20 ██████████████████████░░░░░░░░░░░░░░░░░░ node
    10 ███████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ curl
     5 █████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ codex
```

### E2E Testing

The stats views are tested via the E2E harness:

```bash
# Run the stats views E2E test
scripts/e2e/run.sh stats-views tests/e2e/stats-views.sh

# View test output
cat logs/e2e/stats-views-*.log
```

The test verifies that all four view types render correctly and cycle in sequence.

### Configuration

Stats settings can be set in `~/.config/rano/config.conf`:

```ini
stats_interval_ms=1000
stats_width=50
stats_top=10
stats_view=provider,domain
stats_cycle_ms=5000
```

Or via presets:

```bash
# The 'live' preset enables frequent stats
rano --preset live  # stats_interval_ms=500, stats_top=10; provider/domain cycle every 5000 ms
```

### Verify pcap attribution (E2E)

The pcap test uses the shared harness for current offline packets and live capture in a private Linux network namespace. It requires a pcap-enabled binary; the live portion requires capture/network-namespace privileges. It writes logs to `logs/e2e/`:

```bash
scripts/e2e/run.sh pcap-attribution scripts/e2e/pcap-attribution.sh
```

The stream-specific proof uses offline captures, OpenSSL-generated ClientHello
bytes and a real held loopback TCP socket. It needs permission to bind the fixture
at `127.77.0.1:443`, but does not open a live capture device:

```bash
scripts/e2e/run.sh pcap-streams scripts/e2e/pcap-streams.sh
```

Set `RANO_PCAP_STREAM_BASELINE` to a pre-reassembly binary to run the same split
DNS/TLS captures against both versions and check the missing-evidence regression.
Set `RANO_PCAP_RECORD_BASELINE` to a binary without multi-record ClientHello support
to compare those same captures, including a passing single-record control.

Logs:
- `logs/e2e/pcap-attribution-<timestamp>.log`
- `logs/e2e/outputs/` for full command output

---

## Limitations

### What rano Doesn’t Do (Yet)

- **Perfect hostname attribution**: pcap relies on observed DNS/SNI; some flows still resolve via PTR or remain `unknown`.
- **Packet-level inspection**: it’s not a packet sniffer; use tcpdump/wireshark for payloads.
- **Windows not supported**: monitoring relies on Linux `/proc` or macOS libproc and Unix libc APIs; use WSL 2 on Windows.
- **macOS needs ownership for visibility**: an unprivileged observer sees the sockets of its own user's processes only; other users' targets are reported as observation errors.

---

## FAQ

### Why “rano”? 

Short for **rust_agent_network_observer**.

### Does it require root?

No for PTR mode. Pcap mode uses libpcap and typically needs root/CAP_NET_RAW, but it
falls back to PTR automatically if capture is unavailable. Offline pcap replay can
be done without privileges via `RANO_PCAP_FILE`.

### Can I monitor a single PID without descendants?

```bash
rano --pid 1234 --no-descendants
```

### How do I get JSON output for automation?

```bash
rano --json --log-file /tmp/rano.jsonl
```

### Where are logs stored?

`--log-file` appends to the selected file. `--log-dir` creates a separate file
whose name includes the monitoring run ID stored with its events. Generated
files use exclusive creation and retry occupied names, so concurrent starts do
not merge sessions or overwrite earlier logs. SQLite logs default to
`observer.sqlite`.

---

## About Contributions

> *About Contributions:* Please don't take this the wrong way, but I do not accept outside contributions for any of my projects. I simply don't have the mental bandwidth to review anything, and it's my name on the thing, so I'm responsible for any problems it causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also have to worry about other "stakeholders," which seems unwise for tools I mostly make for myself for free. Feel free to submit issues, and even PRs if you want to illustrate a proposed fix, but know I won't merge them directly. Instead, I'll have Claude or Codex review submissions via `gh` and independently decide whether and how to address them. Bug reports in particular are welcome. Sorry if this offends, but I want to avoid wasted time and hurt feelings. I understand this isn't in sync with the prevailing open-source ethos that seeks community contributions, but it's the only way I can move at this velocity and keep my sanity.

---

## License

See [LICENSE](LICENSE), titled “MIT License (with OpenAI/Anthropic Rider),” for the full terms. Cargo metadata currently declares `MIT`; the LICENSE file also contains the additional rider and restrictions.
