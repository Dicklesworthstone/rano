> **As-built note (updated 2026-12-13):** Capture filters UDP/TCP 53 and the
> configured TLS TCP ports (443 by default).
> Ethernet, Linux cooked SLL and SLL2 with up to two VLAN tags, BSD NULL/LOOP,
> and headerless RAW/IPV4/IPV6 are supported. Other datalink types refuse with
> fallback. Explicit `--pcap-interface any`
> captures across interfaces visible in the current network namespace.
> `--pcap-interface` and `--pcap-cache-max` work. DNS uses observed answer TTL,
> capped at 300 seconds; SNI cache TTL remains 600 seconds. Lazy cleanup and the
> configured cap bound DNS candidates plus flow records. DNS ambiguity is
> explicit host-IP evidence; SNI uses the complete tuple, observed inode and
> original capture time. Late associations correct the original SQLite row and
> emit separate live/file metadata updates. Unused TTL tuning flags,
> unbounded stream reassembly, encrypted DNS and ECH inner names remain outside
> the implemented scope. The implementation graph's independent proofs stay open.

> **Cache-pressure uncertainty:** Evicting a DNS candidate group preserves its
> latest possible expiry in one global watermark. A new group created before
> that watermark expires is marked `dns_incomplete`; its retained count and
> sample are lower bounds on the candidate set and cannot establish a unique
> DNS hostname. Repeated eviction carries this uncertainty forward. Groups
> retained throughout remain complete, and SNI/PTR evidence keeps its own scope.
> One watermark and one timestamp per budgeted group bound this bookkeeping
> without accumulating a separate tombstone for every previously observed IP.

DNS revisions follow packet capture time. When a zero-TTL answer withdraws
a hostname, or a newer answer expires, a delayed older or equal-time answer
cannot restore that hostname. Equal-time answers retain the shortest TTL and
preserve replay provenance regardless of delivery order. A strictly later
answer can establish fresh evidence. The cache uses spare slots within
`--pcap-cache-max` to remember each removed name's capture time, lifetime and
replay provenance. If those slots fill, one conservative revision retains the
latest discarded timestamp and the shortest lifetime at that timestamp. Older
replies with no known per-name revision leave possible candidates incomplete
through their TTL. Equal-time live evictions can return as incomplete candidates
without extending their forgotten lifetime or undoing an expiry or withdrawal.

> **Attribution refinement (2026-11-28):** DNS address answers must belong to the
> queried name or its unambiguous CNAME chain. Alias evidence expires at the
> shortest TTL anywhere in that chain, including the address record. Unrelated
> answer owners, conflicting or cyclic aliases, and malformed wire names do not
> establish a hostname. SNI lookup and socket retirement apply only to TCP;
> connected UDP uses DNS/PTR evidence without reading or changing TCP flow state.

> **Capture completeness refinement (2026-11-28):** IPv6 packets starting a
> supported extension header are admitted at all supported VLAN depths, then
> checked by the bounded transport parser. Plain libpcap port filters otherwise
> discard these packets before parsing. A hostname is accepted from TLS only
> after the entire ClientHello extension block is checked; duplicate SNI
> extensions/names, malformed trailing data and invalid vector framing do not
> create flow evidence.

> **Bounded TCP reassembly:** Observed SYNs anchor directional sequence state for
> DNS length-framed messages and the first visible TLS ClientHello. A tuple's first
> observed epoch can retain 32 disjoint future ranges within a 256 KiB forward
> window until every intervening byte arrives. All queued overlaps are validated
> before publishing a hostname; conflicts reject the affected stream. Original
> first-byte capture timestamps survive queueing and framing. At most 128 directions
> and 4 MiB of reserved wire buffers are retained, including queued payload capacity
> and the popped range while it is copied into a protocol buffer. Processing and
> capture idle limits remain 30 seconds. DNS
> frames are limited by their 16-bit wire length; TLS plaintext records by 16 KiB.
> One ClientHello can span up to 256 consecutive handshake records and 256 KiB of
> handshake content. Its record headers also count against the shared wire-buffer
> budget; completed multi-record decoding uses at most one additional 256 KiB
> temporary buffer. Complete-packet fallback remains available for previously
> unseen directions. A bounded history of 4096 directions prevents retired,
> rejected or completed streams from regaining that fallback after eviction,
> expiry or closure. If history fills, SYN-less fallback is disabled for the
> rest of that capture; observed SYNs can still establish streams. A separate
> monotone history of 4096 observed directions restricts queue eligibility. The
> first matching, previously unseen server SYN/ACK can join its retained client
> epoch. Known replacement/recovered tuples keep ordered processing, and history
> overflow denies new queues while existing eligible queues may finish. FIN/RST
> still retires immediately without waiting for an unfilled gap. Discarded
> unfinished buffers and suppressed payloads increment `rejected_frames`.
> Capture EOF, cancellation and read failures also count each remaining unfinished
> direction once before publishing terminal health. SYN-only, completed and already
> rejected streams add no finalization rejection. This counter records discarded
> protocol evidence; it does not establish network packet-loss counts.

On a reused DNS-over-TCP connection, response payload must acknowledge an
observed client sequence position. A matching handshake accounts for SYN
payload. If only the server's SYN/ACK was captured, its ACK establishes the
initial client position. Contiguous request bytes acknowledging observed
server data can extend that range, including across sequence-number wrap.
For a paired replacement connection, request data and the client's FIN must
also acknowledge sequence progress seen on the server side. If the server
SYN/ACK arrives late, its sequence must agree with the acknowledgements on
the retained requests, including requests already parsed. A missing or
inconsistent acknowledgement cannot extend the range used to accept a
response. Missing request bytes can leave the response unresolved.

On ordered replacement connections the DNS transaction adds a second
check when the client and server initial sequence numbers both repeat.
Once captured request bytes supply a complete standard question, each reply
must echo an outstanding transaction ID, case-insensitive name, type and
class. The check survives a delayed or repeated SYN/ACK and a subsequent
client half-close. Replies may arrive in a different order than questions.
A contradictory reply increments `rejected_frames` and leaves the question
available for a later valid answer. A matching reply consumes the ID.
Concurrent reuse of an outstanding ID makes that ID ambiguous until the
next connection. Each connection retains up to 64 question entries, each
with at most 253 bytes of name data, separate from the wire-buffer budget.
Ambiguous IDs and questions exceeding that limit count as rejections.

When only the server SYN/ACK was captured for an ordered replacement
connection, its acknowledged client position also anchors a bounded request
framer. Contiguous request bytes can supply the same question checks without
creating another directional stream. Split length prefixes, split bodies,
coalesced queries and repeats of retained bytes are supported. A gap,
inconsistent overlap or exhausted byte budget ends request framing for that
connection. Later payload is not treated as a fresh message boundary.

The request buffer shares the existing 4 MiB wire-buffer cap with response
buffers and queued ranges. Incomplete request and response directions each
count once when discarded by shutdown, idle expiry, closure, replacement or
eviction. Completed questions survive request half-close. Request packets in
this recovery path retain their existing SYN-less rejection accounting even
when their bytes supply correlation evidence.

First-epoch reordering, response-only captures and streams without a
reassembled question retain their existing transport checks. Overlapping
sequence ranges with identical IDs and questions can still be ambiguous.

### TCP timestamp evidence

When both observed SYN directions negotiate the TCP Timestamp option, each
direction's original SYN timestamp supplies another check on later segments.
A segment must contain a timestamp at or after that floor in the forward half
of the 32-bit serial space. Equal timestamps and ordinary wrap through zero
are accepted. This can distinguish an old delayed TLS/DNS suffix from a new
connection even when its sequence and acknowledgement positions overlap.
A timestamp inside the accepted range is compatible evidence, not proof of
connection membership; an old segment with a compatible value can still pass.

The floor stays at the original SYN rather than following the most recently
arrived packet, so supported out-of-order delivery remains usable. Repeated
SYNs cannot raise the floor or renegotiate an observed opt-out. A missing,
older or half-space-ambiguous timestamp increments `rejected_frames` and drops
that segment before it can advance ACK evidence, extend an opaque TLS peer
range, or retire a direction with FIN. A valid buffered prefix remains available
for a later valid retransmission. RST remains exempt from timestamp-value
checks. The negotiation, missing-option and reset rules follow
[RFC 7323 sections 3.2 and 5.2](https://www.rfc-editor.org/rfc/rfc7323.html).

TCP option parsing is bounded by the header's 40-byte option area. NOP, EOL
and correctly framed unknown options remain supported; truncated option
lengths, malformed timestamps and duplicate timestamps cannot supply hostname
evidence. The timestamp echo field is not used as authentication or as an
observed-byte bound. Existing sequence, ACK, DNS-transaction and capture-time
checks still apply independently.

An absent or explicitly declined negotiation retains the previous transport
behavior. When the peer handshake arrives late, contradictory timestamp
evidence in the pending direction invalidates its buffered frame. This change
does not retract a hostname already published before that handshake arrived.
It also cannot distinguish overlapping epochs with identical timestamp
evidence or no negotiated timestamps. The fixed floor is an epoch check, not
a complete PAWS implementation: a continuously active stream that advances
by half the timestamp clock space cannot establish ordering against that
original floor. The idle timeout does not impose a total connection lifetime.

# Pcap Domain Attribution Design

Status: implemented capture contract with historical design sketches for bead rust_agent_network_observer-35w.1.1. Per-flow correlation and capture-health repairs are tracked by reality-check tasks .9/.10; independent verification remains open. Code blocks below illustrate the design and are not substitute source definitions.

## Problem Statement

PTR (reverse DNS) lookups are unreliable for domain attribution:
- Many IPs map to CDN hostnames (e.g., `a23-45-67-89.deploy.static.akamaitechnologies.com`)
- Multiple domains can share the same IP (virtual hosting)
- PTR records often don't exist or return generic provider names

Hostname evidence comes from either:
1. DNS query/response packets
2. Visible TLS SNI (Server Name Indication) in ClientHello for a socket tuple

DNS does not establish which monitored process issued a query. Multiple
unexpired names for one IP remain ambiguous. Captured outer SNI does not expose
an ECH inner hostname. Neither source proves connect-versus-accept direction or
events lost between `/proc` polls.

Live capture requests a 65,603-byte snapshot for the supported IPv6 payload,
the largest supported link header (SLL2) and two VLAN headers, plus an 8 MiB
capture buffer in immediate mode. The Linux `any` device uses cooked framing
without requesting promiscuous mode. Ethernet interfaces retain that mode.
The explicit buffer bounds capture storage and absorbs short bursts; packet
loss remains a reported health failure and does not qualify as a successful
capture. The progressing soak drives real DNS bursts inside its own network
namespace and reconciles generated, received, delivered and drained mappings.

Link framing is selected once from libpcap's datalink type, for both live
capture and regular-file replay. The decoder checks the complete fixed header
before reading IPv4/IPv6: Ethernet is 14 bytes, [SLL](https://www.tcpdump.org/linktypes/LINKTYPE_LINUX_SLL.html)
is 16 bytes and [SLL2](https://www.tcpdump.org/linktypes/LINKTYPE_LINUX_SLL2.html)
is 20 bytes. Cooked packet types and SLL2 reserved bytes are checked; hardware
types carrying non-EtherType payloads are rejected. The cooked address-length
field may exceed its eight-byte storage, as specified by the formats. Packet
direction and interface indices do not establish process identity or change
the existing tuple/inode and host-IP evidence scopes.

[NULL](https://www.tcpdump.org/linktypes/LINKTYPE_NULL.html) and
[LOOP](https://www.tcpdump.org/linktypes/LINKTYPE_LOOP.html) prefix IP packets
with a four-byte address family: `2` for IPv4 and `24`, `28` or `30` for IPv6.
NULL uses the capture host's byte order, so replay accepts either order; LOOP
requires network byte order. Unknown families, incomplete headers and a family
that disagrees with the IP version are rejected. Headerless
[RAW](https://www.tcpdump.org/linktypes/LINKTYPE_RAW.html) selects IPv4 or IPv6
from the packet's version field. The fixed
[IPV4](https://www.tcpdump.org/linktypes/LINKTYPE_IPV4.html) and
[IPV6](https://www.tcpdump.org/linktypes/LINKTYPE_IPV6.html) formats require
their declared version. All these formats use the same bounded transport,
DNS and TLS decoders as Ethernet and cooked captures.

Runtime datalink selection resolves RAW and LOOP through the linked libpcap's
name lookup. Savefile LINKTYPE numbers can differ from native DLT numbers;
for example, libpcap reads RAW savefile type `101` as native type `12` on Linux.
The CLI replay regression uses real held IPv4/IPv6 sockets on high ports and
checks DNS attribution plus live, file and SQLite receipts across these formats.
A separate visible ClientHello is delivered for an unmatched port-443 tuple;
neither real socket may acquire its SNI hostname. The native libpcap replay unit
test checks the emitted SNI hostname and exact directional tuple through the
capture worker, channel and cache for every supported format. This is offline
format coverage. Real port-443 socket association through the new formats,
native macOS capture and individual live interfaces still need their own
runtime qualification; the existing privileged flow-attribution gate remains.

## Dataflow Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                        Network Interface                             │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    libpcap Capture Thread                            │
│  Filter: "udp port 53 or tcp port 53 or tcp port 443"                │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                    ┌─────────────┴─────────────┐
                    ▼                           ▼
         ┌──────────────────┐        ┌──────────────────┐
         │  DNS Parser      │        │  TLS SNI Parser  │
         │  (UDP/TCP:53)    │        │  (TCP:443)       │
         └──────────────────┘        └──────────────────┘
                    │                           │
                    │   Extract:                │   Extract:
                    │   - Query name            │   - SNI hostname
                    │   - Response IP(s)/TTL    │   - Full tuple/time
                    │                           │
                    ▼                           ▼
         ┌─────────────────────────────────────────────────┐
         │              Domain Mapping Cache                │
         │  SNI: full tuple + observed inode binding      │
         │  DNS: IP -> timestamped candidate names/TTLs   │
         └─────────────────────────────────────────────────┘
                                  │
                                  ▼
         ┌─────────────────────────────────────────────────┐
         │              Main Polling Thread                 │
         │  Initial and later observed socket polls:      │
         │  1. Check tuple, inode and capture timestamp    │
         │  2. Use DNS for one unexpired candidate         │
         │  3. Preserve ambiguity with labeled PTR fallback│
         └─────────────────────────────────────────────────┘
                                  │
                                  ▼
         ┌─────────────────────────────────────────────────┐
         │              Event Emission                      │
         │  { domain: "api.anthropic.com", source: "sni" } │
         └─────────────────────────────────────────────────┘
```

## Domain Mapping Cache

### Data Structure

```rust
struct DomainMapping {
    hostname: String,
    source: DomainSource,      // Dns, Sni, Ptr
    captured_at: SystemTime,
    ttl_seconds: u64,
}

enum DomainSource {
    Dns,    // From DNS response
    Sni,    // From TLS ClientHello
    Ptr,    // Fallback reverse lookup
}

// SNI maps complete tuples; DNS remains host-global IP evidence.
struct DomainCache {
    by_flow: HashMap<FlowKey, FlowMapping>,

    // Fallback lookup: ip -> mapping (for DNS-only entries)
    by_ip: HashMap<IpAddr, BTreeMap<String, DomainMapping>>,
}
```

### TTL Strategy

| Source | Default TTL | Rationale |
|--------|-------------|-----------|
| DNS | Observed TTL capped at 5 minutes | Never extends a short TTL; zero TTL is not cached |
| SNI | 10 minutes in cache | Tuple, capture-time and known inode/retirement checks |
| PTR | 10 minutes | Fallback; matches existing behavior |

### Eviction

- Lazy eviction on lookup (check TTL, remove if expired)
- Lazy sweep during lookups every 60 seconds
- Max cache size: 10,000 entries (configurable via `--pcap-cache-max`)
- Evict entire DNS candidate groups so pruning cannot turn ambiguity into false
  uniqueness. Emitted name samples are sorted and capped at eight, with the full
  candidate count retained. The same held inode retains its earlier observed SNI
  after cache expiry; known inode changes/retired tuples require fresh capture.

Two ordered age indexes hold exactly one entry per retained DNS candidate or
flow. Selecting an oldest record no longer scans the full cache on each
over-capacity insertion. Refresh, current-flow lookup, retirement and cleanup
update or remove the existing index entry; repeated activity cannot accumulate
an unbounded queue of stale versions. Eviction still removes an entire DNS
candidate group and preserves its uncertainty horizon, or a flow and its
socket-reuse boundary. The indexes add bounded key storage and logarithmic
update work; they do not change the configured entry cap or evidence TTLs.

## DNS Parsing

### Packet Structure

```
DNS Query (UDP/TCP port 53):
  - Transaction ID (2 bytes)
  - Flags (2 bytes)
  - Questions (query names)

DNS Response:
  - Same structure + Answer section with resolved IPs
```

### What to Extract

1. **DNS responses from a resolver** (UDP or TCP source port 53 and QR bit = 1). Messages sent to port 53 from another port do not supply hostname evidence.
2. For each A/AAAA record in Answer section:
   - Query name (the original hostname)
   - Resolved IP address
3. Preserve hostname candidates, answer TTLs and original packet capture time.

Before publishing a mapping, the parser checks each declared record's owner,
fixed header and RDLENGTH across the answer, authority and additional sections,
and requires those sections to consume the complete DNS message. Authority and
additional addresses do not enter the answer's CNAME chain. A valid-looking
answer cannot bypass malformed or truncated section framing later in the message.

EDNS permits one root-owned OPT record in the additional section. Its extended
response-code bits are checked, so an error such as BADVERS cannot appear to be
a successful answer merely because the ordinary header's four RCODE bits are
zero. Each option must fit within its declared length. Unknown options, flags
and the responder's advertised capability version remain opaque; they do not
supply address evidence or cache TTLs. These checks follow
[RFC 6891 sections 6.1.1–6.1.3](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.1).
They validate message framing and EDNS status, without authenticating DNS or
interpreting the semantics of every unrelated resource-record type.

### Minimal Parsing Approach

- Use a minimal DNS parser (not full RFC-compliant)
- Only parse A (IPv4) and AAAA (IPv6) responses
- Ignore CNAME chains, MX, TXT, etc.
- Skip malformed packets with length check

```rust
fn parse_dns_response(packet: &[u8]) -> Option<Vec<(IpAddr, String)>> {
    // Quick validation
    if packet.len() < 12 { return None; }

    // Check QR bit (response)
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 { return None; }  // Not a response

    // Parse question name (for hostname)
    // Parse answer records (for IPs)
    // ...
}
```

## TLS SNI Parsing

### Packet Structure

```
TLS ClientHello (first packet of TLS handshake):
  - Content Type: 0x16 (Handshake)
  - Version: 0x0301 (TLS 1.0) or 0x0303 (TLS 1.2)
  - Handshake Type: 0x01 (ClientHello)
  - Extensions:
    - Extension Type 0x0000 = SNI
    - SNI contains hostname
```

### What to Extract

1. Filter: TCP packets on configured `--pcap-sni-ports` (port 443 by default)
2. Match: Content Type = 0x16, Handshake Type = 0x01
3. Parse: Find SNI extension (type 0x0000) in extensions
4. Extract: Hostname from SNI
5. Assemble the first ClientHello across complete consecutive handshake records,
   including a handshake header split between records. Reject empty, oversized,
   malformed, excessive or interleaved non-handshake records. Retain the first
   record's capture timestamp; later fragments cannot refresh the evidence age.
6. Insert by complete local/remote tuple and capture time. Older reordered
   messages cannot replace newer evidence; equal-time conflicts stay ambiguous.

The extractor checks TLS record/legacy ClientHello versions, plaintext record
size, session-ID/cipher/compression vectors, and exact extension/name-list
boundaries. It requires a single supported `host_name` and rejects repeated SNI
extensions, including identical duplicates. Unknown well-framed extensions may
appear before or after SNI, and later TLS records in the same TCP segment do not
invalidate the first complete ClientHello. This validates the extraction
boundary; it does not authenticate the peer or establish that a TLS handshake
succeeded. Unknown server-name types remain unresolved. A ClientHello spanning
multiple records or ordered TCP segments is assembled within the limits above;
cross-packet assembly requires an observed connection SYN. A complete multi-record
ClientHello in one packet also works without a captured SYN when its direction is
previously unseen and connection history has not overflowed. Single-record
decoding does not allocate a handshake-copy buffer.

### Minimal Parsing Approach

```rust
fn parse_tls_sni(packet: &[u8], dest_ip: IpAddr, dest_port: u16) -> Option<(IpAddr, u16, String)> {
    // Check TLS record layer
    if packet.len() < 5 { return None; }
    if packet[0] != 0x16 { return None; }  // Not handshake

    // Check handshake type
    let handshake_start = 5;
    if packet.get(handshake_start)? != &0x01 { return None; }  // Not ClientHello

    // Find SNI extension
    // Return (dest_ip, dest_port, hostname)
}
```

## IPv4 vs IPv6 Handling

| Layer | IPv4 | IPv6 |
|-------|------|------|
| IP Header | 20+ bytes, check IHL | 40 bytes fixed |
| Protocol | Header byte 9 (TCP=6, UDP=17) | Next Header byte 6 |
| DNS | Same parsing | Same parsing |
| SNI | Same parsing | Same parsing |
| Cache Key | `IpAddr::V4(...)` | `IpAddr::V6(...)` |

Both are stored in the same cache; `IpAddr` enum handles distinction.

For correlation, IPv4-mapped IPv6 endpoints (`::ffff:a.b.c.d`) normalize
to IPv4 at DNS/SNI insertion, lookup and flow retirement. This matches
Linux `tcp6`/`udp6` dual-stack sockets with their IPv4 wire packets without
changing addresses emitted in events. Ports, inode binding, evidence TTL
and ambiguity checks still apply. Native IPv6, IPv4-compatible IPv6 and
NAT64 addresses remain distinct.

## UDP vs TCP Handling

### DNS
- **UDP port 53**: Most DNS queries (single packet)
- **TCP port 53**: Large responses, zone transfers (uncommon for lookup)
- Implementation: UDP and complete length-prefixed TCP DNS messages are parsed

### TLS SNI
- **TCP port 443**: Selected by default for standard HTTPS
- **TCP other ports**: Select with `--pcap-sni-ports 443,8443,9443`
- Implementation: Complete visible ClientHello across bounded consecutive TLS
  records, with SYN-anchored ordered assembly and bounded first-epoch reordering

The configured list replaces the default; include 443 to continue capturing
standard HTTPS alongside another TLS endpoint. It applies to both live capture
and offline replay. Both directions are selected so peer handshake and ACK
checks remain available, while SNI evidence keeps the actual destination port
in its full flow tuple. UDP is never treated as TLS, and DNS on port 53 retains
its separate decoder. This does not add QUIC decoding, decrypt encrypted
ClientHello names, or negotiate application protocols.

### HTTP CONNECT tunnels

On a selected SNI port, capture also recognizes an HTTP/1.0 or HTTP/1.1
CONNECT prelude before the TLS ClientHello. For a proxy on port 3128, select
`--pcap-sni-ports 443,3128`. A hostname is emitted only from the complete inner
ClientHello, after an observed successful `2xx` response. The CONNECT authority
never supplies a hostname. SNI evidence retains the actual client-to-proxy
tuple and the inner ClientHello's first-byte capture time; it does not replace
the recorded proxy endpoint with the requested destination.

Tunnel admission requires the first observed active-open TCP epoch, its server
SYN/ACK, and the complete request. The response must acknowledge the whole
request and arrive contiguously from the server's initial sequence, with
identical retransmission overlaps. Reused/recovered tuples, unanchored HTTP
preludes, response gaps, conflicting overlaps and failed responses cannot
enable tunnel attribution. Existing first-epoch client reordering remains
bounded, and ordinary direct TLS retains its existing recovery rules.

Each HTTP header section is limited to 16 KiB. These temporary buffers and any
pending inner ClientHello share the existing 4 MiB allocation cap and
30-second idle limit. Request headers are discarded once validated, response
headers after the successful status is validated; neither authority nor header
credentials enter mapping messages, logs or persistent records. A complete
ClientHello coalesced with the request waits for the response before emission.
An unfinished prelude or a ClientHello awaiting its response contributes to
the existing incomplete-stream rejection accounting at retirement or shutdown.

This bounded decoder accepts ASCII HTTP header syntax without folded fields.
It rejects request bodies, transfer encodings, informational/failed responses
and body-framing headers on successful responses. As with discarded DNS
frames, a retransmission spanning discarded request bytes cannot introduce
unverifiable new bytes. Response reordering, authentication retries on the
same connection, HTTP/2 or HTTP/3 CONNECT, nested tunnels and TLS-encrypted
proxy preludes remain unsupported. Encrypted proxy traffic can expose only
its outer visible SNI. No application payload is decrypted.

## Integration with Main Loop

### Startup

```rust
if args.domain_mode == DomainMode::Pcap {
    // Check for elevated privileges
    if !can_capture_packets() {
        eprintln!("Warning: pcap capture requires elevated privileges");
        eprintln!("Falling back to PTR mode");
        args.domain_mode = DomainMode::Ptr;
    } else {
        pcap_thread = Some(start_pcap_capture(args.clone()));
    }
}
```

### Connection Detection

```rust
// Conceptual lookup; production resolve_observed_domain supplies these fields
// from ConnKey and its observation window, preserving DNS ambiguity for PTR.
fn connection_evidence(cache: &mut DomainCache, flow: FlowKey,
                       inode: u64, not_before: SystemTime) -> DomainEvidence {
    cache.lookup(flow, inode, not_before)
}
```

### Thread Communication

```rust
// Pcap thread sends mappings via channel
enum PcapMsg {
    DnsMapping { ip: IpAddr, hostname: String, captured_at: SystemTime,
                 ttl_seconds: u32, offline: bool },
    SniMapping { flow: FlowKey, hostname: String, captured_at: SystemTime,
                 offline: bool },
}

// Main consumes messages with DomainCache::apply_msg. SQLite DomainUpdate
// targets the original run_id/observation_id and adds no connection/event row.
```

## Feature Gating

Pcap support is compile-time optional:

```toml
# Cargo.toml
[features]
default = []
pcap = ["dep:pcap"]  # optional pcap crate dependency
```

```rust
#[cfg(feature = "pcap")]
mod pcap_capture {
    // All pcap-related code
}

#[cfg(not(feature = "pcap"))]
fn start_pcap_capture(_args: &MonitorArgs) -> Option<PcapHandle> {
    eprintln!("Warning: rano built without pcap support");
    None
}
```

## Implemented Configuration Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--domain-mode pcap` | - | Enable pcap capture mode |
| `--pcap-interface <if>` | auto | Network interface to capture |
| `--pcap-sni-ports <ports>` | 443 | Comma-separated TLS TCP destination ports; 1 to 64 unique ports |
| `--pcap-cache-max <n>` | 10000 | Cache cap across DNS candidates and flow records; minimum 100 |

The `pcap_sni_ports` config/preset key uses the same comma-separated list as
the CLI. Values are sorted and deduplicated. Empty lists, empty elements,
non-decimal values, zero, values above 65535, reserved DNS port 53, and more
than 64 unique ports are rejected before capture starts. This also bounds
the generated packet filter. Validation and `config show` work in builds
without pcap support.

The initial design proposed `--pcap-dns-ttl` and `--pcap-sni-ttl`.
They remain unimplemented and are not accepted CLI options.
DNS TTL comes from captured answers with a 300-second cap; SNI cache TTL is
600 seconds. The `pcap` feature must be enabled when building. Live capture
uses Linux procfs socket observations and suitable capture privileges; an
offline regular file needs neither root nor a live capture interface.
Use `--pcap-interface any` for Linux all-interface capture in the current
network namespace. The automatic default-device selection remains unchanged.

## Fallback Behavior

1. **Build without pcap feature**: `--domain-mode pcap` warns and uses PTR
2. **Insufficient privileges**: Warn and fall back to PTR
3. **Interface not found**: Startup warning naming the interface and available interfaces, then PTR fallback
4. **Runtime capture errors/loss**: Typed health, stderr/file warning, PTR or
   unresolved fallback, preserved valid socket observations and nonzero exit
5. **Offline EOF**: Successful `complete` state; original timestamps retained
6. **Unsupported datalink**: Startup warning names the unsupported type and the
   accepted Ethernet/SLL/SLL2, NULL/LOOP and raw-IP formats, then PTR fallback

Regular-file replay streams through bounded backpressure before the first socket
poll, including `--once`; fixtures larger than the 1000-message queue retain their
tail. The drain checks the monitor's continuation predicate between mappings and
after each bounded idle wait; cancellation stops the worker, then shutdown joins
it and drains everything already delivered. A mapping abandoned while the queue
is full is counted as loss. Successful replay ends on channel disconnection,
which proves the tail was consumed; a separately observed terminal state cannot
serve as EOF because the producer may enqueue its tail after a receive timeout.
Live drains are bounded per poll and idle timeouts continue capture. Final
JSON/pretty/file summaries expose packets, rejected frames, mappings, delivery,
drain, loss, kernel/interface drop snapshots, state and error. These counters
describe parser messages; expired evidence can remain unresolved after draining.
Malformed lengths and unsupported IP fragments cannot supply DNS/SNI. TCP
reassembly never invents missing bytes: bounded first-epoch gaps wait for their
missing ranges, while out-of-window gaps, unverifiable overlapping extensions and
conflicting retransmissions stop that stream until a fresh connection epoch.
Known replacement epochs retain the existing ordered-only gap policy. TLS
extraction requires one complete visible ClientHello within
the record-count, handshake-size and shared wire-buffer limits above.

## Performance Considerations

1. **BPF filter**: Ethernet DNS/TLS filters have separate untagged, one-VLAN
   and two-VLAN branches; a port-only filter would hide supported tagged frames.
   IPv6 packets beginning with Hop-by-Hop, Routing, Fragment, Authentication or
   Destination Options are also admitted at each depth because libpcap's `port`
   primitive does not traverse extension headers. The parser retains its
   bounded header traversal, complete/atomic-fragment checks, and DNS/TLS port
   selection. IPv6 Authentication Headers must include their fixed fields and
   have the eight-byte alignment required by RFC 4302. This admits some
   unrelated extension-bearing traffic to the
   parser; it does not broaden which ports can supply hostname evidence. Plain
   unrelated TCP/UDP and unsupported top-level IPv6 headers remain filtered.
   Linux cooked captures use a separate filter because libpcap cannot compile
   its `vlan` primitive for SLL/SLL2. Untagged port/extension selection remains
   selective; outer 802.1Q, 802.1ad and 0x9100 EtherTypes admit tagged traffic
   for bounded decoding. The same two-tag limit, IP validation and DNS/TLS port
   selection run before any hostname is extracted, including on `any`.
   NULL/LOOP filters read IP fields after the fixed four-byte header, using
   IPv4 IHL for port offsets and admitting supported IPv6 extension headers.
   This preserves selection across capture byte orders and BSD family numbers
   that differ from the reader's local address-family constants. The decoder
   checks the family and IP version before producing evidence. RAW/IPV4/IPV6
   use an IP filter without Ethernet VLAN branches, with the same port and
   extension-header admission policy.
2. **Minimal parsing**: Extract hostname, full tuple, capture time and DNS TTL
3. **Bounded cache**: Prevent unbounded memory growth
4. **Lazy eviction**: Amortize cleanup cost
5. **Channel buffer**: A bounded 1000-message channel reports live mapping loss;
   finite offline replay retries with backpressure until consumed or stopped.
