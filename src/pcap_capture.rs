#![cfg_attr(not(feature = "pcap"), allow(dead_code))]
#![allow(clippy::collapsible_if)]

use std::collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry};
use std::net::IpAddr;
#[cfg(feature = "pcap")]
use std::time::UNIX_EPOCH;
use std::time::{Duration, SystemTime};

#[cfg(feature = "pcap")]
use std::collections::HashSet;
#[cfg(feature = "pcap")]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(feature = "pcap")]
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
#[cfg(feature = "pcap")]
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
#[cfg(feature = "pcap")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "pcap")]
use std::thread::JoinHandle;
#[cfg(feature = "pcap")]
use std::time::Instant;

const DNS_TTL_SECS: u64 = 300;
const SNI_TTL_SECS: u64 = 600;
const CLEANUP_INTERVAL_SECS: u64 = 60;
const CHANNEL_CAPACITY: usize = 1000;
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 10_000;
const DNS_PORT: u16 = 53;
pub const DEFAULT_SNI_PORTS: &[u16] = &[443];
const MAX_SNI_PORTS: usize = 64;
const MAX_DNS_PTR_DEPTH: usize = 6;
const TCP_REASSEMBLY_MAX_FLOWS: usize = 128;
const TCP_REASSEMBLY_MAX_HISTORY: usize = 4096;
const TCP_REASSEMBLY_MAX_BYTES: usize = 4 * 1024 * 1024;
const TCP_REASSEMBLY_IDLE_TTL: Duration = Duration::from_secs(30);
// Outstanding DNS questions hold at most one 253-byte name per ID, never
// request payloads. This separate bound also covers pipelined requests.
const TCP_DNS_MAX_QUESTIONS: usize = 64;
// Bound sparse reordering independently of the shared payload allocation cap.
const TCP_REASSEMBLY_MAX_PENDING: usize = 32;
const TCP_REASSEMBLY_MAX_WINDOW: usize = 256 * 1024;
// ClientHello may span TLS records. Bound both handshake content and framing
// overhead; all retained wire bytes also count against the shared TCP budget.
const TLS_CLIENT_HELLO_MAX_BYTES: usize = 256 * 1024;
const TLS_CLIENT_HELLO_MAX_RECORDS: usize = 256;
const TLS_CLIENT_HELLO_MAX_WIRE_BYTES: usize =
    TLS_CLIENT_HELLO_MAX_BYTES + 5 * TLS_CLIENT_HELLO_MAX_RECORDS;
const HTTP_CONNECT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Parse the same bounded SNI port list for CLI, config and preset inputs.
pub fn parse_sni_ports(value: &str) -> Result<Vec<u16>, String> {
    collect_sni_ports(value.split(',').map(|part| {
        let part = part.trim();
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("SNI ports must be a comma-separated list of decimal port numbers".into());
        }
        part.parse::<u16>()
            .map_err(|_| format!("SNI port '{part}' is outside 1..=65535"))
    }))
}

/// Defensively validate programmatic capture options as well as parsed input.
pub fn normalize_sni_ports(ports: &[u16]) -> Result<Vec<u16>, String> {
    collect_sni_ports(ports.iter().copied().map(Ok))
}

fn collect_sni_ports(
    ports: impl IntoIterator<Item = Result<u16, String>>,
) -> Result<Vec<u16>, String> {
    let mut unique = BTreeSet::new();
    for port in ports {
        let port = port?;
        if port == 0 {
            return Err("SNI ports must be within 1..=65535; port 0 is not valid".into());
        }
        if port == DNS_PORT {
            return Err("SNI port 53 is reserved for DNS capture".into());
        }
        unique.insert(port);
        if unique.len() > MAX_SNI_PORTS {
            return Err(format!(
                "SNI ports may contain at most {MAX_SNI_PORTS} unique ports"
            ));
        }
    }
    if unique.is_empty() {
        return Err("SNI ports must contain at least one port".into());
    }
    Ok(unique.into_iter().collect())
}

#[cfg(feature = "pcap")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaptureLinkType {
    Ethernet,
    LinuxSll,
    LinuxSll2,
    Null,
    Loop,
    Raw,
    Ipv4,
    Ipv6,
}

#[cfg(feature = "pcap")]
impl CaptureLinkType {
    fn filter(self, sni_ports: &[u16]) -> String {
        // Only validated numeric ports enter BPF expressions. Include both
        // directions so SYN/ACK and peer progress still constrain reassembly.
        let tls = sni_ports
            .iter()
            .map(|port| format!("tcp port {port}"))
            .collect::<Vec<_>>()
            .join(" or ");
        // libpcap's IPv6 port primitive does not traverse extension headers.
        // The bounded parser checks these broader admissions before use.
        let ip = format!(
            "udp port 53 or tcp port 53 or {tls} or \
             (ip6 and (ip6[6] = 0 or ip6[6] = 43 or ip6[6] = 44 or ip6[6] = 51 or ip6[6] = 60))"
        );
        match self {
            // Each `vlan` changes subsequent BPF decoding offsets. Nest the
            // branches to preserve untagged, one-tag and two-tag selection.
            Self::Ethernet => {
                format!("({ip}) or (vlan and (({ip}) or (vlan and ({ip}))))")
            }
            // Cooked links cannot compile `vlan`; admit their tagged frames
            // by EtherType and enforce tag depth and ports in the parser.
            Self::LinuxSll | Self::LinuxSll2 => {
                format!("{ip} or ether proto 0x8100 or ether proto 0x88a8 or ether proto 0x9100")
            }
            Self::Null | Self::Loop => {
                // Savefiles may have another host's AF_* values and byte
                // order. Decode ports at the four-byte IP header offset.
                let v4 = sni_ports
                    .iter()
                    .map(|port| {
                        format!(
                            "link[4 + ((link[4] & 0x0f) << 2):2] = {port} or \
                         link[6 + ((link[4] & 0x0f) << 2):2] = {port}"
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" or ");
                let v6 = sni_ports
                    .iter()
                    .map(|port| format!("link[44:2] = {port} or link[46:2] = {port}"))
                    .collect::<Vec<_>>()
                    .join(" or ");
                format!(
                    "((link[4] & 0xf0 = 0x40) and (link[13] = 6 or link[13] = 17) and (\
                     link[4 + ((link[4] & 0x0f) << 2):2] = 53 or \
                     link[6 + ((link[4] & 0x0f) << 2):2] = 53 or \
                     (link[13] = 6 and ({v4})))) or \
                     ((link[4] & 0xf0 = 0x60) and (\
                     ((link[10] = 6 or link[10] = 17) and (link[44:2] = 53 or link[46:2] = 53 or \
                     (link[10] = 6 and ({v6})))) or \
                     link[10] = 0 or link[10] = 43 or link[10] = 44 or link[10] = 51 or link[10] = 60))"
                )
            }
            Self::Raw | Self::Ipv4 | Self::Ipv6 => ip,
        }
    }

    fn network_header(self, data: &[u8]) -> Option<(usize, u16)> {
        let (offset, protocol, packet_type, hardware_type) = match self {
            Self::Ethernet => {
                let header = data.get(..14)?;
                return Some((14, u16::from_be_bytes([header[12], header[13]])));
            }
            Self::Null | Self::Loop => {
                let header: [u8; 4] = data.get(..4)?.try_into().ok()?;
                let family_protocol = |family| match family {
                    2 => Some(0x0800),
                    24 | 28 | 30 => Some(0x86dd),
                    _ => None,
                };
                let protocol = family_protocol(u32::from_be_bytes(header)).or_else(|| {
                    // NULL uses the capture host's order, not necessarily this
                    // reader's. LOOP always uses network order. The supported
                    // family values cannot be valid in both byte orders.
                    (self == Self::Null)
                        .then(|| family_protocol(u32::from_le_bytes(header)))
                        .flatten()
                })?;
                return Some((4, protocol));
            }
            Self::Raw => {
                let protocol = match data.first()? >> 4 {
                    4 => 0x0800,
                    6 => 0x86dd,
                    _ => return None,
                };
                return Some((0, protocol));
            }
            Self::Ipv4 => return Some((0, 0x0800)),
            Self::Ipv6 => return Some((0, 0x86dd)),
            Self::LinuxSll => {
                let header = data.get(..16)?;
                (
                    16,
                    u16::from_be_bytes([header[14], header[15]]),
                    u16::from_be_bytes([header[0], header[1]]),
                    u16::from_be_bytes([header[2], header[3]]),
                )
            }
            Self::LinuxSll2 => {
                let header = data.get(..20)?;
                if header[2..4] != [0, 0] {
                    return None;
                }
                (
                    20,
                    u16::from_be_bytes([header[0], header[1]]),
                    u16::from(header[10]),
                    u16::from_be_bytes([header[8], header[9]]),
                )
            }
        };
        // These cooked hardware formats do not describe an EtherType payload:
        // Frame Relay, radiotap, and Netlink. Do not reinterpret their bytes as
        // IPv4/IPv6 even if the protocol field happens to resemble an EtherType.
        // Address lengths may exceed the fixed eight-byte storage by design.
        if packet_type > 4 || matches!(hardware_type, 770 | 803 | 824) {
            return None;
        }
        Some((offset, protocol))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainSource {
    Dns,
    Sni,
    Ptr,
}

impl DomainSource {
    /// Stable lowercase label used in events JSON, SQLite `domain_source`,
    /// exports, and reports.
    pub fn label(self) -> &'static str {
        match self {
            DomainSource::Dns => "dns",
            DomainSource::Sni => "sni",
            DomainSource::Ptr => "ptr",
        }
    }
}

#[derive(Clone, Debug)]
pub struct DomainMapping {
    pub hostname: String,
    pub source: DomainSource,
    captured_at: SystemTime,
    ttl: Duration,
    offline: bool,
    // Order new retained DNS evidence by delivery, independently of packet
    // capture time. Equal-time revisions keep their original generation.
    // SNI does not participate in DNS candidate evaluation and uses zero.
    delivery_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

impl FlowKey {
    fn canonical(self) -> Self {
        Self {
            local_ip: self.local_ip.to_canonical(),
            remote_ip: self.remote_ip.to_canonical(),
            ..self
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainEvidence {
    pub hostname: Option<String>,
    pub source: Option<DomainSource>,
    pub scope: &'static str,
    pub captured_at: Option<SystemTime>,
    pub offline: bool,
    pub dns_candidates: Vec<String>,
    pub dns_candidate_count: usize,
    pub dns_incomplete: bool,
    pub sni_ambiguous: bool,
    // Ordering evidence for eligible SNI, including conflicts whose selected
    // hostname instead comes from DNS/PTR. Keep it independent of captured_at.
    pub sni_captured_at: Option<SystemTime>,
}

impl Default for DomainEvidence {
    fn default() -> Self {
        Self {
            hostname: None,
            source: None,
            scope: "unresolved",
            captured_at: None,
            offline: false,
            dns_candidates: Vec::new(),
            dns_candidate_count: 0,
            dns_incomplete: false,
            sni_ambiguous: false,
            sni_captured_at: None,
        }
    }
}

struct FlowMapping {
    mapping: Option<DomainMapping>,
    inode: Option<u64>,
    not_before: Option<SystemTime>,
    last_seen: SystemTime,
    ambiguous: bool,
}

impl FlowMapping {
    fn lost_guard_floor(&self, now: SystemTime) -> Option<SystemTime> {
        if self.inode.is_some() {
            Some(now.max(self.last_seen).max(self.not_before.unwrap_or(now)))
        } else {
            self.not_before
        }
    }
}

#[derive(Clone, Copy)]
struct DnsExpiry {
    captured_at: SystemTime,
    ttl: Duration,
}

impl DnsExpiry {
    fn active(self, now: SystemTime) -> bool {
        // A backwards wall clock cannot prove forgotten evidence has expired.
        now.duration_since(self.captured_at)
            .map_or(true, |age| age < self.ttl)
    }

    fn latest(self, other: Self) -> Self {
        let (older, newer) = if self.captured_at <= other.captured_at {
            (self, other)
        } else {
            (other, self)
        };
        let elapsed = newer
            .captured_at
            .duration_since(older.captured_at)
            .unwrap_or_default();
        // Compare expiries without overflowing SystemTime by adding a TTL.
        if older.ttl.saturating_sub(elapsed) > newer.ttl {
            older
        } else {
            newer
        }
    }
}

struct DnsCandidates {
    names: BTreeMap<String, DomainMapping>,
    incomplete: Option<DnsExpiry>,
}

#[derive(Clone, Copy)]
struct DnsRevision {
    captured_at: SystemTime,
    ttl: Duration,
    offline: bool,
}

impl DnsRevision {
    fn from_mapping(mapping: &DomainMapping) -> Self {
        Self {
            captured_at: mapping.captured_at,
            ttl: mapping.ttl,
            offline: mapping.offline,
        }
    }

    fn merge(self, other: Self) -> Self {
        match self.captured_at.cmp(&other.captured_at) {
            std::cmp::Ordering::Less => other,
            std::cmp::Ordering::Greater => self,
            std::cmp::Ordering::Equal => Self {
                captured_at: self.captured_at,
                ttl: self.ttl.min(other.ttl),
                offline: self.offline || other.offline,
            },
        }
    }
}

pub struct DomainCache {
    by_flow: HashMap<FlowKey, FlowMapping>,
    by_ip: HashMap<IpAddr, DnsCandidates>,
    dns_entries: usize,
    dns_generation: u64,
    // A withdrawal or a short-lived refresh still supersedes older packets
    // after it ceases to be a live candidate. Spend unused cache slots on
    // exact revisions, including the shortest equal-time lifetime, collapsing
    // discarded guards to one conservative revision when the budget fills.
    dns_removed: BTreeMap<(IpAddr, String), DnsRevision>,
    dns_removed_floor: Option<DnsRevision>,
    // Exactly one age entry per retained DNS candidate or flow. Eager removal
    // on refresh/expiry keeps these indexes bounded even for a long-lived flow
    // or a name that is refreshed every poll. Choosing an eviction must not
    // scan the whole cache for every mapping in a sustained capture burst.
    dns_age: BTreeSet<(SystemTime, IpAddr, String)>,
    flow_age: BTreeSet<(SystemTime, FlowKey)>,
    // One shared expiry watermark replaces unbounded per-IP tombstones. Only
    // groups created after an eviction inherit its uncertainty; groups retained
    // continuously still contain every observed, unexpired candidate for that IP.
    dns_evicted: Option<DnsExpiry>,
    // Live answers retain only their latest version. A single conservative
    // watermark prevents retrospective lookups from treating forgotten names
    // or TTL versions as proof that a surviving candidate was unique.
    dns_history_lost_at: Option<SystemTime>,
    // A forgotten inode or retirement guard cannot become a history-free flow
    // again. Only subsequently created records inherit this conservative floor.
    // Keep it for the session: clock rollback can make old capture times valid
    // again even after their original wall-clock TTL elapsed.
    sni_forgotten_before: Option<SystemTime>,
    last_cleanup: SystemTime,
    max_entries: usize,
}

impl DomainCache {
    /// Create a cache with a caller-provided entry cap (the `--pcap-cache-max`
    /// knob). Values below the 100-entry floor are rejected by CLI/config
    /// validation before reaching this constructor.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            by_flow: HashMap::new(),
            by_ip: HashMap::new(),
            dns_entries: 0,
            dns_generation: 0,
            dns_removed: BTreeMap::new(),
            dns_removed_floor: None,
            dns_age: BTreeSet::new(),
            flow_age: BTreeSet::new(),
            dns_evicted: None,
            dns_history_lost_at: None,
            sni_forgotten_before: None,
            last_cleanup: SystemTime::now(),
            max_entries,
        }
    }

    /// Correlate SNI with the complete tuple and a currently observed inode.
    /// This is a TCP flow: UDP callers must use `lookup_dns` so they neither
    /// inherit TLS evidence nor invalidate a TCP socket's inode association.
    pub fn lookup(&mut self, flow: FlowKey, inode: u64, not_before: SystemTime) -> DomainEvidence {
        // Linux reports IPv4 traffic on dual-stack sockets as mapped IPv6
        // endpoints in tcp6, while the same wire packets carry IPv4 addresses.
        // Keep one cache identity across both representations, including its
        // inode/retirement guards; native IPv6 addresses remain unchanged.
        let flow = flow.canonical();
        let now = SystemTime::now();
        self.maybe_cleanup(now);
        let mut evidence = self.dns_evidence(flow.remote_ip, now);
        if let Some(record) = self.by_flow.get_mut(&flow) {
            if record.inode.is_some_and(|previous| previous != inode) {
                // A new kernel socket cannot inherit an earlier association.
                // Require a new capture after this reuse was actually observed.
                record.mapping = None;
                record.not_before = Some(
                    now.max(record.last_seen)
                        .max(record.not_before.unwrap_or(now)),
                );
                record.ambiguous = false;
            }
            // A later attribution episode may supply a weaker ordinary poll
            // floor for this same inode. Keep the strongest proven boundary.
            record.not_before = Some(
                record
                    .not_before
                    .map_or(not_before, |floor| floor.max(not_before)),
            );
            record.inode = Some(inode);
            if now > record.last_seen {
                self.flow_age.remove(&(record.last_seen, flow));
                record.last_seen = now;
                self.flow_age.insert((record.last_seen, flow));
            }
            if let Some(mapping) = &record.mapping {
                let floor = record
                    .not_before
                    .map_or(not_before, |floor| floor.max(not_before));
                if mapping.captured_at >= floor && !is_expired(mapping, now) {
                    evidence.sni_captured_at = Some(mapping.captured_at);
                    evidence.sni_ambiguous = record.ambiguous;
                    if !record.ambiguous {
                        evidence.hostname = Some(mapping.hostname.clone());
                        evidence.source = Some(mapping.source);
                        evidence.scope = "socket-tuple";
                        evidence.captured_at = Some(mapping.captured_at);
                        evidence.offline = mapping.offline;
                        return evidence;
                    }
                }
            }
        }
        evidence
    }

    /// DNS is IP-scoped evidence, shared across transport protocols. This path
    /// must not read or mutate the TCP-only SNI flow cache.
    pub fn lookup_dns(&mut self, ip: IpAddr) -> DomainEvidence {
        let now = SystemTime::now();
        self.maybe_cleanup(now);
        self.dns_evidence(ip, now)
    }

    /// Reconcile delayed evidence with a TCP socket's completed observation
    /// interval. Unlike `lookup`, this never claims an inode, refreshes a flow,
    /// clears a replacement socket's evidence, or runs cache cleanup.
    ///
    /// Callers must bound the interval by actual successful socket observations.
    /// Capture after the last observation cannot establish which socket used a
    /// subsequently reusable tuple, even if an old inode is still bound here.
    pub fn lookup_observed(
        &self,
        flow: FlowKey,
        inode: u64,
        not_before: SystemTime,
        observed_through: SystemTime,
    ) -> DomainEvidence {
        if observed_through < not_before || observed_through > SystemTime::now() {
            return DomainEvidence::default();
        }
        let flow = flow.canonical();
        let mut evidence = self.lookup_dns_observed(flow.remote_ip, observed_through);
        if let Some(record) = self.by_flow.get(&flow) {
            if record.inode.is_some_and(|bound| bound != inode) {
                return evidence;
            }
            let floor = record
                .not_before
                .map_or(not_before, |floor| floor.max(not_before));
            if let Some(mapping) = &record.mapping {
                if mapping.captured_at >= floor && !is_expired(mapping, observed_through) {
                    evidence.sni_captured_at = Some(mapping.captured_at);
                    evidence.sni_ambiguous = record.ambiguous;
                    if !record.ambiguous {
                        evidence.hostname = Some(mapping.hostname.clone());
                        evidence.source = Some(mapping.source);
                        evidence.scope = "socket-tuple";
                        evidence.captured_at = Some(mapping.captured_at);
                        evidence.offline = mapping.offline;
                    }
                }
            }
        }
        evidence
    }

    /// Recover host-IP DNS evidence valid at the last socket observation, without
    /// binding a TCP flow. Missing historical versions keep candidate counts as
    /// lower bounds and cannot promote a retained alias to a unique hostname.
    pub fn lookup_dns_observed(&self, ip: IpAddr, observed_through: SystemTime) -> DomainEvidence {
        if observed_through > SystemTime::now() {
            return DomainEvidence::default();
        }
        let mut evidence = self.dns_evidence(ip, observed_through);
        let history_lost = self
            .dns_history_lost_at
            .is_some_and(|lost_at| observed_through <= lost_at);
        let later_versions = self.by_ip.get(&ip.to_canonical()).is_some_and(|group| {
            group
                .names
                .values()
                .any(|mapping| mapping.captured_at > observed_through)
        });
        if history_lost || later_versions {
            evidence.dns_incomplete = true;
            evidence.hostname = None;
            evidence.source = None;
            evidence.captured_at = None;
            evidence.offline = false;
        }
        evidence
    }

    /// Visit all retained DNS candidates valid at a successful socket
    /// observation, without allocating a second name list. These are host-IP
    /// candidates, not proof that this socket used a particular hostname.
    /// `lookup_dns_observed` separately describes missing history and ambiguity.
    /// The delivery generation distinguishes evidence received since a prior
    /// scan even when its packet capture time precedes that scan.
    pub fn visit_dns_candidates_observed(
        &self,
        ip: IpAddr,
        observed_through: SystemTime,
        mut visit: impl FnMut(&str, SystemTime, bool, u64),
    ) {
        if observed_through > SystemTime::now() {
            return;
        }
        if let Some(group) = self.by_ip.get(&ip.to_canonical()) {
            for (name, mapping) in &group.names {
                if !is_expired(mapping, observed_through) {
                    visit(
                        name,
                        mapping.captured_at,
                        mapping.offline,
                        mapping.delivery_generation,
                    );
                }
            }
        }
    }

    /// Latest generation assigned to newly retained DNS evidence. Retiring
    /// mappings never resets this constant-size delivery counter.
    pub fn dns_generation(&self) -> u64 {
        self.dns_generation
    }

    fn forget_dns_history_through(&mut self, lost_at: SystemTime) {
        self.dns_history_lost_at = Some(
            self.dns_history_lost_at
                .map_or(lost_at, |previous| previous.max(lost_at)),
        );
    }

    fn dns_evidence(&self, ip: IpAddr, now: SystemTime) -> DomainEvidence {
        let mut evidence = DomainEvidence {
            // An absent group may itself have been evicted. With bounded
            // history, even a zero-candidate result cannot establish completeness
            // until the shared horizon expires. Continuously retained groups
            // override this conservative default with their own history below.
            dns_incomplete: self.dns_evicted.is_some_and(|expiry| expiry.active(now)),
            ..DomainEvidence::default()
        };
        let dns = self.by_ip.get(&ip.to_canonical());
        if let Some(group) = dns {
            evidence.dns_incomplete = group.incomplete.is_some_and(|expiry| expiry.active(now));
            evidence.dns_candidate_count = group
                .names
                .values()
                .filter(|mapping| !is_expired(mapping, now))
                .count();
            evidence.dns_candidates = group
                .names
                .iter()
                .filter(|(_, mapping)| !is_expired(mapping, now))
                .map(|(name, _)| name.clone())
                .take(8)
                .collect();
        }
        if !evidence.dns_candidates.is_empty() {
            evidence.scope = "host-ip";
            if let [name] = evidence.dns_candidates.as_slice() {
                if evidence.dns_candidate_count != 1 || evidence.dns_incomplete {
                    return evidence;
                }
                if let Some(mapping) = dns.and_then(|group| group.names.get(name)) {
                    evidence.hostname = Some(name.clone());
                    evidence.source = Some(mapping.source);
                    evidence.captured_at = Some(mapping.captured_at);
                    evidence.offline = mapping.offline;
                }
            }
        }
        evidence
    }

    pub fn retire_flow(&mut self, flow: FlowKey, inode: u64, observed_at: SystemTime) {
        let flow = flow.canonical();
        let inherited_floor = self.sni_forgotten_before;
        let record = self.by_flow.entry(flow).or_insert_with(|| FlowMapping {
            mapping: None,
            inode: None,
            not_before: inherited_floor,
            last_seen: observed_at,
            ambiguous: false,
        });
        if record.inode.is_some_and(|bound| bound != inode) {
            // The same poll may already have observed the replacement socket.
            return;
        }
        let floor = observed_at
            .max(record.last_seen)
            .max(record.not_before.unwrap_or(observed_at));
        record.mapping = None;
        record.inode = None;
        record.not_before = Some(floor);
        self.flow_age.remove(&(record.last_seen, flow));
        record.last_seen = floor;
        self.flow_age.insert((floor, flow));
        record.ambiguous = false;
        self.prune_if_needed();
    }

    pub fn apply_msg(&mut self, msg: PcapMsg) {
        match msg {
            PcapMsg::DnsMapping {
                ip,
                hostname,
                captured_at,
                ttl_seconds,
                offline,
            } => {
                self.insert_dns(ip, hostname, captured_at, ttl_seconds, offline);
            }
            PcapMsg::SniMapping {
                flow,
                hostname,
                captured_at,
                offline,
            } => {
                self.insert_sni(flow, hostname, captured_at, offline);
            }
        }
    }

    fn insert_dns(
        &mut self,
        ip: IpAddr,
        hostname: String,
        captured_at: SystemTime,
        ttl_seconds: u32,
        offline: bool,
    ) {
        let ip = ip.to_canonical();
        let hostname = hostname.to_ascii_lowercase();
        if !valid_hostname(&hostname) {
            return;
        }
        let now = SystemTime::now();
        let Ok(age) = now.duration_since(captured_at) else {
            return;
        };
        let ttl = Duration::from_secs(u64::from(ttl_seconds).min(DNS_TTL_SECS));
        let key = (ip, hostname.clone());
        let known_revision = self
            .by_ip
            .get(&ip)
            .and_then(|group| group.names.get(&hostname))
            .map(DnsRevision::from_mapping)
            .or_else(|| self.dns_removed.get(&key).copied());
        if let Some(revision) = known_revision
            && captured_at < revision.captured_at
        {
            // A delayed positive could have been valid before the revision.
            // Retrospective lookups cannot use a different alias as proof
            // of uniqueness in that interval.
            if !ttl.is_zero() {
                self.forget_dns_history_through(
                    captured_at
                        .checked_add(ttl)
                        .unwrap_or(now)
                        .min(revision.captured_at),
                );
            }
            return;
        }
        let mut revision = DnsRevision {
            captured_at,
            ttl,
            offline,
        };
        if let Some(previous) = known_revision
            && captured_at == previous.captured_at
        {
            // Timestamp resolution cannot order these observations. A replay
            // or longer TTL cannot replace equally dated, weaker evidence.
            if ttl != previous.ttl || offline != previous.offline {
                self.forget_dns_history_through(captured_at);
            }
            revision = revision.merge(previous);
        }
        if known_revision.is_none()
            && let Some(floor) = self.dns_removed_floor
            && captured_at <= floor.captured_at
        {
            // The missing version could have belonged to this name. Neither
            // publishing it nor treating another retained alias as unique
            // is justified until this candidate's possible TTL expires.
            if !ttl.is_zero() {
                let expiry = DnsExpiry { captured_at, ttl };
                self.forget_dns_history_through(captured_at.checked_add(ttl).unwrap_or(now));
                if age < ttl {
                    self.dns_evicted =
                        Some(self.dns_evicted.map_or(expiry, |old| old.latest(expiry)));
                    if let Some(group) = self.by_ip.get_mut(&ip) {
                        group.incomplete =
                            Some(group.incomplete.map_or(expiry, |old| old.latest(expiry)));
                    }
                }
            }
            if captured_at < floor.captured_at {
                return;
            }
            // At the same timestamp every forgotten revision has at least
            // this lifetime. A live evicted answer may remain a candidate,
            // with incomplete history; expiry or withdrawal cannot be undone.
            revision = revision.merge(floor);
        }
        let ttl = revision.ttl;
        let offline = revision.offline;
        if age >= ttl {
            self.dns_removed.insert(key, revision);
            let mut removed = false;
            if let Some(group) = self.by_ip.get_mut(&ip) {
                if let Some(old) = group.names.remove(&hostname) {
                    self.dns_age
                        .remove(&(old.captured_at, ip, hostname.clone()));
                    self.dns_entries -= 1;
                    removed = true;
                }
                if group.names.is_empty() {
                    self.by_ip.remove(&ip);
                }
            }
            if !ttl.is_zero() {
                // Delayed delivery can discard an answer that was valid during
                // an earlier socket observation, even without an older version
                // in this cache. Its whole validity interval is now missing.
                self.forget_dns_history_through(captured_at.checked_add(ttl).unwrap_or(now));
            } else if removed {
                self.forget_dns_history_through(captured_at);
            }
            self.prune_if_needed();
            return;
        }
        self.dns_removed.remove(&key);
        let delivery_generation = self
            .by_ip
            .get(&ip)
            .and_then(|group| group.names.get(&hostname))
            .filter(|mapping| mapping.captured_at == captured_at)
            .map(|mapping| mapping.delivery_generation)
            .unwrap_or_else(|| {
                self.dns_generation = self.dns_generation.saturating_add(1);
                self.dns_generation
            });
        let mapping = DomainMapping {
            hostname: hostname.clone(),
            source: DomainSource::Dns,
            captured_at,
            ttl,
            offline,
            delivery_generation,
        };
        let incomplete = self.dns_evicted.filter(|expiry| expiry.active(now));
        let group = self.by_ip.entry(ip).or_insert_with(|| DnsCandidates {
            names: BTreeMap::new(),
            incomplete,
        });
        if let Some(old) = group.names.insert(hostname.clone(), mapping) {
            self.dns_age
                .remove(&(old.captured_at, ip, hostname.clone()));
            if old.captured_at != captured_at || old.ttl != ttl || old.offline != offline {
                self.forget_dns_history_through(captured_at);
            }
        } else {
            self.dns_entries += 1;
        }
        self.dns_age.insert((captured_at, ip, hostname));
        self.prune_if_needed();
    }

    fn insert_sni(
        &mut self,
        flow: FlowKey,
        hostname: String,
        captured_at: SystemTime,
        offline: bool,
    ) {
        let flow = flow.canonical();
        let hostname = hostname.to_ascii_lowercase();
        if !valid_hostname(&hostname) {
            return;
        }
        let now = SystemTime::now();
        if !now
            .duration_since(captured_at)
            .is_ok_and(|age| age.as_secs() < SNI_TTL_SECS)
        {
            return;
        }
        let inherited_floor = self.sni_forgotten_before;
        let record = match self.by_flow.entry(flow) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                // Reject before allocating: a stream of old mappings must not
                // grow the cache or evict useful, continuously retained flows.
                if inherited_floor.is_some_and(|floor| captured_at < floor) {
                    return;
                }
                entry.insert(FlowMapping {
                    mapping: None,
                    inode: None,
                    not_before: inherited_floor,
                    last_seen: now,
                    ambiguous: false,
                })
            }
        };
        if record.not_before.is_some_and(|floor| captured_at < floor) {
            return;
        }
        if let Some(old) = &record.mapping {
            if captured_at < old.captured_at {
                return;
            }
            if captured_at == old.captured_at {
                if old.hostname != hostname {
                    record.ambiguous = true;
                }
                return;
            }
        }
        let mapping = DomainMapping {
            hostname,
            source: DomainSource::Sni,
            captured_at,
            ttl: Duration::from_secs(SNI_TTL_SECS),
            offline,
            delivery_generation: 0,
        };
        record.mapping = Some(mapping);
        self.flow_age.remove(&(record.last_seen, flow));
        record.last_seen = record.last_seen.max(now);
        self.flow_age.insert((record.last_seen, flow));
        record.ambiguous = false;
        self.prune_if_needed();
    }

    fn maybe_cleanup(&mut self, now: SystemTime) {
        if now
            .duration_since(self.last_cleanup)
            .map(|d| d.as_secs() >= CLEANUP_INTERVAL_SECS)
            .unwrap_or(true)
        {
            self.by_ip.retain(|ip, group| {
                // A backwards clock cannot prove these answers expired. Keep
                // future captures bounded by the normal entry cap; lookups
                // still refuse them until their capture time is reached.
                group.names.retain(|name, mapping| {
                    let retain = mapping.captured_at > now || !is_expired(mapping, now);
                    if !retain {
                        self.dns_age
                            .remove(&(mapping.captured_at, *ip, name.clone()));
                        self.dns_removed
                            .insert((*ip, name.clone()), DnsRevision::from_mapping(mapping));
                    }
                    retain
                });
                !group.names.is_empty()
            });
            let remaining = self.by_ip.values().map(|group| group.names.len()).sum();
            if remaining < self.dns_entries {
                self.forget_dns_history_through(now);
            }
            self.dns_entries = remaining;
            let mut forgotten = self.sni_forgotten_before;
            self.by_flow.retain(|flow, record| {
                let retain = now
                    .duration_since(record.last_seen)
                    .map_or(true, |elapsed| elapsed.as_secs() < SNI_TTL_SECS);
                if !retain {
                    self.flow_age.remove(&(record.last_seen, *flow));
                    if let Some(floor) = record.lost_guard_floor(now) {
                        forgotten = Some(forgotten.map_or(floor, |previous| previous.max(floor)));
                    }
                }
                retain
            });
            self.sni_forgotten_before = forgotten;
            self.last_cleanup = now;
        }
    }

    fn prune_if_needed(&mut self) {
        while self.dns_entries + self.by_flow.len() > self.max_entries {
            self.remove_oldest();
        }
        while self.dns_entries + self.by_flow.len() + self.dns_removed.len() > self.max_entries {
            let (_, revision) = self
                .dns_removed
                .pop_first()
                .expect("excess DNS version guard");
            self.dns_removed_floor = Some(
                self.dns_removed_floor
                    .map_or(revision, |floor| floor.merge(revision)),
            );
        }
        debug_assert_eq!(self.dns_age.len(), self.dns_entries);
        debug_assert_eq!(self.flow_age.len(), self.by_flow.len());
    }

    fn remove_oldest(&mut self) {
        let dns_first = match (self.dns_age.first(), self.flow_age.first()) {
            (Some((dns, ..)), Some((flow, ..))) => dns <= flow,
            (Some(_), None) => true,
            _ => false,
        };
        if dns_first {
            if let Some((_, ip, _)) = self.dns_age.first() {
                let ip = *ip;
                // Evict the whole candidate group so removing one alias
                // cannot turn known ambiguity into false single-name proof.
                if let Some(group) = self.by_ip.remove(&ip) {
                    self.dns_entries -= group.names.len();
                    for (name, mapping) in &group.names {
                        self.dns_age
                            .remove(&(mapping.captured_at, ip, name.clone()));
                        self.dns_removed
                            .insert((ip, name.clone()), DnsRevision::from_mapping(mapping));
                    }
                    let now = SystemTime::now();
                    self.forget_dns_history_through(now);
                    // Reinsertion must not forget names that are still
                    // within TTL. Carry inherited uncertainty through repeat
                    // eviction as well as the retained mappings' lifetimes.
                    for expiry in
                        group
                            .incomplete
                            .into_iter()
                            .chain(group.names.values().map(|mapping| DnsExpiry {
                                captured_at: mapping.captured_at,
                                ttl: mapping.ttl,
                            }))
                    {
                        if expiry.captured_at > now {
                            // When eviction follows a backwards clock,
                            // processing time precedes the lost validity
                            // interval. Preserve uncertainty through it.
                            self.forget_dns_history_through(
                                expiry
                                    .captured_at
                                    .checked_add(expiry.ttl)
                                    .unwrap_or(expiry.captured_at),
                            );
                        }
                        self.dns_evicted = Some(
                            self.dns_evicted
                                .map_or(expiry, |previous| previous.latest(expiry)),
                        );
                    }
                }
            }
        } else if let Some((_, flow)) = self.flow_age.pop_first() {
            if let Some(record) = self.by_flow.remove(&flow) {
                if let Some(floor) = record.lost_guard_floor(SystemTime::now()) {
                    self.sni_forgotten_before = Some(
                        self.sni_forgotten_before
                            .map_or(floor, |previous| previous.max(floor)),
                    );
                }
            }
        }
    }
}

fn valid_hostname(hostname: &str) -> bool {
    !hostname.is_empty()
        && hostname.len() <= 253
        && hostname.is_ascii()
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

fn is_expired(mapping: &DomainMapping, now: SystemTime) -> bool {
    now.duration_since(mapping.captured_at)
        .map(|d| d >= mapping.ttl)
        .unwrap_or(true)
}

#[derive(Debug)]
pub enum PcapMsg {
    DnsMapping {
        ip: IpAddr,
        hostname: String,
        captured_at: SystemTime,
        ttl_seconds: u32,
        offline: bool,
    },
    SniMapping {
        flow: FlowKey,
        hostname: String,
        captured_at: SystemTime,
        offline: bool,
    },
}

#[derive(Clone, Debug, Default)]
pub struct CaptureHealth {
    pub state: &'static str,
    pub offline: bool,
    pub packets: u64,
    pub rejected_frames: u64,
    pub mappings: u64,
    pub delivered: u64,
    pub drained: u64,
    pub mapping_lost: u64,
    pub kernel_dropped: u64,
    pub interface_dropped: u64,
    pub idle_polls: u64,
    pub error: Option<String>,
}

impl CaptureHealth {
    pub fn unhealthy(&self) -> bool {
        self.state == "failed"
            || self.mapping_lost > 0
            || self.kernel_dropped > 0
            || self.interface_dropped > 0
    }
}

#[cfg(feature = "pcap")]
#[derive(Default)]
struct CaptureCounters {
    state: AtomicU8,
    offline: bool,
    packets: AtomicU64,
    rejected_frames: AtomicU64,
    mappings: AtomicU64,
    delivered: AtomicU64,
    drained: AtomicU64,
    mapping_lost: AtomicU64,
    kernel_dropped: AtomicU64,
    interface_dropped: AtomicU64,
    idle_polls: AtomicU64,
    error: Mutex<Option<String>>,
}

#[cfg(feature = "pcap")]
impl CaptureCounters {
    fn fail(&self, error: String) {
        if let Ok(mut stored) = self.error.lock() {
            *stored = Some(error);
        }
        self.state.store(4, Ordering::Release);
    }

    fn snapshot(&self) -> CaptureHealth {
        CaptureHealth {
            state: match self.state.load(Ordering::Acquire) {
                0 if self.offline => "replaying",
                0 => "live",
                1 => "complete",
                2 => "stopped",
                _ => "failed",
            },
            offline: self.offline,
            packets: self.packets.load(Ordering::Relaxed),
            rejected_frames: self.rejected_frames.load(Ordering::Relaxed),
            mappings: self.mappings.load(Ordering::Relaxed),
            delivered: self.delivered.load(Ordering::Relaxed),
            drained: self.drained.load(Ordering::Relaxed),
            mapping_lost: self.mapping_lost.load(Ordering::Relaxed),
            kernel_dropped: self.kernel_dropped.load(Ordering::Relaxed),
            interface_dropped: self.interface_dropped.load(Ordering::Relaxed),
            idle_polls: self.idle_polls.load(Ordering::Relaxed),
            error: self.error.lock().ok().and_then(|stored| stored.clone()),
        }
    }
}

pub struct PcapHandle {
    #[cfg(feature = "pcap")]
    receiver: Receiver<PcapMsg>,
    #[cfg(feature = "pcap")]
    stop: Arc<AtomicBool>,
    #[cfg(feature = "pcap")]
    handle: Option<JoinHandle<()>>,
    #[cfg(feature = "pcap")]
    counters: Arc<CaptureCounters>,
}

impl PcapHandle {
    #[cfg(feature = "pcap")]
    pub fn drain_into(
        &self,
        cache: &mut DomainCache,
        mut keep_running: impl FnMut() -> bool,
    ) -> usize {
        let mut count = 0;
        loop {
            if !keep_running() {
                self.stop_capture();
                break;
            }
            let message = if self.counters.offline {
                // Complete a finite regular-file replay through bounded
                // backpressure, including --once, without losing its tail.
                // Cancellation is checked between messages and idle waits.
                match self.receiver.recv_timeout(Duration::from_millis(50)) {
                    Ok(message) => Some(message),
                    Err(RecvTimeoutError::Disconnected) => {
                        if self.counters.state.load(Ordering::Acquire) == 0 {
                            self.counters.fail(
                                "pcap producer disconnected without a terminal state".to_string(),
                            );
                        }
                        None
                    }
                    // The producer can enqueue its tail and publish completion
                    // after this receive times out. Only a disconnected channel
                    // proves all delivered mappings have been drained.
                    Err(RecvTimeoutError::Timeout) => continue,
                }
            } else {
                if count >= CHANNEL_CAPACITY {
                    break;
                }
                match self.receiver.try_recv() {
                    Ok(message) => Some(message),
                    Err(TryRecvError::Empty) => None,
                    Err(TryRecvError::Disconnected) => {
                        if self.counters.state.load(Ordering::Acquire) == 0 {
                            self.counters.fail(
                                "pcap producer disconnected without a terminal state".to_string(),
                            );
                        }
                        None
                    }
                }
            };
            match message {
                Some(msg) => {
                    cache.apply_msg(msg);
                    count += 1;
                    self.counters.drained.fetch_add(1, Ordering::Relaxed);
                }
                None => break,
            }
        }
        count
    }

    #[cfg(not(feature = "pcap"))]
    pub fn drain_into(
        &self,
        _cache: &mut DomainCache,
        _keep_running: impl FnMut() -> bool,
    ) -> usize {
        0
    }

    #[cfg(feature = "pcap")]
    pub fn health(&self) -> CaptureHealth {
        self.counters.snapshot()
    }

    #[cfg(not(feature = "pcap"))]
    pub fn health(&self) -> CaptureHealth {
        CaptureHealth::default()
    }

    #[cfg(feature = "pcap")]
    pub fn stop_capture(&self) {
        self.stop.store(true, Ordering::Release);
    }

    #[cfg(not(feature = "pcap"))]
    pub fn stop_capture(&self) {}

    #[cfg(feature = "pcap")]
    pub fn shutdown(mut self, cache: Option<&mut DomainCache>) -> CaptureHealth {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            if handle.join().is_err() {
                self.counters
                    .fail("pcap capture worker panicked".to_string());
            }
        }
        if let Some(cache) = cache {
            // The producer has stopped; account for everything it delivered
            // even when the monitor's continuation predicate cancelled replay.
            self.drain_into(cache, || true);
        } else {
            while self.receiver.try_recv().is_ok() {
                self.counters.mapping_lost.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.counters.snapshot()
    }

    #[cfg(not(feature = "pcap"))]
    pub fn shutdown(self, _cache: Option<&mut DomainCache>) -> CaptureHealth {
        CaptureHealth::default()
    }
}

pub fn pcap_supported() -> bool {
    cfg!(feature = "pcap")
}

/// Tuning knobs for the pcap capture subsystem (feature `pcap`). The DNS/SNI
/// cache cap (`--pcap-cache-max`) is applied by the caller at
/// [`DomainCache::with_max_entries`].
#[derive(Clone, Debug)]
pub struct PcapOptions {
    /// Capture interface name; `None` uses libpcap's default device.
    pub interface: Option<String>,
    /// TCP destination ports on which to extract TLS ClientHello SNI.
    pub sni_ports: Vec<u16>,
}

impl Default for PcapOptions {
    fn default() -> Self {
        Self {
            interface: None,
            sni_ports: DEFAULT_SNI_PORTS.to_vec(),
        }
    }
}

pub fn offline_capture_path() -> Option<std::path::PathBuf> {
    std::env::var("RANO_PCAP_FILE")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
}

#[cfg(feature = "pcap")]
pub fn start_pcap_capture(options: PcapOptions) -> Result<PcapHandle, String> {
    use pcap::{Capture, Device};

    let sni_ports = normalize_sni_ports(&options.sni_ports)?;
    let offline_path = offline_capture_path();

    let (sender, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let stop = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(CaptureCounters {
        offline: offline_path.is_some(),
        ..CaptureCounters::default()
    });

    // Handle offline (file) capture separately from live capture
    // because pcap crate uses different types: Capture<Offline> vs Capture<Active>
    if let Some(path) = offline_path {
        if !std::fs::metadata(&path)
            .map_err(|error| format!("pcap file metadata failed: {error}"))?
            .is_file()
        {
            return Err("RANO_PCAP_FILE must name a finite regular capture file".to_string());
        }
        let mut cap =
            Capture::from_file(&path).map_err(|e| format!("pcap file open failed: {e}"))?;
        let link_type = validate_datalink(cap.get_datalink())?;
        cap.filter(&link_type.filter(&sni_ports), true)
            .map_err(|e| format!("pcap filter failed: {e}"))?;

        let handle = spawn_capture(
            cap,
            link_type,
            sni_ports,
            sender,
            stop.clone(),
            counters.clone(),
        );

        return Ok(PcapHandle {
            receiver,
            stop,
            handle: Some(handle),
            counters,
        });
    }

    // Live capture mode: honor an explicit --pcap-interface, else libpcap default.
    let device = match options.interface.as_deref() {
        Some(name) => {
            let devices =
                Device::list().map_err(|e| format!("pcap device enumeration failed: {e}"))?;
            match devices.into_iter().find(|d| d.name == name) {
                Some(device) => device,
                None => {
                    let devices: Vec<Device> = Device::list()
                        .map_err(|e| format!("pcap device enumeration failed: {e}"))?;
                    let available: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
                    return Err(format!(
                        "pcap interface '{}' not found; available interfaces: {}",
                        name,
                        available.join(", ")
                    ));
                }
            }
        }
        None => Device::lookup()
            .map_err(|e| format!("pcap device lookup failed: {e}"))?
            .ok_or_else(|| "no default pcap device found".to_string())?,
    };
    // Linux's `any` device combines interfaces using cooked framing and does
    // not support promiscuous mode. Explicit Ethernet devices keep that mode.
    let promiscuous = device.name != "any";
    let mut cap = Capture::from_device(device)
        .map_err(|e| format!("pcap device open failed: {e}"))?
        .promisc(promiscuous)
        // Preserve the largest supported IPv6 payload plus SLL2/two VLAN
        // headers with an explicit, bounded snapshot size.
        .snaplen(65_535 + 40 + 20 + 8)
        // A bounded eight-MiB capture buffer absorbs short bursts while the
        // nonblocking worker is idle. Loss still degrades health and exits1.
        .buffer_size(8 * 1024 * 1024)
        .immediate_mode(true)
        .open()
        .map_err(|e| format!("pcap capture open failed: {e}"))?;

    let link_type = validate_datalink(cap.get_datalink())?;
    cap.filter(&link_type.filter(&sni_ports), true)
        .map_err(|e| format!("pcap filter failed: {e}"))?;

    cap = cap
        .setnonblock()
        .map_err(|e| format!("pcap nonblock failed: {e}"))?;

    let handle = spawn_capture(
        cap,
        link_type,
        sni_ports,
        sender,
        stop.clone(),
        counters.clone(),
    );

    Ok(PcapHandle {
        receiver,
        stop,
        handle: Some(handle),
        counters,
    })
}

#[cfg(feature = "pcap")]
fn validate_datalink(link: pcap::Linktype) -> Result<CaptureLinkType, String> {
    match link {
        pcap::Linktype::ETHERNET => Ok(CaptureLinkType::Ethernet),
        pcap::Linktype::LINUX_SLL => Ok(CaptureLinkType::LinuxSll),
        pcap::Linktype::LINUX_SLL2 => Ok(CaptureLinkType::LinuxSll2),
        pcap::Linktype::NULL => Ok(CaptureLinkType::Null),
        pcap::Linktype::IPV4 => Ok(CaptureLinkType::Ipv4),
        pcap::Linktype::IPV6 => Ok(CaptureLinkType::Ipv6),
        // pcap 2.5.0's RAW/LOOP constants are savefile LINKTYPE values, but
        // pcap_datalink() returns platform DLT values (RAW is 12 on Linux,
        // whereas LINKTYPE_RAW is 101). Ask the linked libpcap for its values.
        _ if pcap::Linktype::from_name("RAW").ok() == Some(link) => Ok(CaptureLinkType::Raw),
        _ if pcap::Linktype::from_name("LOOP").ok() == Some(link) => Ok(CaptureLinkType::Loop),
        _ => Err(format!(
            "unsupported pcap datalink {} ({}); supported formats are Ethernet/Linux SLL/SLL2 with up to two VLAN tags, NULL/LOOP, and raw IPv4/IPv6; select a supported interface or capture file",
            link.0,
            link.get_name().unwrap_or_else(|_| "unknown".to_string())
        )),
    }
}

#[cfg(feature = "pcap")]
fn spawn_capture<T: pcap::Activated + Send + 'static>(
    mut cap: pcap::Capture<T>,
    link_type: CaptureLinkType,
    sni_ports: Vec<u16>,
    sender: SyncSender<PcapMsg>,
    stop: Arc<AtomicBool>,
    counters: Arc<CaptureCounters>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut tcp_streams = TcpReassembly::new(sni_ports);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            while !stop.load(Ordering::Acquire) {
                match cap.next_packet() {
                    Ok(packet) => {
                        counters.packets.fetch_add(1, Ordering::Relaxed);
                        if let (Some(tp), Some(captured_at)) = (
                            parse_transport_packet(packet.data, link_type),
                            packet_capture_time(packet.header),
                        ) {
                            tcp_streams.handle_packet(
                                tp,
                                captured_at,
                                Instant::now(),
                                &sender,
                                &stop,
                                &counters,
                            );
                        } else {
                            counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(pcap::Error::TimeoutExpired) if !counters.offline => {
                        counters.idle_polls.fetch_add(1, Ordering::Relaxed);
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(pcap::Error::NoMorePackets) if counters.offline => {
                        return Ok(1);
                    }
                    Err(error) => {
                        return Err(format!("pcap read failed: {error}"));
                    }
                }
                if !counters.offline {
                    match cap.stats() {
                        Ok(stats) => {
                            counters
                                .kernel_dropped
                                .store(u64::from(stats.dropped), Ordering::Relaxed);
                            counters
                                .interface_dropped
                                .store(u64::from(stats.if_dropped), Ordering::Relaxed);
                        }
                        Err(error) => {
                            return Err(format!("pcap capture statistics unavailable: {error}"));
                        }
                    }
                }
            }
            Ok(2)
        }));
        // EOF, cancellation and errors all discard pending protocol bytes.
        // Publish terminal health only after those losses have been counted,
        // including when an unexpected panic unwinds the capture loop.
        tcp_streams.finish(&counters);
        match result {
            Ok(Ok(state)) => counters.state.store(state, Ordering::Release),
            Ok(Err(error)) => counters.fail(error),
            Err(_) => counters.fail("pcap capture worker panicked".to_string()),
        }
    })
}

#[cfg(feature = "pcap")]
fn send_mapping(
    mut message: PcapMsg,
    sender: &SyncSender<PcapMsg>,
    stop: &AtomicBool,
    counters: &CaptureCounters,
) {
    counters.mappings.fetch_add(1, Ordering::Relaxed);
    loop {
        if stop.load(Ordering::Acquire) {
            counters.mapping_lost.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match sender.try_send(message) {
            Ok(()) => {
                counters.delivered.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Err(TrySendError::Full(returned)) if counters.offline => {
                message = returned;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => {
                counters.mapping_lost.fetch_add(1, Ordering::Relaxed);
                if matches!(error, TrySendError::Disconnected(_)) {
                    counters.fail("pcap mapping receiver disconnected".to_string());
                }
                return;
            }
        }
    }
}

#[cfg(not(feature = "pcap"))]
pub fn start_pcap_capture(_options: PcapOptions) -> Result<PcapHandle, String> {
    Err("pcap feature not enabled".to_string())
}

#[cfg(feature = "pcap")]
fn packet_capture_time(header: &pcap::PacketHeader) -> Option<SystemTime> {
    let seconds = u64::try_from(header.ts.tv_sec).ok()?;
    let micros = u32::try_from(header.ts.tv_usec).ok()?;
    if micros >= 1_000_000 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::new(seconds, micros * 1000))
}

#[cfg(feature = "pcap")]
#[derive(Clone, Copy, Debug)]
enum TransportProto {
    Tcp,
    Udp,
}

#[cfg(feature = "pcap")]
#[derive(Clone, Copy, Debug)]
struct TransportPacket<'a> {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    proto: TransportProto,
    tcp_sequence: u32,
    tcp_acknowledgement: u32,
    tcp_flags: u8,
    tcp_timestamp: Option<u32>,
    payload: &'a [u8],
}

#[cfg(feature = "pcap")]
#[derive(Clone, Copy)]
enum TcpStreamKind {
    Dns,
    Tls,
}

#[cfg(feature = "pcap")]
impl TcpStreamKind {
    fn header_len(self) -> usize {
        match self {
            Self::Dns => 2,
            Self::Tls => 5,
        }
    }

    fn frame_len(self, header: &[u8]) -> Option<usize> {
        match self {
            Self::Dns => Some(2 + usize::from(u16::from_be_bytes([header[0], header[1]]))),
            Self::Tls => {
                let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
                (header[0] == 0x16
                    && header[1] == 3
                    && (1..=3).contains(&header[2])
                    && (1..=16_384).contains(&len))
                .then_some(5 + len)
            }
        }
    }
}

#[cfg(feature = "pcap")]
#[derive(Default)]
struct TlsHandshakeProgress {
    record_offset: usize,
    records: usize,
    header: [u8; 4],
    header_len: usize,
    handshake_bytes: usize,
    handshake_len: Option<usize>,
}

#[cfg(feature = "pcap")]
impl TlsHandshakeProgress {
    /// Observe one complete, already framed handshake record. The handshake
    /// header itself can straddle record boundaries, including one-byte records.
    fn accept_record(&mut self, record: &[u8]) -> Option<bool> {
        self.records += 1;
        self.record_offset += record.len();
        if self.records > TLS_CLIENT_HELLO_MAX_RECORDS
            || self.record_offset > TLS_CLIENT_HELLO_MAX_WIRE_BYTES
        {
            return None;
        }
        let content = &record[5..];
        let take = (4 - self.header_len).min(content.len());
        self.header[self.header_len..self.header_len + take].copy_from_slice(&content[..take]);
        self.header_len += take;
        if self.header_len > 0 && self.header[0] != 0x01 {
            return None;
        }
        if self.header_len == 4 {
            let body_len = ((self.header[1] as usize) << 16)
                | ((self.header[2] as usize) << 8)
                | self.header[3] as usize;
            let len = 4 + body_len;
            if len > TLS_CLIENT_HELLO_MAX_BYTES {
                return None;
            }
            self.handshake_len = Some(len);
        }
        self.handshake_bytes += content.len();
        Some(
            self.handshake_len
                .is_some_and(|len| self.handshake_bytes >= len),
        )
    }
}

#[cfg(feature = "pcap")]
#[derive(PartialEq)]
enum TcpStreamState {
    Reading,
    AwaitingConnectResponse,
    Blocked,
    Complete,
}

/// Only protocol framing is retained. Neither the authority nor header values
/// become hostname evidence; an established tunnel still needs a ClientHello.
#[cfg(feature = "pcap")]
#[derive(Default)]
struct HttpConnectPrelude {
    request_end: Option<u32>,
    response: Vec<u8>,
    established: bool,
}

/// Append through the first header terminator, within both the protocol and
/// shared allocation bounds. Search only new bytes and the preceding suffix so
/// one-byte segments do not repeatedly scan an ever-growing header.
#[cfg(feature = "pcap")]
fn append_connect_header(
    buffer: &mut Vec<u8>,
    payload: &[u8],
    byte_budget: usize,
) -> Option<(usize, bool)> {
    let available = HTTP_CONNECT_MAX_HEADER_BYTES.checked_sub(buffer.len())?;
    let mut take = available.min(payload.len());
    let mut suffix = buffer[buffer.len().saturating_sub(3)..]
        .iter()
        .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte));
    let mut complete = false;
    for (offset, byte) in payload[..take].iter().enumerate() {
        suffix = (suffix << 8) | u32::from(*byte);
        if suffix == 0x0d0a_0d0a {
            take = offset + 1;
            complete = true;
            break;
        }
    }
    let desired = buffer.len() + take;
    if desired > byte_budget || (!complete && desired == HTTP_CONNECT_MAX_HEADER_BYTES) {
        return None;
    }
    if desired > buffer.capacity() {
        let capacity = desired
            .max(buffer.capacity().saturating_mul(2))
            .min(HTTP_CONNECT_MAX_HEADER_BYTES)
            .min(byte_budget);
        if buffer.try_reserve_exact(capacity - buffer.len()).is_err()
            || buffer.capacity() > byte_budget
        {
            return None;
        }
    }
    buffer.extend_from_slice(&payload[..take]);
    Some((take, complete))
}

#[cfg(feature = "pcap")]
fn valid_connect_header(bytes: &[u8], response: bool) -> bool {
    let Some(text) = std::str::from_utf8(bytes).ok() else {
        return false;
    };
    let Some(text) = text.strip_suffix("\r\n\r\n") else {
        return false;
    };
    let mut lines = text.split("\r\n");
    let Some(first) = lines.next() else {
        return false;
    };
    if response {
        let Some(status) = first
            .strip_prefix("HTTP/1.1 ")
            .or_else(|| first.strip_prefix("HTTP/1.0 "))
        else {
            return false;
        };
        let code = status.as_bytes();
        if code.len() < 4
            || code[0] != b'2'
            || !code[1..3].iter().all(u8::is_ascii_digit)
            || code[3] != b' '
            || !code[4..]
                .iter()
                .all(|byte| *byte == b'\t' || (b' '..=b'~').contains(byte))
        {
            return false;
        }
    } else {
        let mut fields = first.split(' ');
        if fields.next() != Some("CONNECT") {
            return false;
        }
        let Some(authority) = fields.next() else {
            return false;
        };
        if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) || fields.next().is_some() {
            return false;
        }
        let Some((host, port)) = authority.rsplit_once(':') else {
            return false;
        };
        if host.is_empty()
            || !host.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'.' | b'-' | b'_' | b'[' | b']' | b':')
            })
            || port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || !port.parse::<u16>().is_ok_and(|port| port != 0)
            || (host.contains(':')
                && host
                    .strip_prefix('[')
                    .and_then(|host| host.strip_suffix(']'))
                    .and_then(|host| host.parse::<std::net::Ipv6Addr>().ok())
                    .is_none())
            || (!host.contains(':') && (host.contains('[') || host.contains(']')))
        {
            return false;
        }
    }
    let mut content_length = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        if name.is_empty()
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
            || !value
                .bytes()
                .all(|byte| byte == b'\t' || (b' '..=b'~').contains(&byte))
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return false;
        }
        if name.eq_ignore_ascii_case("content-length") {
            // CONNECT requests have no supported body. Successful responses
            // switch protocols at the empty line, without HTTP body framing.
            if response || content_length || value.trim_matches([' ', '\t']) != "0" {
                return false;
            }
            content_length = true;
        }
    }
    true
}

#[cfg(feature = "pcap")]
struct PendingTcpSegment {
    sequence: u32,
    payload: Vec<u8>,
    captured_at: SystemTime,
}

#[cfg(feature = "pcap")]
#[derive(PartialEq)]
struct DnsQuestion {
    name: String,
    kind: u16,
    class: u16,
}

#[cfg(feature = "pcap")]
impl DnsQuestion {
    // The TCP framer has already supplied exactly one complete DNS message.
    // The response parser still validates the answer sections before use.
    fn read(message: &[u8], response: bool) -> Option<(u16, Self)> {
        let qr = if response { 0x80 } else { 0 };
        if message.len() < 12
            || message[2] & 0xf8 != qr // QR and standard query opcode
            || message[4..6] != [0, 1]
        {
            return None;
        }
        let id = u16::from_be_bytes([message[0], message[1]]);
        let mut offset = 12;
        let name = parse_dns_name(message, &mut offset, 0)?.to_ascii_lowercase();
        let fields = message.get(offset..offset + 4)?;
        Some((
            id,
            Self {
                name,
                kind: u16::from_be_bytes([fields[0], fields[1]]),
                class: u16::from_be_bytes([fields[2], fields[3]]),
            },
        ))
    }
}

#[cfg(feature = "pcap")]
#[derive(Default)]
struct DnsTransactions {
    // Absence means we only have transport evidence. Once a question was
    // seen, an empty table means a reply would replay a completed exchange.
    questions: Option<HashMap<u16, Option<DnsQuestion>>>,
}

#[cfg(feature = "pcap")]
impl DnsTransactions {
    fn observe(&mut self, message: &[u8], response: bool) -> bool {
        if response && self.questions.is_none() {
            return true;
        }
        let Some((id, question)) = DnsQuestion::read(message, response) else {
            return !response;
        };
        let pending = self.questions.get_or_insert_default();
        if response {
            if pending.get(&id).and_then(Option::as_ref) != Some(&question) {
                // A contradictory reply cannot consume the genuine request.
                return false;
            }
            pending.remove(&id);
            return true;
        }
        let full = pending.len() >= TCP_DNS_MAX_QUESTIONS;
        match pending.entry(id) {
            Entry::Occupied(mut slot) => {
                // Concurrent reuse of one ID cannot establish which request
                // was answered. Keep this ID ambiguous until the next epoch.
                slot.insert(None);
                false
            }
            Entry::Vacant(_) if full => false,
            Entry::Vacant(slot) => {
                slot.insert(Some(question));
                true
            }
        }
    }
}

/// Request framing when only the server SYN/ACK was observed. Transport
/// progress and the bounded question table remain independent of this buffer.
#[cfg(feature = "pcap")]
struct DnsRequestFramer {
    next_sequence: u32,
    buffer: Vec<u8>,
    reading: bool,
}

#[cfg(feature = "pcap")]
impl DnsRequestFramer {
    fn new(first: u32) -> Self {
        Self {
            next_sequence: first,
            buffer: Vec::new(),
            reading: true,
        }
    }

    fn finish(&mut self) -> bool {
        let unfinished = !self.buffer.is_empty();
        self.buffer = Vec::new();
        self.reading = false;
        unfinished
    }

    fn accept(
        &mut self,
        sequence: u32,
        mut payload: &[u8],
        byte_budget: usize,
        transactions: &mut DnsTransactions,
    ) -> bool {
        if !self.reading || payload.is_empty() {
            return true;
        }
        let delta = sequence.wrapping_sub(self.next_sequence) as i32;
        if delta > 0 || delta == i32::MIN {
            // Missing bytes can include a length prefix. Never guess that a
            // later payload starts a new message after losing that boundary.
            self.finish();
            return false;
        }
        if delta < 0 {
            let overlap = self.next_sequence.wrapping_sub(sequence) as usize;
            let already_seen = overlap.min(payload.len());
            let retained_start = overlap.saturating_sub(self.buffer.len());
            if already_seen > retained_start {
                let start = self.buffer.len().saturating_sub(overlap);
                let len = already_seen - retained_start;
                if payload[retained_start..already_seen] != self.buffer[start..start + len] {
                    self.finish();
                    return false;
                }
            }
            if overlap >= payload.len() {
                return true;
            }
            if overlap > self.buffer.len() {
                self.finish();
                return false;
            }
            payload = &payload[overlap..];
        }
        while !payload.is_empty() {
            let goal = if self.buffer.len() < 2 {
                2
            } else {
                2 + usize::from(u16::from_be_bytes([self.buffer[0], self.buffer[1]]))
            };
            let take = payload.len().min(goal - self.buffer.len());
            let desired = self.buffer.len() + take;
            if desired > self.buffer.capacity() {
                let capacity = desired
                    .max(self.buffer.capacity().saturating_mul(2).min(goal))
                    .min(byte_budget);
                if desired > byte_budget
                    || self
                        .buffer
                        .try_reserve_exact(capacity - self.buffer.len())
                        .is_err()
                    || self.buffer.capacity() > byte_budget
                {
                    self.finish();
                    return false;
                }
            }
            self.buffer.extend_from_slice(&payload[..take]);
            self.next_sequence = self.next_sequence.wrapping_add(take as u32);
            payload = &payload[take..];
            if self.buffer.len() < 2 {
                continue;
            }
            let frame_len = 2 + usize::from(u16::from_be_bytes([self.buffer[0], self.buffer[1]]));
            if self.buffer.len() == frame_len {
                // Unsupported messages add no question. A consumed frame is
                // forgotten, so its retransmission cannot register twice.
                transactions.observe(&self.buffer[2..], false);
                self.buffer.clear();
            }
        }
        true
    }
}

/// Inclusive range of ACKs supported by the observed SYN and subsequent
/// contiguous sequence space. Keep its length so crossing zero stays exact.
#[cfg(feature = "pcap")]
#[derive(Clone, Copy)]
struct TcpAckRange {
    first: u32,
    contiguous: u32,
}

#[cfg(feature = "pcap")]
impl TcpAckRange {
    fn contains(self, acknowledgement: u32) -> bool {
        acknowledgement.wrapping_sub(self.first) <= self.contiguous
    }

    fn contains_range(self, other: Self) -> bool {
        let offset = other.first.wrapping_sub(self.first);
        offset <= self.contiguous && other.contiguous <= self.contiguous - offset
    }

    fn include_ack(&mut self, acknowledgement: u32) -> bool {
        let forward = acknowledgement.wrapping_sub(self.first);
        if forward <= self.contiguous {
            return true;
        }
        if forward <= i32::MAX as u32 {
            self.contiguous = forward;
            return true;
        }
        let backward = self.first.wrapping_sub(acknowledgement);
        let Some(span) = backward.checked_add(self.contiguous) else {
            return false;
        };
        if span > i32::MAX as u32 {
            return false;
        }
        self.first = acknowledgement;
        self.contiguous = span;
        true
    }

    fn observe_contiguous(&mut self, sequence: u32, sequence_len: u32) {
        let offset = sequence.wrapping_sub(self.first);
        if offset <= self.contiguous {
            self.contiguous = self.contiguous.max(offset.saturating_add(sequence_len));
        }
    }
}

/// A negotiated timestamp can rule out bytes older than this direction's
/// observed SYN even when both TCP sequence spaces repeat. Keep the original
/// floor: advancing it to the last packet would reject valid reordered bytes.
#[cfg(feature = "pcap")]
struct TcpTimestampEvidence {
    syn: Option<u32>,
    // None means the peer handshake has not been observed; Some(None) means
    // it explicitly declined timestamps. Retransmissions cannot renegotiate.
    peer_syn: Option<Option<u32>>,
    unconfirmed_invalid: bool,
}

#[cfg(feature = "pcap")]
impl TcpTimestampEvidence {
    fn new(syn: Option<u32>) -> Self {
        Self {
            syn,
            peer_syn: None,
            unconfirmed_invalid: false,
        }
    }

    fn at_or_after(timestamp: Option<u32>, floor: u32) -> bool {
        // Exactly half the serial space has no unambiguous ordering. Zero is
        // a valid timestamp, including immediately after the clock wraps.
        timestamp.is_some_and(|value| value.wrapping_sub(floor) < (1u32 << 31))
    }

    fn rejects(&self, timestamp: Option<u32>) -> bool {
        self.syn.is_some_and(|floor| {
            self.peer_syn.flatten().is_some() && !Self::at_or_after(timestamp, floor)
        })
    }

    fn rejects_peer(&self, timestamp: Option<u32>) -> bool {
        self.syn.is_some()
            && self
                .peer_syn
                .flatten()
                .is_some_and(|floor| !Self::at_or_after(timestamp, floor))
    }

    fn observe_unconfirmed(&mut self, timestamp: Option<u32>) {
        if self.peer_syn.is_none()
            && self
                .syn
                .is_some_and(|floor| !Self::at_or_after(timestamp, floor))
        {
            self.unconfirmed_invalid = true;
        }
    }

    fn rejects_offer(&self, peer_syn: Option<u32>) -> bool {
        self.syn.is_some()
            && self.peer_syn.unwrap_or(peer_syn).is_some()
            && self.unconfirmed_invalid
    }

    fn confirm_peer(&mut self, peer_syn: Option<u32>) {
        self.peer_syn.get_or_insert(peer_syn);
    }
}

#[cfg(feature = "pcap")]
struct TcpStream {
    kind: TcpStreamKind,
    syn_sequence: u32,
    syn_acknowledgement: Option<u32>,
    syn_payload_len: u32,
    peer_syn_sequence: Option<u32>,
    peer_ack_range: Option<TcpAckRange>,
    // When the peer has no payload stream of its own, its FIN still caps
    // how far observed data can advance the peer ACK evidence.
    peer_data_limit: Option<u32>,
    // ClientHello bytes and DNS requests can arrive before the server's
    // SYN/ACK. Keep the ACK span even after consuming a complete request.
    observed_peer_acks: Option<TcpAckRange>,
    timestamps: TcpTimestampEvidence,
    // The client holds early questions only until a matching SYN/ACK.
    // The server owns them thereafter so a client FIN cannot erase them.
    dns: DnsTransactions,
    unpaired_dns_request: Option<DnsRequestFramer>,
    next_sequence: u32,
    contiguous_bytes: u32,
    buffer: Vec<u8>,
    pending: Vec<PendingTcpSegment>,
    reorder_allowed: bool,
    tls: TlsHandshakeProgress,
    connect: Option<HttpConnectPrelude>,
    frame_captured_at: Option<SystemTime>,
    last_captured_at: SystemTime,
    last_seen: Instant,
    state: TcpStreamState,
}

#[cfg(feature = "pcap")]
impl TcpStream {
    fn new(
        kind: TcpStreamKind,
        syn_sequence: u32,
        syn_acknowledgement: Option<u32>,
        syn_payload_len: u32,
        syn_timestamp: Option<u32>,
        captured_at: SystemTime,
        now: Instant,
    ) -> Self {
        Self {
            kind,
            syn_sequence,
            syn_acknowledgement,
            syn_payload_len,
            peer_syn_sequence: None,
            peer_ack_range: None,
            peer_data_limit: None,
            observed_peer_acks: None,
            timestamps: TcpTimestampEvidence::new(syn_timestamp),
            dns: DnsTransactions::default(),
            unpaired_dns_request: None,
            next_sequence: syn_sequence.wrapping_add(1),
            contiguous_bytes: 0,
            buffer: Vec::new(),
            pending: Vec::new(),
            reorder_allowed: false,
            tls: TlsHandshakeProgress::default(),
            connect: None,
            frame_captured_at: None,
            last_captured_at: captured_at,
            last_seen: now,
            state: TcpStreamState::Reading,
        }
    }

    fn matches_syn(&self, sequence: u32, acknowledgement: Option<u32>) -> bool {
        self.syn_sequence == sequence && self.syn_acknowledgement == acknowledgement
    }

    fn ack_range(&self) -> TcpAckRange {
        TcpAckRange {
            first: self.syn_sequence.wrapping_add(1),
            contiguous: self.contiguous_bytes,
        }
    }

    fn record_peer_ack(&mut self, acknowledgement: u32) -> bool {
        self.observed_peer_acks
            .get_or_insert(TcpAckRange {
                first: acknowledgement,
                contiguous: 0,
            })
            .include_ack(acknowledgement)
    }

    fn observe_unpaired_dns_request(
        &mut self,
        packet: TransportPacket<'_>,
        captured_at: SystemTime,
        byte_budget: usize,
    ) -> bool {
        if self.state != TcpStreamState::Reading
            || packet.tcp_flags & 0x10 == 0
            || !self.ack_range().contains(packet.tcp_acknowledgement)
            || !captured_at
                .duration_since(self.last_captured_at)
                .is_ok_and(|age| age < TCP_REASSEMBLY_IDLE_TTL)
        {
            return false;
        }
        let request_budget =
            byte_budget.saturating_sub(self.allocated_bytes() - self.unpaired_request_bytes());
        self.observe_peer_segment(
            packet.tcp_sequence,
            packet.payload.len() as u32,
            packet.tcp_flags & 0x01 != 0,
        );
        if let (Some(request), Some(range), Some(limit)) = (
            &mut self.unpaired_dns_request,
            self.peer_ack_range,
            self.peer_data_limit,
        ) {
            // An observed FIN limits request parsing as well as ACK evidence.
            // If the FIN arrived first, preceding bytes may still fill its gap.
            let offset = packet.tcp_sequence.wrapping_sub(range.first);
            let take = if limit == u32::MAX {
                packet.payload.len()
            } else {
                limit
                    .checked_sub(offset)
                    .map_or(0, |remaining| packet.payload.len().min(remaining as usize))
            };
            let accepted = request.accept(
                packet.tcp_sequence,
                &packet.payload[..take],
                request_budget,
                &mut self.dns,
            );
            if accepted && range.contiguous > limit {
                return request.finish();
            }
        }
        false
    }

    fn observe_peer_segment(&mut self, sequence: u32, len: u32, fin: bool) {
        let (Some(range), Some(limit)) = (&mut self.peer_ack_range, &mut self.peer_data_limit)
        else {
            return;
        };
        if fin {
            let end = sequence.wrapping_add(len);
            *limit = (*limit).min(end.wrapping_sub(range.first));
        }
        range.observe_contiguous(sequence, len);
        // FIN occupies one sequence number after all preceding data arrives.
        if range.contiguous >= *limit {
            range.contiguous = limit.saturating_add(1);
        }
    }

    fn accept_connect_response(&mut self, packet: TransportPacket<'_>, byte_budget: usize) -> bool {
        let response_budget = byte_budget
            .saturating_sub(self.buffer.capacity())
            .saturating_sub(self.pending_bytes());
        let request_range = self.ack_range();
        let Some(connect) = &mut self.connect else {
            return true;
        };
        if connect.established {
            return true;
        }
        let (Some(request_end), Some(server_syn)) = (connect.request_end, self.peer_syn_sequence)
        else {
            return packet.payload.is_empty() && packet.tcp_flags & 0x01 == 0;
        };
        // A response can confirm only the fully observed CONNECT request in
        // this handshake. Later client TLS bytes may already be buffered.
        if !request_range.contains(packet.tcp_acknowledgement)
            || packet.tcp_acknowledgement.wrapping_sub(request_range.first)
                < request_end.wrapping_sub(request_range.first)
        {
            return false;
        }
        let offset = packet.tcp_sequence.wrapping_sub(server_syn.wrapping_add(1)) as usize;
        if offset > connect.response.len() {
            return false;
        }
        let overlap = packet.payload.len().min(connect.response.len() - offset);
        if packet.payload[..overlap] != connect.response[offset..offset + overlap] {
            return false;
        }
        let Some((_, complete)) = append_connect_header(
            &mut connect.response,
            &packet.payload[overlap..],
            response_budget,
        ) else {
            return false;
        };
        if complete {
            if !valid_connect_header(&connect.response, true) {
                return false;
            }
            connect.established = true;
            connect.response = Vec::new();
        }
        complete || packet.tcp_flags & 0x01 == 0
    }

    fn complete_tls(&mut self, captured_at: SystemTime, emit: &mut impl FnMut(&[u8], SystemTime)) {
        if self
            .connect
            .as_ref()
            .is_some_and(|connect| !connect.established)
        {
            self.state = TcpStreamState::AwaitingConnectResponse;
            return;
        }
        emit(&self.buffer, self.frame_captured_at.unwrap_or(captured_at));
        self.buffer = Vec::new();
        self.frame_captured_at = None;
        self.state = TcpStreamState::Complete;
    }

    fn block(&mut self) {
        self.buffer = Vec::new();
        self.pending = Vec::new();
        self.connect = None;
        self.unpaired_dns_request = None;
        self.frame_captured_at = None;
        self.state = TcpStreamState::Blocked;
    }

    fn pending_bytes(&self) -> usize {
        self.pending
            .iter()
            .map(|segment| segment.payload.capacity())
            .sum()
    }

    fn allocated_bytes(&self) -> usize {
        self.buffer.capacity()
            + self.pending_bytes()
            + self.unpaired_request_bytes()
            + self
                .connect
                .as_ref()
                .map_or(0, |connect| connect.response.capacity())
    }

    fn unpaired_request_bytes(&self) -> usize {
        self.unpaired_dns_request
            .as_ref()
            .map_or(0, |request| request.buffer.capacity())
    }

    fn has_incomplete_request(&self) -> bool {
        self.unpaired_dns_request
            .as_ref()
            .is_some_and(|request| !request.buffer.is_empty())
    }

    fn unfinished_directions(&self) -> u64 {
        u64::from(self.has_incomplete_bytes()) + u64::from(self.has_incomplete_request())
    }

    fn has_incomplete_bytes(&self) -> bool {
        !self.buffer.is_empty()
            || !self.pending.is_empty()
            || (self.connect.is_some() && self.state != TcpStreamState::Complete)
    }

    /// Keep disjoint ranges with their original capture times. Validate every
    /// overlap before publishing any completed frame from the arriving packet.
    fn queue_segment(
        &mut self,
        sequence: u32,
        payload: &[u8],
        captured_at: SystemTime,
        byte_budget: usize,
    ) -> bool {
        let start = sequence.wrapping_sub(self.next_sequence) as usize;
        let Some(end) = start.checked_add(payload.len()) else {
            return false;
        };
        if end > TCP_REASSEMBLY_MAX_WINDOW || (start > 0 && !self.reorder_allowed) {
            return false;
        }

        let mut uncovered = Vec::new();
        let mut cursor = start;
        for segment in &self.pending {
            let old_start = segment.sequence.wrapping_sub(self.next_sequence) as usize;
            let old_end = old_start + segment.payload.len();
            let overlap_start = start.max(old_start);
            let overlap_end = end.min(old_end);
            if overlap_start < overlap_end
                && payload[overlap_start - start..overlap_end - start]
                    != segment.payload[overlap_start - old_start..overlap_end - old_start]
            {
                return false;
            }
            if old_end <= cursor {
                continue;
            }
            if old_start >= end {
                break;
            }
            if cursor < old_start {
                uncovered.push((cursor - start, old_start - start));
            }
            cursor = cursor.max(old_end).min(end);
        }
        if cursor < end {
            uncovered.push((cursor - start, end - start));
        }
        // Gap-filling ranges are consumed immediately. They cannot leave more
        // future ranges than existed before this call, even for a full queue.
        // At most 2 * MAX_PENDING + 1 descriptors briefly coexist; their small
        // metadata allocation is separate from the shared payload byte cap.
        if start > 0 && self.pending.len() + uncovered.len() > TCP_REASSEMBLY_MAX_PENDING {
            return false;
        }
        let mut remaining = byte_budget.saturating_sub(self.allocated_bytes());
        for (from, to) in uncovered {
            let len = to - from;
            if len > remaining {
                return false;
            }
            let mut bytes = Vec::new();
            if bytes.try_reserve_exact(len).is_err() || bytes.capacity() > remaining {
                return false;
            }
            bytes.extend_from_slice(&payload[from..to]);
            remaining -= bytes.capacity();
            self.pending.push(PendingTcpSegment {
                sequence: sequence.wrapping_add(from as u32),
                payload: bytes,
                captured_at,
            });
        }
        self.pending
            .sort_unstable_by_key(|segment| segment.sequence.wrapping_sub(self.next_sequence));
        true
    }

    /// Publish only contiguous bytes or verified retransmissions. Future bytes
    /// wait for every intervening byte, within a bounded first-epoch queue.
    /// Emitted DNS frames are not retained: an overlap extending from that
    /// discarded prefix cannot be verified and must not introduce new bytes.
    fn accept(
        &mut self,
        mut sequence: u32,
        mut payload: &[u8],
        captured_at: SystemTime,
        byte_budget: usize,
        mut emit: impl FnMut(&[u8], SystemTime),
    ) -> bool {
        if self.state != TcpStreamState::Reading || payload.is_empty() {
            return true;
        }
        let delta = sequence.wrapping_sub(self.next_sequence) as i32;
        if delta == i32::MIN {
            // Exactly half the sequence space has no unambiguous ordering.
            self.block();
            return false;
        }
        if delta < 0 {
            let overlap = self.next_sequence.wrapping_sub(sequence) as usize;
            let already_seen = overlap.min(payload.len());
            let retained_start = overlap.saturating_sub(self.buffer.len());
            if already_seen > retained_start {
                let buffer_start = self.buffer.len().saturating_sub(overlap);
                let retained_len = already_seen - retained_start;
                if payload[retained_start..already_seen]
                    != self.buffer[buffer_start..buffer_start + retained_len]
                {
                    self.block();
                    return false;
                }
            }
            if overlap >= payload.len() {
                // A wholly old retransmission introduces no evidence or state.
                return true;
            }
            if overlap > self.buffer.len() {
                self.block();
                return false;
            }
            payload = &payload[overlap..];
            sequence = self.next_sequence;
        }

        if sequence == self.next_sequence && self.pending.is_empty() {
            // Ordered traffic retains the allocation-free segment fast path.
            return self.accept_contiguous(payload, captured_at, byte_budget, &mut emit);
        }
        if !self.queue_segment(sequence, payload, captured_at, byte_budget) {
            self.block();
            return false;
        }
        while self
            .pending
            .first()
            .is_some_and(|segment| segment.sequence == self.next_sequence)
        {
            let segment = self.pending.remove(0);
            // The popped range still owns its allocation while being copied.
            // Charge it until it is dropped, including protocol-buffer growth.
            let remaining = byte_budget
                .saturating_sub(self.pending_bytes())
                .saturating_sub(segment.payload.capacity());
            if !self.accept_contiguous(&segment.payload, segment.captured_at, remaining, &mut emit)
            {
                self.block();
                return false;
            }
            if self.state != TcpStreamState::Reading {
                self.pending = Vec::new();
                break;
            }
        }
        true
    }

    fn accept_contiguous(
        &mut self,
        mut payload: &[u8],
        captured_at: SystemTime,
        byte_budget: usize,
        emit: &mut impl FnMut(&[u8], SystemTime),
    ) -> bool {
        let byte_budget = byte_budget
            .saturating_sub(self.unpaired_request_bytes())
            .saturating_sub(
                self.connect
                    .as_ref()
                    .map_or(0, |connect| connect.response.capacity()),
            );
        while !payload.is_empty() {
            if matches!(self.kind, TcpStreamKind::Tls)
                && self.contiguous_bytes == 0
                && self.buffer.is_empty()
                && self.connect.is_none()
                && payload[0] == b'C'
            {
                // HTTP upgrades need the first observed active-open epoch.
                // Recovered/reused tuples keep their existing TLS-only policy.
                if !self.reorder_allowed || self.syn_acknowledgement.is_some() {
                    self.block();
                    return false;
                }
                self.connect = Some(HttpConnectPrelude::default());
            }
            if self
                .connect
                .as_ref()
                .is_some_and(|connect| connect.request_end.is_none())
            {
                let Some((take, complete)) =
                    append_connect_header(&mut self.buffer, payload, byte_budget)
                else {
                    self.block();
                    return false;
                };
                if !b"CONNECT ".starts_with(&self.buffer[..self.buffer.len().min(8)])
                    || (complete && !valid_connect_header(&self.buffer, false))
                {
                    self.block();
                    return false;
                }
                self.next_sequence = self.next_sequence.wrapping_add(take as u32);
                self.contiguous_bytes = self.contiguous_bytes.saturating_add(take as u32);
                payload = &payload[take..];
                if !complete {
                    return true;
                }
                self.connect.as_mut().unwrap().request_end = Some(self.next_sequence);
                // Drop authority and authentication headers immediately. As
                // with consumed DNS frames, a later overlap cannot introduce
                // new bytes from an unverifiable discarded request prefix.
                self.buffer = Vec::new();
                self.frame_captured_at = None;
                continue;
            }
            if self.buffer.is_empty() {
                // Each DNS frame gets its own first-byte capture time, even
                // when the previous frame ended inside this TCP segment.
                self.frame_captured_at = Some(captured_at);
            }
            let frame_start = match self.kind {
                TcpStreamKind::Dns => 0,
                TcpStreamKind::Tls => self.tls.record_offset,
            };
            let header_end = frame_start + self.kind.header_len();
            let goal = if self.buffer.len() < header_end {
                header_end
            } else {
                let Some(len) = self.kind.frame_len(&self.buffer[frame_start..]) else {
                    self.block();
                    return false;
                };
                frame_start + len
            };
            if matches!(self.kind, TcpStreamKind::Tls)
                && (goal > TLS_CLIENT_HELLO_MAX_WIRE_BYTES
                    || self.tls.records >= TLS_CLIENT_HELLO_MAX_RECORDS)
            {
                self.block();
                return false;
            }
            let take = payload.len().min(goal - self.buffer.len());
            let desired = self.buffer.len() + take;
            if desired > self.buffer.capacity() {
                // Geometric growth bounds copying under one-byte segments.
                // Both the protocol's current frame limit and the remaining
                // global allocation budget include reserved Vec capacity.
                let capacity = desired
                    .max(self.buffer.capacity().saturating_mul(2).min(goal))
                    .min(byte_budget);
                if desired > byte_budget
                    || self
                        .buffer
                        .try_reserve_exact(capacity - self.buffer.len())
                        .is_err()
                    || self.buffer.capacity() > byte_budget
                {
                    self.block();
                    return false;
                }
            }
            self.buffer.extend_from_slice(&payload[..take]);
            self.next_sequence = self.next_sequence.wrapping_add(take as u32);
            // After a full turn of the sequence space every ACK value has
            // occurred. A wrapped counter could incorrectly reject valid data.
            self.contiguous_bytes = self.contiguous_bytes.saturating_add(take as u32);
            payload = &payload[take..];
            if self.buffer.len() < header_end {
                continue;
            }
            let Some(frame_len) = self.kind.frame_len(&self.buffer[frame_start..]) else {
                self.block();
                return false;
            };
            if self.buffer.len() == frame_start + frame_len {
                if matches!(self.kind, TcpStreamKind::Tls) {
                    let Some(complete) = self.tls.accept_record(&self.buffer[frame_start..]) else {
                        self.block();
                        return false;
                    };
                    if !complete {
                        // Keep prior wire records for overlap verification and
                        // one bounded ClientHello, retaining its first timestamp.
                        continue;
                    }
                    self.complete_tls(captured_at, emit);
                    return true;
                }
                emit(&self.buffer, self.frame_captured_at.unwrap_or(captured_at));
                self.buffer.clear();
                self.frame_captured_at = None;
            }
        }
        true
    }
}

#[cfg(feature = "pcap")]
struct TcpReassembly {
    sni_ports: Vec<u16>,
    flows: HashMap<FlowKey, TcpStream>,
    known_flows: HashSet<FlowKey>,
    history_complete: bool,
    // Reordering needs stronger history than the existing midstream fallback:
    // even a previously seen ACK/data packet makes a later SYN a reused tuple.
    // Keep this separate so ordered/no-SYN parsing retains its existing policy.
    reorder_seen: HashSet<FlowKey>,
    reorder_history_complete: bool,
    allocated_bytes: usize,
    max_flows: usize,
    max_history: usize,
    max_bytes: usize,
}

#[cfg(feature = "pcap")]
impl TcpReassembly {
    fn new(sni_ports: Vec<u16>) -> Self {
        Self {
            sni_ports,
            flows: HashMap::new(),
            known_flows: HashSet::new(),
            history_complete: true,
            reorder_seen: HashSet::new(),
            reorder_history_complete: true,
            allocated_bytes: 0,
            max_flows: TCP_REASSEMBLY_MAX_FLOWS,
            max_history: TCP_REASSEMBLY_MAX_HISTORY,
            max_bytes: TCP_REASSEMBLY_MAX_BYTES,
        }
    }

    fn remove(&mut self, flow: &FlowKey) -> Option<TcpStream> {
        let stream = self.flows.remove(flow)?;
        self.allocated_bytes -= stream.allocated_bytes();
        Some(stream)
    }

    fn remember(&mut self, flow: FlowKey) {
        if self.known_flows.contains(&flow) {
            return;
        }
        if self.known_flows.len() < self.max_history {
            self.known_flows.insert(flow);
        } else {
            // Retiring payload buffers must never make a previously anchored
            // connection look unseen. If exact history fills, keep it bounded
            // and disable only unanchored fallback for this capture's lifetime.
            // A newly observed SYN can still establish a usable stream.
            self.history_complete = false;
        }
    }

    fn remember_reordering(&mut self, flow: FlowKey) {
        if self.reorder_seen.contains(&flow) {
            return;
        }
        if self.reorder_seen.len() < self.max_history {
            self.reorder_seen.insert(flow);
        } else {
            // Never forget a previously observed direction and then qualify
            // its later SYN as fresh. Existing first-epoch queues may finish;
            // future epochs keep the established ordered-only behavior.
            self.reorder_history_complete = false;
        }
    }

    fn discard(&mut self, flow: &FlowKey, counters: &CaptureCounters) {
        if let Some(stream) = self.remove(flow) {
            counters
                .rejected_frames
                .fetch_add(stream.unfinished_directions(), Ordering::Relaxed);
        }
    }

    fn finish(&mut self, counters: &CaptureCounters) {
        let unfinished: u64 = self
            .flows
            .values()
            .map(TcpStream::unfinished_directions)
            .sum();
        counters
            .rejected_frames
            .fetch_add(unfinished, Ordering::Relaxed);
        self.flows.clear();
        self.allocated_bytes = 0;
    }

    fn expire(&mut self, now: Instant, counters: &CaptureCounters) {
        let mut freed = 0;
        self.flows.retain(|_, stream| {
            let retain = now.saturating_duration_since(stream.last_seen) < TCP_REASSEMBLY_IDLE_TTL;
            if !retain {
                freed += stream.allocated_bytes();
                counters
                    .rejected_frames
                    .fetch_add(stream.unfinished_directions(), Ordering::Relaxed);
            }
            retain
        });
        self.allocated_bytes -= freed;
    }

    fn handle_packet(
        &mut self,
        packet: TransportPacket<'_>,
        captured_at: SystemTime,
        now: Instant,
        sender: &SyncSender<PcapMsg>,
        stop: &AtomicBool,
        counters: &CaptureCounters,
    ) {
        if !matches!(packet.proto, TransportProto::Tcp) {
            handle_transport_packet(packet, &self.sni_ports, captured_at, sender, stop, counters);
            return;
        }
        self.expire(now, counters);
        if packet.src_port != DNS_PORT
            && packet.dst_port != DNS_PORT
            && !self.sni_ports.contains(&packet.src_port)
            && !self.sni_ports.contains(&packet.dst_port)
        {
            return;
        }
        let flow = FlowKey {
            local_ip: packet.src_ip,
            local_port: packet.src_port,
            remote_ip: packet.dst_ip,
            remote_port: packet.dst_port,
        };
        let reverse = FlowKey {
            local_ip: flow.remote_ip,
            local_port: flow.remote_port,
            remote_ip: flow.local_ip,
            remote_port: flow.local_port,
        };
        let unseen_direction = !self.reorder_seen.contains(&flow);
        let unseen_tuple = unseen_direction && !self.reorder_seen.contains(&reverse);
        self.remember_reordering(flow);
        if packet.tcp_flags & 0x04 != 0 {
            self.remember(flow);
            self.remember(reverse);
            self.discard(&flow, counters);
            self.discard(&reverse, counters);
            return;
        }
        let syn = packet.tcp_flags & 0x02 != 0;
        let fin = packet.tcp_flags & 0x01 != 0;
        let syn_acknowledgement =
            (packet.tcp_flags & 0x10 != 0).then_some(packet.tcp_acknowledgement);
        // RST remains exempt. Every other negotiated segment, including FIN,
        // must pass before it can advance either direction's ACK evidence.
        // A timestamp rejection drops this packet, preserving a good prefix
        // for a subsequent valid retransmission at the same sequence position.
        let invalid_timestamp = self.flows.get(&flow).is_some_and(|stream| {
            (!syn || stream.matches_syn(packet.tcp_sequence, syn_acknowledgement))
                && stream.timestamps.rejects(packet.tcp_timestamp)
        }) || self.flows.get(&reverse).is_some_and(|peer| {
            let same_peer_syn_ack = syn
                && packet.tcp_flags & 0x10 != 0
                && peer.peer_syn_sequence == Some(packet.tcp_sequence)
                && packet
                    .tcp_acknowledgement
                    .wrapping_sub(peer.syn_sequence.wrapping_add(1))
                    <= peer.syn_payload_len;
            (!syn || same_peer_syn_ack) && peer.timestamps.rejects_peer(packet.tcp_timestamp)
        });
        if invalid_timestamp {
            counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // The first observed reply SYN may join a still-tracked first client
        // epoch. A repeated/recovered direction or exhausted history cannot
        // inherit eligibility, even if its sequence happens to match.
        let first_syn_ack = syn
            && packet.tcp_flags & 0x10 != 0
            && unseen_direction
            && self.reorder_history_complete
            && self.flows.get(&reverse).is_some_and(|peer| {
                peer.reorder_allowed
                    && peer.state != TcpStreamState::Blocked
                    && peer.syn_acknowledgement.is_none()
                    && peer.peer_syn_sequence.is_none()
                    && packet
                        .tcp_acknowledgement
                        .wrapping_sub(peer.syn_sequence.wrapping_add(1))
                        <= peer.syn_payload_len
            });
        let allow_reordering = (unseen_tuple && self.reorder_history_complete) || first_syn_ack;
        if syn {
            self.remember(flow);
            self.remember(reverse);
        }
        if syn
            && packet.tcp_flags & 0x10 == 0
            && self
                .flows
                .get(&flow)
                .is_none_or(|stream| !stream.matches_syn(packet.tcp_sequence, None))
        {
            // A new active-open epoch invalidates both directions, including a
            // server response whose new SYN/ACK was not captured. A retransmit
            // of a known SYN must not erase the opposite pending response.
            self.discard(&reverse, counters);
        }
        let mut handshake_request_range = None;
        let mut handshake_dns = None;
        let mut handshake_peer_timestamp = None;
        if syn && packet.tcp_flags & 0x10 != 0 {
            let incompatible = self.flows.get(&reverse).is_some_and(|peer| {
                packet
                    .tcp_acknowledgement
                    .wrapping_sub(peer.syn_sequence.wrapping_add(1))
                    > peer.syn_payload_len
                    || peer
                        .peer_syn_sequence
                        .is_some_and(|previous| previous != packet.tcp_sequence)
                    || ((matches!(peer.kind, TcpStreamKind::Tls)
                        || (!allow_reordering && peer.peer_syn_sequence.is_none()))
                        && peer.observed_peer_acks.is_some_and(|observed| {
                            let range = peer.peer_ack_range.unwrap_or(TcpAckRange {
                                first: packet.tcp_sequence.wrapping_add(1),
                                contiguous: packet.payload.len() as u32,
                            });
                            !range.contains_range(observed)
                        }))
            });
            if !incompatible {
                handshake_peer_timestamp = self.flows.get(&reverse).map(|peer| peer.timestamps.syn);
            }
            let invalid_timestamp_offer = self
                .flows
                .get(&reverse)
                .is_some_and(|peer| peer.timestamps.rejects_offer(packet.tcp_timestamp));
            if incompatible || invalid_timestamp_offer {
                // A changed SYN/ACK epoch can reveal a missed replacement SYN.
                // Its ACK may cover SYN data (Fast Open), not just the SYN bit.
                // A completed but unconfirmed request no longer has a frame
                // buffer for discard() to count. Account for its rejected
                // evidence once, just as for a still-buffered request.
                if self.flows.get(&reverse).is_some_and(|peer| {
                    matches!(peer.kind, TcpStreamKind::Dns)
                        && peer.state == TcpStreamState::Reading
                        && peer.peer_syn_sequence.is_none()
                        && peer.observed_peer_acks.is_some()
                        && !peer.has_incomplete_bytes()
                }) {
                    counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
                }
                self.discard(&reverse, counters);
            } else if let Some(peer) = self.flows.get_mut(&reverse) {
                if peer.peer_syn_sequence.is_none() && peer.syn_acknowledgement.is_none() {
                    handshake_dns = Some(std::mem::take(&mut peer.dns));
                }
                peer.peer_syn_sequence = Some(packet.tcp_sequence);
                peer.timestamps.confirm_peer(packet.tcp_timestamp);
                if matches!(peer.kind, TcpStreamKind::Tls) {
                    let first = packet.tcp_sequence.wrapping_add(1);
                    peer.peer_ack_range.get_or_insert(TcpAckRange {
                        first,
                        contiguous: 0,
                    });
                    peer.peer_data_limit.get_or_insert(u32::MAX);
                    peer.observe_peer_segment(first, packet.payload.len() as u32, fin);
                }
                if peer.syn_acknowledgement.is_none() {
                    handshake_request_range = Some(peer.ack_range());
                }
            }
        }
        let connect_reply = self
            .flows
            .get(&reverse)
            .is_some_and(|peer| peer.connect.is_some());
        let kind = if packet.src_port == DNS_PORT || packet.dst_port == DNS_PORT {
            TcpStreamKind::Dns
        } else if self.sni_ports.contains(&packet.dst_port) && !connect_reply {
            TcpStreamKind::Tls
        } else {
            // Direct TLS response payload remains opaque. A CONNECT tunnel
            // additionally needs a bounded, contiguous successful HTTP reply
            // anchored to this server SYN/ACK and the complete client request.
            if let Some(mut peer) = self.remove(&reverse) {
                let reading = matches!(
                    peer.state,
                    TcpStreamState::Reading | TcpStreamState::AwaitingConnectResponse
                );
                if !syn && matches!(peer.kind, TcpStreamKind::Tls) && reading {
                    let pending_connect = peer
                        .connect
                        .as_ref()
                        .is_some_and(|connect| !connect.established);
                    let valid = packet.tcp_flags & 0x10 != 0
                        && peer.ack_range().contains(packet.tcp_acknowledgement)
                        && captured_at
                            .duration_since(peer.last_captured_at)
                            .is_ok_and(|age| age < TCP_REASSEMBLY_IDLE_TTL);
                    if pending_connect
                        && (!packet.payload.is_empty() || fin)
                        && (!valid
                            || !peer.accept_connect_response(
                                packet,
                                self.max_bytes.saturating_sub(self.allocated_bytes),
                            ))
                    {
                        peer.block();
                        counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
                    } else if valid {
                        peer.observe_peer_segment(
                            packet.tcp_sequence,
                            packet.payload.len() as u32,
                            fin,
                        );
                        if pending_connect && !packet.payload.is_empty() {
                            peer.last_seen = now;
                            peer.last_captured_at = captured_at;
                        }
                        if peer.state == TcpStreamState::AwaitingConnectResponse
                            && peer
                                .connect
                                .as_ref()
                                .is_some_and(|connect| connect.established)
                        {
                            peer.complete_tls(captured_at, &mut |payload, first_byte| {
                                handle_transport_packet(
                                    TransportPacket {
                                        src_ip: reverse.local_ip,
                                        src_port: reverse.local_port,
                                        dst_ip: reverse.remote_ip,
                                        dst_port: reverse.remote_port,
                                        payload,
                                        ..packet
                                    },
                                    &self.sni_ports,
                                    first_byte,
                                    sender,
                                    stop,
                                    counters,
                                );
                            });
                        }
                    }
                }
                self.allocated_bytes += peer.allocated_bytes();
                self.flows.insert(reverse, peer);
            } else if !packet.payload.is_empty()
                && b"HTTP/1.".starts_with(&packet.payload[..packet.payload.len().min(7)])
            {
                // A visible HTTP prelude cannot become unanchored direct TLS
                // simply because its corresponding handshake was not captured.
                self.remember(flow);
                self.remember(reverse);
                counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
            }
            return;
        };
        let mut stream = self.remove(&flow);
        if syn
            && stream
                .as_ref()
                .is_none_or(|stream| !stream.matches_syn(packet.tcp_sequence, syn_acknowledgement))
        {
            if let Some(previous) = &stream {
                counters
                    .rejected_frames
                    .fetch_add(previous.unfinished_directions(), Ordering::Relaxed);
            }
            // A reused server ISN is still a new epoch when its SYN/ACK
            // acknowledges a different client SYN. Keeping only the server
            // sequence would join old response bytes after a missed new SYN.
            if self.flows.len() >= self.max_flows {
                if let Some(oldest) = self
                    .flows
                    .iter()
                    .min_by_key(|(_, stream)| stream.last_seen)
                    .map(|(flow, _)| *flow)
                {
                    self.discard(&oldest, counters);
                }
            }
            let mut replacement = TcpStream::new(
                kind,
                packet.tcp_sequence,
                syn_acknowledgement,
                packet.payload.len() as u32,
                packet.tcp_timestamp,
                captured_at,
                now,
            );
            // Queueing never broadens the accepted byte order of a known
            // replacement epoch. This includes nonconsecutive ISN reuse and
            // streams whose old payload state was evicted, expired or retired.
            replacement.reorder_allowed = allow_reordering;
            // A replacement DNS SYN/ACK anchors the client's sequence even
            // when its SYN was missed. Only contiguous observed request bytes
            // can justify a response ACK beyond that point.
            if !allow_reordering
                && packet.src_port == DNS_PORT
                && handshake_request_range.is_none()
                && let Some(first) = syn_acknowledgement
            {
                replacement.peer_ack_range = Some(TcpAckRange {
                    first,
                    contiguous: 0,
                });
                replacement.peer_data_limit = Some(u32::MAX);
                replacement.unpaired_dns_request = Some(DnsRequestFramer::new(first));
            }
            stream = Some(replacement);
        }
        let Some(mut stream) = stream else {
            if !syn
                && packet.dst_port == DNS_PORT
                && let Some(mut server) = self.remove(&reverse)
            {
                let unfinished_request = server.observe_unpaired_dns_request(
                    packet,
                    captured_at,
                    self.max_bytes.saturating_sub(self.allocated_bytes),
                );
                counters
                    .rejected_frames
                    .fetch_add(u64::from(unfinished_request), Ordering::Relaxed);
                self.allocated_bytes += server.allocated_bytes();
                self.flows.insert(reverse, server);
            }
            // Complete-packet fallback is only for genuinely unseen tuples.
            // Missing payload state may instead mean a known stream was closed,
            // rejected, completed, expired, evicted or invalidated by its peer.
            if self.history_complete && !self.known_flows.contains(&flow) {
                if matches!(kind, TcpStreamKind::Tls)
                    && !packet.payload.is_empty()
                    && (b"CONNECT ".starts_with(&packet.payload[..packet.payload.len().min(8)])
                        || (self.sni_ports.contains(&packet.src_port)
                            && b"HTTP/1."
                                .starts_with(&packet.payload[..packet.payload.len().min(7)])))
                {
                    self.remember(flow);
                    self.remember(reverse);
                    counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                handle_transport_packet(
                    packet,
                    &self.sni_ports,
                    captured_at,
                    sender,
                    stop,
                    counters,
                );
            } else if !packet.payload.is_empty() {
                counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
            }
            if fin {
                self.remember(flow);
            }
            return;
        };
        stream.last_seen = now;
        if let Some(timestamp) = handshake_peer_timestamp {
            stream.timestamps.confirm_peer(timestamp);
        }
        if !syn || !packet.payload.is_empty() {
            stream.timestamps.observe_unconfirmed(packet.tcp_timestamp);
        }
        if handshake_request_range.is_some() {
            stream.peer_ack_range = handshake_request_range;
        }
        if let Some(queries) = handshake_dns {
            stream.dns = queries;
        }
        // On a replacement DNS connection, a contiguous server sequence
        // alone can belong to more than one generation. Require response ACKs
        // to agree with the handshake and observed contiguous request bytes,
        // including when only the server's SYN/ACK was captured.
        let tls_payload = matches!(stream.kind, TcpStreamKind::Tls)
            && stream.state == TcpStreamState::Reading
            && !syn
            && !packet.payload.is_empty();
        // Without a captured replacement SYN/ACK, a changing ACK could join
        // contiguous ClientHello pieces from different uses of the same tuple.
        // A paired handshake and observed peer bytes can corroborate ACK changes.
        let invalid_tls_ack = tls_payload
            && (packet.tcp_flags & 0x10 == 0
                || (!stream.reorder_allowed
                    && stream.peer_ack_range.is_none()
                    && stream
                        .observed_peer_acks
                        .is_some_and(|observed| !observed.contains(packet.tcp_acknowledgement)))
                || !stream.record_peer_ack(packet.tcp_acknowledgement));
        // A delayed request from an earlier use of this tuple can occupy
        // exactly the next client sequence position. Letting it advance the
        // response ACK bound would also admit a stale response tail. Verify
        // request bytes and FIN against the other direction before accepting
        // them. A late SYN/ACK checks the accumulated pre-handshake ACK span.
        let invalid_dns_request_ack = packet.dst_port == DNS_PORT
            && packet.src_port != DNS_PORT
            && stream.syn_acknowledgement.is_none()
            && stream.state == TcpStreamState::Reading
            && !syn
            && (fin || !packet.payload.is_empty())
            && match stream.peer_syn_sequence {
                None => {
                    packet.tcp_flags & 0x10 == 0
                        || !stream.record_peer_ack(packet.tcp_acknowledgement)
                }
                Some(server_isn) => self.flows.get(&reverse).is_none_or(|server| {
                    server.syn_sequence != server_isn
                        || (!server.reorder_allowed
                            && (packet.tcp_flags & 0x10 == 0
                                || !server.ack_range().contains(packet.tcp_acknowledgement)
                                || !captured_at
                                    .duration_since(server.last_captured_at)
                                    .is_ok_and(|age| age < TCP_REASSEMBLY_IDLE_TTL)))
                }),
            };
        let unverified_ack = invalid_tls_ack
            || invalid_dns_request_ack
            || (!syn
                && !packet.payload.is_empty()
                && (!stream.reorder_allowed || tls_payload)
                && stream.state == TcpStreamState::Reading
                && stream.peer_ack_range.is_some_and(|range| {
                    packet.tcp_flags & 0x10 == 0 || !range.contains(packet.tcp_acknowledgement)
                }));
        // FIN occupies the sequence number immediately after this segment's
        // payload. Check that boundary before accept() drains queued ranges:
        // a tail at or beyond FIN cannot complete this direction's frame.
        let fin_sequence = packet
            .tcp_sequence
            .wrapping_add(u32::from(syn))
            .wrapping_add(packet.payload.len() as u32);
        let invalid_fin = fin
            && stream.pending.iter().any(|segment| {
                let before_fin = fin_sequence.wrapping_sub(segment.sequence);
                before_fin > i32::MAX as u32 || before_fin < segment.payload.len() as u32
            });
        let pending_request = stream.has_incomplete_request();
        let accepted = if unverified_ack || invalid_fin {
            stream.block();
            false
        } else if captured_at
            .duration_since(stream.last_captured_at)
            .is_ok_and(|age| age < TCP_REASSEMBLY_IDLE_TTL)
        {
            stream.last_captured_at = captured_at;
            // Even with verified TCP progress, old and new sequence and ACK
            // ranges can overlap. Cross-check the echoed transaction against
            // fully reassembled questions on ordered replacement connections.
            // First-epoch queues can deliver opposite directions out of order.
            let check_dns = !stream.reorder_allowed
                && matches!(stream.kind, TcpStreamKind::Dns)
                && packet.src_port != packet.dst_port;
            let response = packet.src_port == DNS_PORT;
            let mut local_dns = std::mem::take(&mut stream.dns);
            let transactions = if check_dns && !response && stream.peer_syn_sequence.is_some() {
                self.flows.get_mut(&reverse).map(|server| &mut server.dns)
            } else {
                None
            }
            .unwrap_or(&mut local_dns);
            let accepted = stream.accept(
                packet.tcp_sequence.wrapping_add(u32::from(syn)),
                packet.payload,
                captured_at,
                self.max_bytes.saturating_sub(self.allocated_bytes),
                |payload, frame_captured_at| {
                    if check_dns && !transactions.observe(&payload[2..], response) {
                        counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    handle_transport_packet(
                        TransportPacket { payload, ..packet },
                        &self.sni_ports,
                        frame_captured_at,
                        sender,
                        stop,
                        counters,
                    );
                },
            );
            stream.dns = local_dns;
            accepted
        } else {
            // Offline replay must not compress a capture-time idle interval
            // into an apparently contiguous connection. Backwards capture
            // clocks likewise cannot establish a trustworthy stream epoch.
            stream.block();
            false
        };
        if !accepted || (fin && stream.has_incomplete_bytes()) {
            counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
        }
        if (pending_request && stream.unpaired_dns_request.is_none())
            || (fin && stream.has_incomplete_request())
        {
            // Blocking or retiring the response can also release an
            // unfinished request in the other direction.
            counters.rejected_frames.fetch_add(1, Ordering::Relaxed);
        }
        // The server can outlive the request buffer (half-close, expiry or
        // pressure eviction). Its evidence must survive those retirements.
        if accepted
            && stream.state == TcpStreamState::Reading
            && stream.syn_acknowledgement.is_none()
            && let Some(server_isn) = stream.peer_syn_sequence
            && let Some(server) = self.flows.get_mut(&reverse)
            && server.syn_sequence == server_isn
            && server.peer_ack_range.is_some()
        {
            let mut range = stream.ack_range();
            if fin && fin_sequence == stream.next_sequence {
                range.contiguous = range.contiguous.saturating_add(1);
            }
            server.peer_ack_range = Some(range);
        }
        if !fin {
            self.allocated_bytes += stream.allocated_bytes();
            self.flows.insert(flow, stream);
        }
    }
}

#[cfg(feature = "pcap")]
fn handle_transport_packet(
    packet: TransportPacket<'_>,
    sni_ports: &[u16],
    captured_at: SystemTime,
    sender: &SyncSender<PcapMsg>,
    stop: &AtomicBool,
    counters: &CaptureCounters,
) {
    let tcp = matches!(packet.proto, TransportProto::Tcp);
    // The response bit alone does not establish the sender's role. Request
    // traffic still passes through TCP reassembly to bound response ACKs.
    if packet.src_port == DNS_PORT {
        for response in parse_dns_responses(packet.payload, tcp) {
            for (ip, ttl_seconds) in response.answers {
                send_mapping(
                    PcapMsg::DnsMapping {
                        ip,
                        hostname: response.hostname.clone(),
                        captured_at,
                        ttl_seconds,
                        offline: counters.offline,
                    },
                    sender,
                    stop,
                    counters,
                );
            }
        }
    }
    if tcp
        && packet.src_port != DNS_PORT
        && packet.dst_port != DNS_PORT
        && sni_ports.contains(&packet.dst_port)
    {
        if let Some(hostname) = parse_tls_sni(packet.payload) {
            send_mapping(
                PcapMsg::SniMapping {
                    flow: FlowKey {
                        local_ip: packet.src_ip,
                        local_port: packet.src_port,
                        remote_ip: packet.dst_ip,
                        remote_port: packet.dst_port,
                    },
                    hostname,
                    captured_at,
                    offline: counters.offline,
                },
                sender,
                stop,
                counters,
            );
        }
    }
}

#[cfg(feature = "pcap")]
fn parse_transport_packet(data: &[u8], link_type: CaptureLinkType) -> Option<TransportPacket<'_>> {
    let (mut offset, mut ethertype) = link_type.network_header(data)?;

    // Skip up to two stacked VLAN tags: 802.1Q (0x8100), 802.1ad QinQ outer
    // (0x88A8), and the common 0x9100 variant. Deeper stacking is rejected.
    for _ in 0..2 {
        match ethertype {
            0x8100 | 0x88A8 | 0x9100 => {
                if data.len() < offset + 4 {
                    return None;
                }
                ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                offset += 4;
            }
            _ => break,
        }
    }
    if matches!(ethertype, 0x8100 | 0x88A8 | 0x9100) {
        return None;
    }

    match ethertype {
        0x0800 => parse_ipv4_packet(data, offset),
        0x86DD => parse_ipv6_packet(data, offset),
        _ => None,
    }
}

#[cfg(feature = "pcap")]
fn parse_ipv4_packet(data: &[u8], offset: usize) -> Option<TransportPacket<'_>> {
    if data.len() < offset + 20 || data[offset] >> 4 != 4 {
        return None;
    }
    let ihl = (data[offset] & 0x0f) as usize * 4;
    if ihl < 20 || data.len() < offset + ihl {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([data[offset + 2], data[offset + 3]]));
    if total < ihl || data.len() < offset + total {
        return None;
    }
    let fragment = u16::from_be_bytes([data[offset + 6], data[offset + 7]]);
    if fragment & 0x3fff != 0 {
        // Neither partial first fragments nor non-first fragments can establish
        // a complete DNS/TLS message without reassembly.
        return None;
    }
    let data = &data[..offset + total];
    let proto = data[offset + 9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(
        data[offset + 12],
        data[offset + 13],
        data[offset + 14],
        data[offset + 15],
    ));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        data[offset + 16],
        data[offset + 17],
        data[offset + 18],
        data[offset + 19],
    ));
    let l4_offset = offset + ihl;
    match proto {
        6 => parse_tcp_segment(data, l4_offset, src_ip, dst_ip),
        17 => parse_udp_datagram(data, l4_offset, src_ip, dst_ip),
        _ => None,
    }
}

#[cfg(feature = "pcap")]
fn parse_ipv6_packet(data: &[u8], offset: usize) -> Option<TransportPacket<'_>> {
    if data.len() < offset + 40 || data[offset] >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([data[offset + 4], data[offset + 5]]));
    if payload_len == 0 || data.len() < offset + 40 + payload_len {
        // IPv6 jumbograms require additional parsing and are unsupported.
        return None;
    }
    let data = &data[..offset + 40 + payload_len];
    let mut next_header = data[offset + 6];
    let src_bytes: [u8; 16] = data[offset + 8..offset + 24].try_into().ok()?;
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst_bytes: [u8; 16] = data[offset + 24..offset + 40].try_into().ok()?;
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    let mut current_offset = offset + 40;

    // Loop to skip extension headers
    // We limit the number of extensions to avoid infinite loops or DoS
    for _ in 0..10 {
        match next_header {
            6 => return parse_tcp_segment(data, current_offset, src_ip, dst_ip),
            17 => return parse_udp_datagram(data, current_offset, src_ip, dst_ip),
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if data.len() < current_offset + 2 {
                    return None;
                }
                next_header = data[current_offset];
                // Length is in 8-octet units, not including the first 8 octets
                let hdr_ext_len = data[current_offset + 1];
                let len_bytes = (hdr_ext_len as usize + 1) * 8;
                current_offset += len_bytes;
                if current_offset > data.len() {
                    return None;
                }
            }
            // Fragment Header (44)
            44 => {
                if data.len() < current_offset + 8 {
                    return None;
                }
                next_header = data[current_offset];

                // Check Fragment Offset to ensure this is the first fragment
                // Offset is in the high 13 bits of the 16-bit field at offset + 2
                let field =
                    u16::from_be_bytes([data[current_offset + 2], data[current_offset + 3]]);
                let frag_offset = field >> 3;

                if frag_offset != 0 || field & 1 != 0 {
                    // Only an atomic fragment (offset=0, M=0) is complete.
                    return None;
                }

                // Fragment header is fixed 8 bytes
                current_offset += 8;
            }
            // Authentication Header (51)
            51 => {
                if data.len() < current_offset + 2 {
                    return None;
                }
                next_header = data[current_offset];
                // Payload Len is in 4-byte units, minus 2
                let payload_len = data[current_offset + 1];
                let len_bytes = (payload_len as usize + 2) * 4;
                // AH has 12 bytes of fixed fields, and RFC 4302 requires its
                // complete IPv6 length (including ICV padding) to align to 8.
                if len_bytes < 12 || !len_bytes.is_multiple_of(8) {
                    return None;
                }
                current_offset += len_bytes;
                if current_offset > data.len() {
                    return None;
                }
            }
            // Unknown or unhandled extension (e.g. ESP=50, NoNext=59)
            _ => return None,
        }
    }

    None
}

#[cfg(feature = "pcap")]
fn parse_udp_datagram(
    data: &[u8],
    offset: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<TransportPacket<'_>> {
    if data.len() < offset + 8 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([data[offset + 4], data[offset + 5]]));
    if length < 8 || data.len() < offset + length {
        return None;
    }
    let src_port = u16::from_be_bytes([data[offset], data[offset + 1]]);
    let dst_port = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
    let payload = &data[offset + 8..offset + length];
    Some(TransportPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto: TransportProto::Udp,
        tcp_sequence: 0,
        tcp_acknowledgement: 0,
        tcp_flags: 0,
        tcp_timestamp: None,
        payload,
    })
}

#[cfg(feature = "pcap")]
fn parse_tcp_segment(
    data: &[u8],
    offset: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<TransportPacket<'_>> {
    if data.len() < offset + 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([data[offset], data[offset + 1]]);
    let dst_port = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
    let data_offset = (data[offset + 12] >> 4) as usize * 4;
    if data_offset < 20 || data.len() < offset + data_offset {
        return None;
    }
    let payload = &data[offset + data_offset..];
    Some(TransportPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto: TransportProto::Tcp,
        tcp_sequence: u32::from_be_bytes(data[offset + 4..offset + 8].try_into().ok()?),
        tcp_acknowledgement: u32::from_be_bytes(data[offset + 8..offset + 12].try_into().ok()?),
        tcp_flags: data[offset + 13],
        tcp_timestamp: parse_tcp_timestamp(&data[offset + 20..offset + data_offset])?,
        payload,
    })
}

#[cfg(feature = "pcap")]
fn parse_tcp_timestamp(options: &[u8]) -> Option<Option<u32>> {
    let mut timestamp = None;
    let mut offset = 0;
    // The TCP data offset bounds this walk to at most 40 option bytes. Other
    // well-framed options are opaque; EOL ends parsing even with padded bytes.
    while let Some(&kind) = options.get(offset) {
        match kind {
            0 => break,
            1 => offset += 1,
            _ => {
                let len = usize::from(*options.get(offset + 1)?);
                if len < 2 || len > options.len() - offset {
                    return None;
                }
                if kind == 8 {
                    if len != 10 || timestamp.is_some() {
                        return None;
                    }
                    // TSecr is not an authentication token or an observed-byte
                    // bound. This check uses only this direction's TSval.
                    timestamp = Some(u32::from_be_bytes(
                        options[offset + 2..offset + 6].try_into().ok()?,
                    ));
                }
                offset += len;
            }
        }
    }
    Some(timestamp)
}

#[cfg(feature = "pcap")]
fn parse_dns_responses(mut payload: &[u8], tcp: bool) -> impl Iterator<Item = DnsResponse> + '_ {
    std::iter::from_fn(move || {
        while !payload.is_empty() {
            let data = if tcp {
                if payload.len() < 2 {
                    payload = &[];
                    return None;
                }
                let len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
                if payload.len() < 2 + len {
                    // Keep earlier complete responses, but never search for a
                    // new frame inside an incomplete message. TCP stream
                    // reassembly, when anchored by SYN, happens before this
                    // complete-message parser is called.
                    payload = &[];
                    return None;
                }
                let data = &payload[2..2 + len];
                payload = &payload[2 + len..];
                data
            } else {
                let data = payload;
                payload = &[];
                data
            };
            // A TCP segment can contain several length-prefixed messages.
            // Skip a complete invalid/non-response message without losing the
            // independently framed responses that follow it.
            if let Some(response) = parse_dns_response(data) {
                return Some(response);
            }
        }
        None
    })
}

#[cfg(feature = "pcap")]
struct DnsResponse {
    hostname: String,
    answers: Vec<(IpAddr, u32)>,
}

#[cfg(feature = "pcap")]
fn parse_dns_response(packet: &[u8]) -> Option<DnsResponse> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 || flags & 0x7a0f != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    if qdcount != 1 || ancount == 0 {
        return None;
    }

    let mut offset = 12;
    let hostname = parse_dns_name(packet, &mut offset, 0)?.to_ascii_lowercase();
    if offset + 4 > packet.len() {
        return None;
    }
    let question_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    if !valid_hostname(&hostname)
        || !matches!(question_type, 1 | 28 | 255)
        || u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) != 1
    {
        return None;
    }
    offset += 4;

    // Validate the complete message before publishing any answer. Authority
    // and additional records cannot supply answer evidence, but malformed
    // framing or an EDNS error after a plausible answer invalidates the message.
    // Only answer-section owners participate in the question's CNAME chain.
    let mut addresses: HashMap<String, Vec<(u16, IpAddr, u32)>> = HashMap::new();
    let mut aliases: HashMap<String, (String, u32)> = HashMap::new();
    let mut opt_seen = false;
    for (section, count) in [ancount, nscount, arcount].into_iter().enumerate() {
        for _ in 0..count {
            let owner_start = offset;
            let owner = parse_dns_name(packet, &mut offset, 0)?.to_ascii_lowercase();
            let owner_end = offset;
            if offset + 10 > packet.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            let class = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
            let ttl = u32::from_be_bytes(packet[offset + 4..offset + 8].try_into().ok()?);
            let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
            offset += 10;
            let record_end = offset + rdlen;
            if record_end > packet.len() {
                return None;
            }
            if rtype == 41 {
                // RFC 6891: one root-owned OPT in the additional section.
                // Its CLASS is a payload size, not an RR class; its TTL carries
                // the upper response-code bits and version, not an expiry.
                // Low header RCODE=0 alone does not establish success (BADVERS
                // is 16). VERSION advertises the responder's capabilities, not
                // the encoding level of this response, so it is not an error.
                if section != 2
                    || opt_seen
                    || !owner.is_empty()
                    || owner_end != owner_start + 1
                    || ttl >> 24 != 0
                {
                    return None;
                }
                opt_seen = true;
                let mut options = &packet[offset..record_end];
                while !options.is_empty() {
                    let header = options.get(..4)?;
                    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
                    // Unknown options are opaque, with their declared extent
                    // checked. Flags (including DO) never become address TTLs.
                    options = options.get(4 + len..)?;
                }
            } else if section == 0 && class == 1 {
                match rtype {
                    1 => {
                        if rdlen != 4 || !valid_hostname(&owner) {
                            return None;
                        }
                        let ip = Ipv4Addr::new(
                            packet[offset],
                            packet[offset + 1],
                            packet[offset + 2],
                            packet[offset + 3],
                        );
                        addresses
                            .entry(owner)
                            .or_default()
                            .push((rtype, IpAddr::V4(ip), ttl));
                    }
                    28 => {
                        if rdlen != 16 || !valid_hostname(&owner) {
                            return None;
                        }
                        let mut bytes = [0u8; 16];
                        bytes.copy_from_slice(&packet[offset..record_end]);
                        addresses.entry(owner).or_default().push((
                            rtype,
                            IpAddr::V6(Ipv6Addr::from(bytes)),
                            ttl,
                        ));
                    }
                    5 => {
                        let mut name_end = offset;
                        let target = parse_dns_name(packet, &mut name_end, 0)?.to_ascii_lowercase();
                        if name_end != record_end
                            || !valid_hostname(&owner)
                            || !valid_hostname(&target)
                        {
                            return None;
                        }
                        match aliases.get_mut(&owner) {
                            Some((previous, previous_ttl)) => {
                                if *previous != target {
                                    // Conflicting names cannot prove an alias.
                                    return None;
                                }
                                *previous_ttl = (*previous_ttl).min(ttl);
                            }
                            None => {
                                aliases.insert(owner, (target, ttl));
                            }
                        }
                    }
                    _ => {}
                }
            }
            offset = record_end;
        }
    }
    if offset != packet.len() {
        // DNS padding belongs in an EDNS option. Undeclared trailing bytes do
        // not form another response, including inside a TCP length frame.
        return None;
    }

    let mut canonical = hostname.as_str();
    let mut chain_ttl = u32::MAX;
    let mut visited = std::collections::HashSet::new();
    while let Some((target, ttl)) = aliases.get(canonical) {
        if !visited.insert(canonical) || addresses.contains_key(canonical) {
            // CNAME cycles and an alias carrying its own address records are
            // contradictory evidence, even if one of the addresses looks useful.
            return None;
        }
        chain_ttl = chain_ttl.min(*ttl);
        canonical = target;
    }

    let mut answers = BTreeMap::new();
    for &(rtype, ip, ttl) in addresses.get(canonical)? {
        if rtype == question_type || question_type == 255 {
            let ttl = ttl.min(chain_ttl);
            // An alias-to-address association expires when any link does.
            // Duplicate addresses must not refresh the shorter observed TTL.
            answers
                .entry(ip)
                .and_modify(|previous: &mut u32| *previous = (*previous).min(ttl))
                .or_insert(ttl);
        }
    }
    if answers.is_empty() {
        None
    } else {
        Some(DnsResponse {
            hostname,
            answers: answers.into_iter().collect(),
        })
    }
}

#[cfg(feature = "pcap")]
fn parse_dns_name(packet: &[u8], offset: &mut usize, depth: usize) -> Option<String> {
    if depth > MAX_DNS_PTR_DEPTH {
        return None;
    }
    let mut labels = Vec::new();
    let mut name_len = 0;
    let mut pos = *offset;
    let mut jumped = false;

    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos];
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | packet[pos + 1] as usize;
            if !jumped {
                *offset = pos + 2;
                #[allow(unused_assignments)]
                {
                    jumped = true;
                }
            }
            let mut new_offset = ptr;
            let name = parse_dns_name(packet, &mut new_offset, depth + 1)?;
            if !name.is_empty() {
                name_len += name.len() + usize::from(!labels.is_empty());
                if name_len > 253 {
                    return None;
                }
                labels.push(name);
            }
            break;
        }
        if len == 0 {
            if !jumped {
                *offset = pos + 1;
            }
            break;
        }
        if len > 63 {
            return None;
        }
        pos += 1;
        let end = pos + len as usize;
        if end > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..end]).ok()?;
        if label.contains('.') {
            // A literal dot inside one wire label must not become a separator
            // and fabricate a different hostname when the labels are joined.
            return None;
        }
        name_len += label.len() + usize::from(!labels.is_empty());
        if name_len > 253 {
            return None;
        }
        labels.push(label.to_string());
        pos = end;
    }

    Some(labels.join("."))
}

#[cfg(feature = "pcap")]
fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    let mut progress = TlsHandshakeProgress::default();
    loop {
        let start = progress.record_offset;
        let header = payload.get(start..start + 5)?;
        let record_len = TcpStreamKind::Tls.frame_len(header)?;
        let record = payload.get(start..start + record_len)?;
        if !progress.accept_record(record)? {
            continue;
        }
        let len = progress.handshake_len?;
        if progress.records == 1 {
            return parse_tls_client_hello(&record[5..5 + len]);
        }

        // This temporary copy is capped independently of the retained stream
        // buffer. Common single-record hellos keep the allocation-free path.
        let mut handshake = Vec::new();
        handshake.try_reserve_exact(len).ok()?;
        let mut offset = 0;
        while handshake.len() < len {
            let record_len = TcpStreamKind::Tls.frame_len(&payload[offset..])?;
            let content = &payload[offset + 5..offset + record_len];
            let take = content.len().min(len - handshake.len());
            handshake.extend_from_slice(&content[..take]);
            offset += record_len;
        }
        return parse_tls_client_hello(&handshake);
    }
}

#[cfg(feature = "pcap")]
fn parse_tls_client_hello(payload: &[u8]) -> Option<String> {
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let hs_len = ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
    if payload.len() != 4 + hs_len {
        return None;
    }
    let mut pos = 4;
    if payload.len() < pos + 2 + 32 {
        return None;
    }
    if payload[pos] != 3 || !(1..=3).contains(&payload[pos + 1]) {
        return None;
    }
    pos += 2 + 32;

    if payload.len() <= pos {
        return None;
    }
    let session_len = payload[pos] as usize;
    pos += 1;
    if session_len > 32 || payload.len() < pos + session_len {
        return None;
    }
    pos += session_len;

    if payload.len() < pos + 2 {
        return None;
    }
    let cipher_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    if cipher_len < 2 || !cipher_len.is_multiple_of(2) || payload.len() < pos + cipher_len {
        return None;
    }
    pos += cipher_len;

    if payload.len() <= pos {
        return None;
    }
    let comp_len = payload[pos] as usize;
    pos += 1;
    if comp_len == 0 || payload.len() < pos + comp_len {
        return None;
    }
    if !payload[pos..pos + comp_len].contains(&0) {
        return None;
    }
    pos += comp_len;

    if payload.len() < pos + 2 {
        return None;
    }
    let ext_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    if payload.len() != pos + ext_len {
        return None;
    }
    let end = pos + ext_len;
    let mut hostname = None;
    while pos < end {
        if pos + 4 > end {
            return None;
        }
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + len > end {
            return None;
        }
        if ext_type == 0x0000 {
            if hostname.is_some() || len < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
            let name_type = payload[pos + 2];
            let name_len = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
            // Only host_name has a defined ServerName encoding. Require one
            // complete entry, rather than choosing the first of duplicate or
            // conflicting names or guessing the layout of unknown name types.
            if list_len + 2 != len || name_type != 0 || name_len + 3 != list_len {
                return None;
            }
            let name = std::str::from_utf8(&payload[pos + 5..pos + len]).ok()?;
            if !valid_hostname(name) {
                return None;
            }
            hostname = Some(name.to_string());
        }
        pos += len;
    }
    // A good-looking early SNI is not evidence if later extension framing is
    // malformed. Publish only after validating the entire ClientHello body.
    hostname
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    #[cfg(not(feature = "pcap"))]
    use std::time::UNIX_EPOCH;

    // The existing transport fixtures contain Ethernet frames. Cooked-link
    // tests select their framing explicitly when calling the production decoder.
    #[cfg(feature = "pcap")]
    fn parse_transport_packet(data: &[u8]) -> Option<TransportPacket<'_>> {
        super::parse_transport_packet(data, CaptureLinkType::Ethernet)
    }

    fn flow(ip: IpAddr, port: u16, local_port: u16) -> FlowKey {
        FlowKey {
            local_ip: if ip.is_ipv6() {
                "::1".parse().unwrap()
            } else {
                "127.0.0.1".parse().unwrap()
            },
            local_port,
            remote_ip: ip,
            remote_port: port,
        }
    }

    #[test]
    fn sni_ports_parse_normalize_and_bound_configuration() {
        assert_eq!(PcapOptions::default().sni_ports, [443]);
        assert_eq!(
            parse_sni_ports(" 8443,443,8443,65535,1 ").unwrap(),
            [1, 443, 8443, 65535]
        );
        assert_eq!(
            normalize_sni_ports(&[8443, 443, 8443]).unwrap(),
            [443, 8443]
        );
        for value in [
            "",
            " ",
            "443,",
            ",443",
            "443,,8443",
            "0",
            "53",
            "443,53",
            "65536",
            "-1",
            "+443",
            "4 43",
            "https",
            "443-8443",
        ] {
            assert!(parse_sni_ports(value).is_err(), "accepted {value:?}");
        }
        for values in [&[][..], &[0][..], &[53][..], &[443, 0][..]] {
            assert!(normalize_sni_ports(values).is_err());
        }
        let at_limit: Vec<u16> = (1000..1064).collect();
        assert_eq!(normalize_sni_ports(&at_limit).unwrap(), at_limit);
        let text = at_limit
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_sni_ports(&text).unwrap(), at_limit);
        assert!(
            parse_sni_ports(&format!("{text},1064"))
                .unwrap_err()
                .contains("64")
        );
        assert_eq!(parse_sni_ports(&format!("{text},1000")).unwrap(), at_limit);
    }

    #[test]
    fn dns_candidate_visitor_keeps_all_names_and_original_evidence() {
        let now = SystemTime::now();
        let captured = now - Duration::from_secs(10);
        let ip: IpAddr = "192.0.2.14".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.14".parse().unwrap();
        let mut cache = DomainCache::with_max_entries(100);
        for index in 0..12 {
            cache.insert_dns(
                ip,
                format!("{index:02}.test"),
                captured,
                300,
                index % 2 == 0,
            );
        }
        cache.insert_dns(ip, "later.test".into(), now, 300, false);
        let cutoff = now - Duration::from_secs(1);
        let evidence = cache.lookup_dns_observed(mapped, cutoff);
        assert_eq!(evidence.dns_candidates.len(), 8);
        assert_eq!(evidence.dns_candidate_count, 12);
        assert!(evidence.dns_incomplete);
        let mut visited = Vec::new();
        cache.visit_dns_candidates_observed(mapped, cutoff, |name, at, offline, generation| {
            visited.push((name.to_string(), at, offline, generation));
        });
        assert_eq!(visited.len(), 12);
        for (index, (name, at, offline, generation)) in visited.iter().enumerate() {
            assert_eq!(name, &format!("{index:02}.test"));
            assert_eq!(*at, captured);
            assert_eq!(*offline, index % 2 == 0);
            assert_eq!(*generation, index as u64 + 1);
        }
        assert_eq!(cache.dns_generation(), 13);
        let mut boundary_count = 0;
        cache.visit_dns_candidates_observed(ip, captured, |_, _, _, _| boundary_count += 1);
        assert_eq!(boundary_count, 12);
        for (address, cutoff) in [
            (ip, captured - Duration::from_nanos(1)),
            (ip, now + Duration::from_secs(60)),
            ("192.0.2.15".parse().unwrap(), now),
        ] {
            cache.visit_dns_candidates_observed(address, cutoff, |_, _, _, _| {
                panic!("candidate outside the observed address/time interval")
            });
        }
        // Model a retained candidate reaching its TTL before lazy cleanup.
        cache
            .by_ip
            .get_mut(&ip)
            .unwrap()
            .names
            .get_mut("11.test")
            .unwrap()
            .ttl = Duration::from_secs(5);
        let expires = captured + Duration::from_secs(5);
        for (cutoff, expected) in [(expires - Duration::from_nanos(1), 12), (expires, 11)] {
            let mut count = 0;
            cache.visit_dns_candidates_observed(ip, cutoff, |_, _, _, _| count += 1);
            assert_eq!(count, expected);
        }
    }

    #[test]
    fn dns_delivery_generations_preserve_duplicates_and_order_late_evidence() {
        let now = SystemTime::now();
        let captured = now - Duration::from_secs(10);
        let ip: IpAddr = "192.0.2.14".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.14".parse().unwrap();
        let mut cache = DomainCache::with_max_entries(100);
        assert_eq!(cache.dns_generation(), 0);
        cache.insert_sni(flow(ip, 443, 40000), "tls.test".into(), captured, false);
        assert_eq!(cache.dns_generation(), 0);
        cache.insert_dns(ip, "first.test".into(), captured, 300, false);
        assert_eq!(cache.dns_generation(), 1);
        // Case/canonical-address equivalence, replay provenance and a shorter
        // equal-time TTL reconcile the same evidence rather than redeliver it.
        cache.insert_dns(mapped, "FIRST.test".into(), captured, 60, true);
        cache.insert_dns(ip, "first.test".into(), captured, 300, false);
        assert_eq!(cache.dns_generation(), 1);
        let first = &cache.by_ip[&ip].names["first.test"];
        assert_eq!(first.delivery_generation, 1);
        assert_eq!(first.ttl, Duration::from_secs(60));
        assert!(first.offline);

        let older_capture = captured - Duration::from_secs(1);
        cache.insert_dns(ip, "late.test".into(), older_capture, 300, false);
        assert_eq!(cache.dns_generation(), 2);
        assert_eq!(cache.by_ip[&ip].names["late.test"].delivery_generation, 2);
        cache.insert_dns(ip, "first.test".into(), older_capture, 300, false);
        assert_eq!(cache.dns_generation(), 2);

        let newer_capture = captured + Duration::from_secs(1);
        cache.insert_dns(ip, "first.test".into(), newer_capture, 300, false);
        assert_eq!(cache.dns_generation(), 3);
        let mut delivered = Vec::new();
        cache.visit_dns_candidates_observed(ip, now, |name, at, offline, generation| {
            delivered.push((name.to_string(), at, offline, generation));
        });
        assert_eq!(
            delivered,
            [
                ("first.test".to_string(), newer_capture, false, 3),
                ("late.test".to_string(), older_capture, false, 2),
            ]
        );

        let withdrawal = captured + Duration::from_secs(2);
        cache.insert_dns(ip, "first.test".into(), withdrawal, 0, false);
        cache.insert_dns(ip, "first.test".into(), withdrawal, 300, false);
        cache.insert_dns(ip, "expired.test".into(), older_capture, 1, false);
        cache.insert_dns(
            ip,
            "future.test".into(),
            now + Duration::from_secs(60),
            300,
            false,
        );
        assert_eq!(cache.dns_generation(), 3);
        assert!(!cache.by_ip[&ip].names.contains_key("first.test"));
        assert!(!cache.by_ip[&ip].names.contains_key("expired.test"));
        assert!(!cache.by_ip[&ip].names.contains_key("future.test"));
    }

    #[test]
    fn dns_delivery_generations_survive_bounded_cache_eviction() {
        let now = SystemTime::now();
        let captured = now - Duration::from_secs(10);
        let ip: IpAddr = "192.0.2.14".parse().unwrap();
        let mut cache = DomainCache::with_max_entries(1);
        cache.insert_dns(ip, "first.test".into(), captured, 300, false);
        cache.insert_dns(
            "192.0.2.15".parse().unwrap(),
            "other.test".into(),
            captured,
            300,
            false,
        );
        assert_eq!(cache.dns_generation(), 2);
        assert_eq!(cache.dns_entries, 1);
        cache.insert_dns(
            ip,
            "first.test".into(),
            now - Duration::from_secs(1),
            300,
            false,
        );
        assert_eq!(cache.dns_generation(), 3);
        assert_eq!(cache.dns_entries, 1);
        assert_eq!(cache.by_ip[&ip].names["first.test"].delivery_generation, 3);
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn live_mapping_overflow_and_disconnection_are_counted() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let counters = CaptureCounters::default();
        let stop = AtomicBool::new(false);
        let message = || PcapMsg::DnsMapping {
            ip: "127.0.0.1".parse().unwrap(),
            hostname: "overflow.test".to_string(),
            captured_at: SystemTime::now(),
            ttl_seconds: 300,
            offline: false,
        };
        send_mapping(message(), &sender, &stop, &counters);
        send_mapping(message(), &sender, &stop, &counters);
        let health = counters.snapshot();
        assert_eq!(
            (health.mappings, health.delivered, health.mapping_lost),
            (2, 1, 1)
        );
        assert!(health.unhealthy());
        drop(receiver);
        send_mapping(message(), &sender, &stop, &counters);
        let health = counters.snapshot();
        assert_eq!(health.mapping_lost, 2);
        assert_eq!(health.state, "failed");
        assert!(health.error.unwrap().contains("disconnected"));
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn offline_mapping_backpressure_preserves_every_message() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let counters = Arc::new(CaptureCounters {
            offline: true,
            ..CaptureCounters::default()
        });
        let stop = Arc::new(AtomicBool::new(false));
        let worker_counters = counters.clone();
        let worker_stop = stop.clone();
        let worker = std::thread::spawn(move || {
            for index in 0..3 {
                send_mapping(
                    PcapMsg::DnsMapping {
                        ip: "127.0.0.1".parse().unwrap(),
                        hostname: format!("{index}.test"),
                        captured_at: SystemTime::now(),
                        ttl_seconds: 300,
                        offline: true,
                    },
                    &sender,
                    &worker_stop,
                    &worker_counters,
                );
            }
        });
        let mut names = Vec::new();
        for _ in 0..3 {
            let PcapMsg::DnsMapping { hostname, .. } =
                receiver.recv_timeout(Duration::from_secs(5)).unwrap()
            else {
                panic!("wrong mapping kind")
            };
            names.push(hostname);
        }
        worker.join().unwrap();
        assert_eq!(names, ["0.test", "1.test", "2.test"]);
        let health = counters.snapshot();
        assert_eq!(
            (health.mappings, health.delivered, health.mapping_lost),
            (3, 3, 0)
        );
        assert!(!health.unhealthy());
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn offline_replay_checks_cancellation_while_idle() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(CaptureCounters {
            offline: true,
            ..CaptureCounters::default()
        });
        let worker_stop = stop.clone();
        let worker_counters = counters.clone();
        let worker = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !worker_stop.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            worker_counters.state.store(2, Ordering::Release);
            drop(sender);
        });
        let handle = PcapHandle {
            receiver,
            stop,
            counters,
            handle: Some(worker),
        };
        let mut cache = DomainCache::with_max_entries(100);
        let started = std::time::Instant::now();
        let mut checks = 0;
        let drained = handle.drain_into(&mut cache, || {
            checks += 1;
            checks == 1
        });
        let stop_requested = handle.stop.load(Ordering::Acquire);
        let health = handle.shutdown(Some(&mut cache));
        assert_eq!(drained, 0);
        assert_eq!(
            checks, 2,
            "an idle receive must return to the continuation predicate"
        );
        assert!(stop_requested);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(health.state, "stopped");
        assert_eq!(health.drained, 0);
        assert!(!health.unhealthy());
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn cancelled_offline_replay_stops_backpressure_and_shutdown_accounts_for_queue() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
        let counters = Arc::new(CaptureCounters {
            offline: true,
            ..CaptureCounters::default()
        });
        let stop = Arc::new(AtomicBool::new(false));
        let worker_counters = counters.clone();
        let worker_stop = stop.clone();
        let worker = std::thread::spawn(move || {
            for hostname in ["queued.test", "blocked.test"] {
                send_mapping(
                    PcapMsg::DnsMapping {
                        ip: "127.0.0.1".parse().unwrap(),
                        hostname: hostname.to_string(),
                        captured_at: SystemTime::now(),
                        ttl_seconds: 300,
                        offline: true,
                    },
                    &sender,
                    &worker_stop,
                    &worker_counters,
                );
                if hostname == "queued.test" {
                    ready_sender.send(()).unwrap();
                }
            }
            worker_counters.state.store(2, Ordering::Release);
        });
        let handle = PcapHandle {
            receiver,
            stop,
            counters,
            handle: Some(worker),
        };
        ready_receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut cache = DomainCache::with_max_entries(100);
        let started = std::time::Instant::now();
        assert_eq!(handle.drain_into(&mut cache, || false), 0);
        let health = handle.shutdown(Some(&mut cache));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(health.state, "stopped");
        assert!(health.error.is_none());
        assert_eq!(
            (
                health.mappings,
                health.delivered,
                health.drained,
                health.mapping_lost
            ),
            (2, 1, 1, 1),
            "the cancelled mapping is lost, but the already delivered mapping must be drained"
        );
        let evidence = cache.lookup_dns("127.0.0.1".parse().unwrap());
        assert_eq!(evidence.hostname.as_deref(), Some("queued.test"));
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn offline_replay_drains_past_the_live_budget_before_completion() {
        let (sender, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
        let counters = Arc::new(CaptureCounters {
            offline: true,
            ..CaptureCounters::default()
        });
        let stop = Arc::new(AtomicBool::new(false));
        let worker_counters = counters.clone();
        let worker_stop = stop.clone();
        let worker = std::thread::spawn(move || {
            for index in 1..=1003u32 {
                send_mapping(
                    PcapMsg::DnsMapping {
                        ip: IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index)),
                        hostname: format!("{index}.test"),
                        captured_at: SystemTime::now(),
                        ttl_seconds: 300,
                        offline: true,
                    },
                    &sender,
                    &worker_stop,
                    &worker_counters,
                );
            }
            worker_counters.state.store(1, Ordering::Release);
        });
        let handle = PcapHandle {
            receiver,
            stop,
            counters,
            handle: Some(worker),
        };
        let mut cache = DomainCache::with_max_entries(1100);
        let drained = handle.drain_into(&mut cache, || true);
        let evidence = cache.lookup_dns("10.0.3.235".parse().unwrap());
        let health = handle.shutdown(Some(&mut cache));
        assert_eq!(drained, 1003);
        assert_eq!(evidence.hostname.as_deref(), Some("1003.test"));
        assert_eq!(health.state, "complete");
        assert_eq!(
            (
                health.mappings,
                health.delivered,
                health.drained,
                health.mapping_lost
            ),
            (1003, 1003, 1003, 0)
        );
        assert!(!health.unhealthy());
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn offline_terminal_status_is_not_channel_eof() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let (release_sender, release_receiver) = mpsc::sync_channel(1);
        let counters = Arc::new(CaptureCounters {
            offline: true,
            state: AtomicU8::new(1),
            ..CaptureCounters::default()
        });
        let stop = Arc::new(AtomicBool::new(false));
        let worker_counters = counters.clone();
        let worker_stop = stop.clone();
        let worker = std::thread::spawn(move || {
            // Exercise the consumer boundary independently of producer ordering:
            // a terminal health snapshot is not proof that the channel is empty.
            // Release the tail only after the consumer completes an idle wait.
            if release_receiver
                .recv_timeout(Duration::from_secs(5))
                .is_err()
            {
                worker_counters.fail("test tail was never released".to_string());
                return;
            }
            send_mapping(
                PcapMsg::DnsMapping {
                    ip: "127.0.0.1".parse().unwrap(),
                    hostname: "tail.test".to_string(),
                    captured_at: SystemTime::now(),
                    ttl_seconds: 300,
                    offline: true,
                },
                &sender,
                &worker_stop,
                &worker_counters,
            );
        });
        let handle = PcapHandle {
            receiver,
            stop,
            counters,
            handle: Some(worker),
        };
        let mut cache = DomainCache::with_max_entries(100);
        let mut checks = 0;
        let drained = handle.drain_into(&mut cache, || {
            checks += 1;
            if checks == 2 {
                let _ = release_sender.try_send(());
            }
            true
        });
        // A regression can return before the second continuation check. Release
        // the worker before joining so the negative case cannot strand it.
        let _ = release_sender.try_send(());
        let evidence = cache.lookup_dns("127.0.0.1".parse().unwrap());
        let health = handle.shutdown(Some(&mut cache));
        assert!(checks >= 2, "the channel must survive an idle receive");
        assert_eq!(drained, 1);
        assert_eq!(evidence.hostname.as_deref(), Some("tail.test"));
        assert_eq!(health.state, "complete");
        assert_eq!(
            (health.delivered, health.drained, health.mapping_lost),
            (1, 1, 0)
        );
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn capture_shutdown_exposes_a_panicked_worker() {
        let (_sender, receiver) = mpsc::sync_channel(1);
        let handle = PcapHandle {
            receiver,
            stop: Arc::new(AtomicBool::new(false)),
            counters: Arc::new(CaptureCounters::default()),
            handle: Some(std::thread::spawn(|| panic!("forced capture failure"))),
        };
        let health = handle.shutdown(None);
        assert_eq!(health.state, "failed");
        assert!(health.unhealthy());
        assert!(health.error.unwrap().contains("panicked"));
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn unsupported_link_types_refuse_before_packet_parsing() {
        for (link, expected) in [
            (pcap::Linktype::ETHERNET, CaptureLinkType::Ethernet),
            (pcap::Linktype::LINUX_SLL, CaptureLinkType::LinuxSll),
            (pcap::Linktype::LINUX_SLL2, CaptureLinkType::LinuxSll2),
            (pcap::Linktype::NULL, CaptureLinkType::Null),
            (pcap::Linktype::IPV4, CaptureLinkType::Ipv4),
            (pcap::Linktype::IPV6, CaptureLinkType::Ipv6),
            (
                pcap::Linktype::from_name("RAW").unwrap(),
                CaptureLinkType::Raw,
            ),
            (
                pcap::Linktype::from_name("LOOP").unwrap(),
                CaptureLinkType::Loop,
            ),
        ] {
            assert_eq!(validate_datalink(link).unwrap(), expected);
        }
        for link in [
            pcap::Linktype::PPP,
            pcap::Linktype::IEEE802_11,
            pcap::Linktype::USER0,
        ] {
            assert!(
                validate_datalink(link)
                    .unwrap_err()
                    .contains("supported formats")
            );
        }
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn ipv4_lengths_fragments_and_padding_cannot_forge_payload() {
        let valid = build_test_udp_packet_ipv4();
        assert_eq!(parse_transport_packet(&valid).unwrap().payload.len(), 8);
        for (field, value) in [
            (14, 0x65),
            (16, 0xff),
            (17, 0xff),
            (20, 0x20),
            (21, 1),
            (38, 0xff),
            (39, 0xff),
        ] {
            let mut packet = valid.clone();
            packet[field] = value;
            assert!(
                parse_transport_packet(&packet).is_none(),
                "accepted field {field}={value}"
            );
        }
        let mut padded = valid;
        padded.extend_from_slice(&[42; 100]);
        assert_eq!(parse_transport_packet(&padded).unwrap().payload.len(), 8);
    }

    #[cfg(feature = "pcap")]
    fn cooked_test_frame(ethernet: &[u8], link: CaptureLinkType) -> Vec<u8> {
        let mut header = match link {
            CaptureLinkType::LinuxSll => {
                let mut header = vec![0; 16];
                header[2..4].copy_from_slice(&1u16.to_be_bytes());
                header[4..6].copy_from_slice(&6u16.to_be_bytes());
                header[14..16].copy_from_slice(&ethernet[12..14]);
                header
            }
            CaptureLinkType::LinuxSll2 => {
                let mut header = vec![0; 20];
                header[..2].copy_from_slice(&ethernet[12..14]);
                header[4..8].copy_from_slice(&7u32.to_be_bytes());
                header[8..10].copy_from_slice(&1u16.to_be_bytes());
                header[11] = 6;
                header
            }
            CaptureLinkType::Ethernet => return ethernet.to_vec(),
            _ => panic!("expected Ethernet or cooked framing"),
        };
        header.extend_from_slice(&ethernet[14..]);
        header
    }

    #[cfg(feature = "pcap")]
    fn loopback_raw_test_frames(ethernet: &[u8]) -> Vec<(CaptureLinkType, Vec<u8>)> {
        let ipv6 = ethernet[14] >> 4 == 6;
        let families: &[u32] = if ipv6 { &[24, 28, 30] } else { &[2] };
        let mut frames = Vec::new();
        for family in families {
            for (link, header) in [
                (CaptureLinkType::Null, family.to_le_bytes()),
                (CaptureLinkType::Null, family.to_be_bytes()),
                (CaptureLinkType::Loop, family.to_be_bytes()),
            ] {
                let mut frame = header.to_vec();
                frame.extend_from_slice(&ethernet[14..]);
                frames.push((link, frame));
            }
        }
        frames.push((CaptureLinkType::Raw, ethernet[14..].to_vec()));
        frames.push((
            if ipv6 {
                CaptureLinkType::Ipv6
            } else {
                CaptureLinkType::Ipv4
            },
            ethernet[14..].to_vec(),
        ));
        frames
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn loopback_raw_headers_preserve_both_ip_versions_and_reject_truncation() {
        let udp = build_test_udp_packet_ipv4();
        let tcp = build_test_tcp_packet_ipv4();
        let mut options = udp.clone();
        options.splice(34..34, [1, 1, 1, 1]);
        options[14] = 0x46;
        let length = u16::try_from(options.len() - 14).unwrap();
        options[16..18].copy_from_slice(&length.to_be_bytes());
        for ethernet in [
            udp.clone(),
            tcp.clone(),
            options,
            build_ipv6_transport_packet(&[], 17, &udp[34..]),
            build_ipv6_transport_packet(&[0, 60], 17, &udp[34..]),
            build_ipv6_transport_packet(&[43], 6, &tcp[34..]),
        ] {
            let expected = parse_transport_packet(&ethernet).unwrap();
            for (link, frame) in loopback_raw_test_frames(&ethernet) {
                let packet = super::parse_transport_packet(&frame, link).unwrap();
                assert_eq!(
                    (packet.src_ip, packet.src_port),
                    (expected.src_ip, expected.src_port)
                );
                assert_eq!(
                    (packet.dst_ip, packet.dst_port),
                    (expected.dst_ip, expected.dst_port)
                );
                assert_eq!(packet.payload, expected.payload);
                assert_eq!(packet.tcp_sequence, expected.tcp_sequence);
                for end in 0..frame.len() {
                    assert!(
                        super::parse_transport_packet(&frame[..end], link).is_none(),
                        "accepted truncated {link:?} at {end}/{}",
                        frame.len()
                    );
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn loopback_raw_filters_select_ports_without_host_family_or_vlan_assumptions() {
        let udp = build_test_udp_packet_ipv4();
        let tcp = build_test_tcp_packet_ipv4();
        let mut frames = vec![udp.clone(), tcp.clone()];
        let mut options = udp.clone();
        options.splice(34..34, [1, 1, 1, 1]);
        options[14] = 0x46;
        let length = u16::try_from(options.len() - 14).unwrap();
        options[16..18].copy_from_slice(&length.to_be_bytes());
        frames.push(options);
        for headers in [
            vec![],
            vec![0],
            vec![43],
            vec![44],
            vec![51],
            vec![60],
            vec![0, 60],
        ] {
            frames.push(build_ipv6_transport_packet(&headers, 17, &udp[34..]));
            frames.push(build_ipv6_transport_packet(&headers, 6, &tcp[34..]));
        }
        for name in ["NULL", "LOOP", "RAW", "IPV4", "IPV6"] {
            let native = pcap::Linktype::from_name(name).unwrap();
            let link = validate_datalink(native).unwrap();
            let capture = pcap::Capture::dead(native).unwrap();
            let filter = capture
                .compile(&link.filter(DEFAULT_SNI_PORTS), true)
                .unwrap();
            for ethernet in &frames {
                for (framing, frame) in loopback_raw_test_frames(ethernet) {
                    if framing != link {
                        continue;
                    }
                    assert!(
                        filter.filter(&frame),
                        "filtered supported {name} frame {frame:?}"
                    );
                    assert!(super::parse_transport_packet(&frame, link).is_some());
                }
            }
            let mut unrelated = udp.clone();
            unrelated[34..36].copy_from_slice(&40_000u16.to_be_bytes());
            unrelated[36..38].copy_from_slice(&40_001u16.to_be_bytes());
            for ethernet in [
                unrelated.clone(),
                build_ipv6_transport_packet(&[], 17, &unrelated[34..]),
            ] {
                for (framing, frame) in loopback_raw_test_frames(&ethernet) {
                    if framing == link {
                        assert!(!filter.filter(&frame), "admitted unrelated {name} ports");
                    }
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn configured_sni_filters_preserve_dns_and_datalink_selection() {
        for name in [
            "EN10MB",
            "LINUX_SLL",
            "LINUX_SLL2",
            "NULL",
            "LOOP",
            "RAW",
            "IPV4",
            "IPV6",
        ] {
            let native = pcap::Linktype::from_name(name).unwrap();
            let link = validate_datalink(native).unwrap();
            let capture = pcap::Capture::dead(native).unwrap();
            for ports in [vec![443], vec![8443, 9443, 65535], (1000..1064).collect()] {
                let filter = capture.compile(&link.filter(&ports), true).unwrap();
                for tcp in [false, true] {
                    for port in [53u16, 443, 8443, 9443, 65535, 1000, 1063, 41001] {
                        for source in [false, true] {
                            let mut ethernet = if tcp {
                                build_test_tcp_packet_ipv4()
                            } else {
                                build_test_udp_packet_ipv4()
                            };
                            let (src, dst) = if source { (port, 40000) } else { (40000, port) };
                            ethernet[34..36].copy_from_slice(&src.to_be_bytes());
                            ethernet[36..38].copy_from_slice(&dst.to_be_bytes());
                            let proto = if tcp { 6 } else { 17 };
                            let ipv6 = build_ipv6_transport_packet(&[], proto, &ethernet[34..]);
                            let extended =
                                build_ipv6_transport_packet(&[0, 60], proto, &ethernet[34..]);
                            let selected = port == 53 || (tcp && ports.contains(&port));
                            for (ip_frame, extensions) in
                                [(ethernet, false), (ipv6, false), (extended, true)]
                            {
                                let mut frames = Vec::new();
                                if matches!(
                                    link,
                                    CaptureLinkType::Ethernet
                                        | CaptureLinkType::LinuxSll
                                        | CaptureLinkType::LinuxSll2
                                ) {
                                    for tags in [vec![], vec![0x8100u16], vec![0x88a8, 0x8100]] {
                                        let mut tagged = ip_frame[..12].to_vec();
                                        for tag in &tags {
                                            tagged.extend_from_slice(&tag.to_be_bytes());
                                            tagged.extend_from_slice(&1u16.to_be_bytes());
                                        }
                                        tagged.extend_from_slice(&ip_frame[12..]);
                                        let broad_vlan =
                                            link != CaptureLinkType::Ethernet && !tags.is_empty();
                                        frames.push((cooked_test_frame(&tagged, link), broad_vlan));
                                    }
                                } else {
                                    frames.extend(
                                        loopback_raw_test_frames(&ip_frame)
                                            .into_iter()
                                            .filter(|(framing, _)| *framing == link)
                                            .map(|(_, frame)| (frame, false)),
                                    );
                                }
                                for (frame, broad_vlan) in frames {
                                    assert_eq!(
                                        filter.filter(&frame),
                                        selected || extensions || broad_vlan,
                                        "{name} ports={ports:?} TCP={tcp} port={port} source={source} extensions={extensions}"
                                    );
                                    let packet =
                                        super::parse_transport_packet(&frame, link).unwrap();
                                    assert_eq!((packet.src_port, packet.dst_port), (src, dst));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn loopback_raw_family_version_and_non_ip_headers_cannot_forge_evidence() {
        let ipv4 = build_test_udp_packet_ipv4()[14..].to_vec();
        let ipv6 = build_ipv6_transport_packet(&[], 17, &build_test_udp_packet_ipv4()[34..])[14..]
            .to_vec();
        for family in [0u32, 7, 10, 23, u32::MAX] {
            for header in [family.to_le_bytes(), family.to_be_bytes()] {
                let frame = [header.as_slice(), &ipv4].concat();
                for link in [CaptureLinkType::Null, CaptureLinkType::Loop] {
                    assert!(super::parse_transport_packet(&frame, link).is_none());
                }
            }
        }
        for (family, payload) in [(2u32, &ipv6), (24, &ipv4), (28, &ipv4), (30, &ipv4)] {
            for header in [family.to_le_bytes(), family.to_be_bytes()] {
                let frame = [header.as_slice(), payload].concat();
                assert!(super::parse_transport_packet(&frame, CaptureLinkType::Null).is_none());
                assert!(super::parse_transport_packet(&frame, CaptureLinkType::Loop).is_none());
            }
        }
        for (family, payload) in [(2u32, &ipv4), (24, &ipv6), (28, &ipv6), (30, &ipv6)] {
            let frame = [family.to_le_bytes().as_slice(), payload].concat();
            assert!(super::parse_transport_packet(&frame, CaptureLinkType::Loop).is_none());
        }
        assert!(super::parse_transport_packet(&ipv6, CaptureLinkType::Ipv4).is_none());
        assert!(super::parse_transport_packet(&ipv4, CaptureLinkType::Ipv6).is_none());
        for version in [0u8, 1, 5, 15] {
            let mut frame = ipv4.clone();
            frame[0] = (version << 4) | 5;
            assert!(super::parse_transport_packet(&frame, CaptureLinkType::Raw).is_none());
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn cooked_headers_preserve_ipv4_ipv6_endpoints_and_transport() {
        let udp = build_test_udp_packet_ipv4();
        let tcp = build_test_tcp_packet_ipv4();
        let frames = [
            udp.clone(),
            tcp.clone(),
            build_ipv6_transport_packet(&[0, 60], 17, &udp[34..]),
            build_ipv6_transport_packet(&[43], 6, &tcp[34..]),
        ];
        for link in [CaptureLinkType::LinuxSll, CaptureLinkType::LinuxSll2] {
            for ethernet in &frames {
                let expected = parse_transport_packet(ethernet).unwrap();
                for packet_type in 0..=4u8 {
                    // Cooked addresses longer than eight bytes are deliberately
                    // truncated in the header, not malformed frames.
                    for address_len in [0u8, 6, 8, 20, 255] {
                        let mut frame = cooked_test_frame(ethernet, link);
                        match link {
                            CaptureLinkType::LinuxSll => {
                                frame[..2].copy_from_slice(&u16::from(packet_type).to_be_bytes());
                                frame[4..6].copy_from_slice(&u16::from(address_len).to_be_bytes());
                            }
                            CaptureLinkType::LinuxSll2 => {
                                frame[10] = packet_type;
                                frame[11] = address_len;
                            }
                            _ => unreachable!(),
                        }
                        let parsed = super::parse_transport_packet(&frame, link).unwrap();
                        assert_eq!(
                            (parsed.src_ip, parsed.src_port),
                            (expected.src_ip, expected.src_port)
                        );
                        assert_eq!(
                            (parsed.dst_ip, parsed.dst_port),
                            (expected.dst_ip, expected.dst_port)
                        );
                        assert_eq!(
                            std::mem::discriminant(&parsed.proto),
                            std::mem::discriminant(&expected.proto)
                        );
                        assert_eq!(parsed.payload, expected.payload);
                        assert_eq!(parsed.tcp_sequence, expected.tcp_sequence);
                        assert_eq!(parsed.tcp_flags, expected.tcp_flags);
                    }
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn cooked_filters_admit_supported_ports_extensions_and_vlan_depths() {
        let udp = build_test_udp_packet_ipv4();
        let tcp = build_test_tcp_packet_ipv4();
        let mut frames = vec![udp.clone(), tcp.clone()];
        for headers in [
            vec![],
            vec![0],
            vec![43],
            vec![44],
            vec![51],
            vec![60],
            vec![0, 43, 60],
        ] {
            frames.push(build_ipv6_transport_packet(&headers, 17, &udp[34..]));
            frames.push(build_ipv6_transport_packet(&headers, 6, &tcp[34..]));
        }
        for native in [pcap::Linktype::LINUX_SLL, pcap::Linktype::LINUX_SLL2] {
            let link = validate_datalink(native).unwrap();
            let capture = pcap::Capture::dead(native).unwrap();
            let filter = capture
                .compile(&link.filter(DEFAULT_SNI_PORTS), true)
                .unwrap();
            for ethernet in &frames {
                for tags in [vec![], vec![0x8100u16], vec![0x88a8, 0x8100], vec![0x9100]] {
                    let mut tagged = ethernet[..12].to_vec();
                    for tag in &tags {
                        tagged.extend_from_slice(&tag.to_be_bytes());
                        tagged.extend_from_slice(&100u16.to_be_bytes());
                    }
                    tagged.extend_from_slice(&ethernet[12..]);
                    let cooked = cooked_test_frame(&tagged, link);
                    assert!(
                        filter.filter(&cooked),
                        "filtered supported {link:?} tags {tags:?}"
                    );
                    let parsed = super::parse_transport_packet(&cooked, link).unwrap();
                    let expected = parse_transport_packet(ethernet).unwrap();
                    assert_eq!(parsed.dst_port, expected.dst_port);
                    assert_eq!(parsed.payload, expected.payload);
                }
            }
            let mut unrelated = build_test_stacked_vlan_packet(&[]);
            unrelated[34..36].copy_from_slice(&40_000u16.to_be_bytes());
            unrelated[36..38].copy_from_slice(&40_001u16.to_be_bytes());
            assert!(!filter.filter(&cooked_test_frame(&unrelated, link)));
            let ipv6_unrelated = build_ipv6_transport_packet(&[], 17, &unrelated[34..]);
            assert!(!filter.filter(&cooked_test_frame(&ipv6_unrelated, link)));

            let mut tagged = unrelated[..12].to_vec();
            tagged.extend_from_slice(&[0x81, 0, 0, 1]);
            tagged.extend_from_slice(&unrelated[12..]);
            let tagged = cooked_test_frame(&tagged, link);
            assert!(
                filter.filter(&tagged),
                "cooked VLAN admission is intentionally broader"
            );
            let (sender, receiver) = mpsc::sync_channel(1);
            let counters = CaptureCounters::default();
            handle_transport_packet(
                super::parse_transport_packet(&tagged, link).unwrap(),
                DEFAULT_SNI_PORTS,
                SystemTime::now(),
                &sender,
                &AtomicBool::new(false),
                &counters,
            );
            assert!(receiver.try_recv().is_err());
            assert_eq!(counters.snapshot().mappings, 0);
            let too_many_tags =
                cooked_test_frame(&build_test_stacked_vlan_packet(&[0x8100; 3]), link);
            assert!(filter.filter(&too_many_tags));
            assert!(super::parse_transport_packet(&too_many_tags, link).is_none());
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn cooked_malformed_headers_and_partial_ip_packets_cannot_supply_evidence() {
        for link in [CaptureLinkType::LinuxSll, CaptureLinkType::LinuxSll2] {
            let frame = cooked_test_frame(&build_test_udp_packet_ipv4(), link);
            for end in 0..frame.len() {
                assert!(super::parse_transport_packet(&frame[..end], link).is_none());
            }
            for hardware in [770u16, 803, 824] {
                let mut invalid = frame.clone();
                let offset = if link == CaptureLinkType::LinuxSll {
                    2
                } else {
                    8
                };
                invalid[offset..offset + 2].copy_from_slice(&hardware.to_be_bytes());
                assert!(super::parse_transport_packet(&invalid, link).is_none());
            }
            let mut invalid = frame.clone();
            if link == CaptureLinkType::LinuxSll {
                invalid[..2].copy_from_slice(&5u16.to_be_bytes());
            } else {
                invalid[10] = 5;
            }
            assert!(super::parse_transport_packet(&invalid, link).is_none());
            if link == CaptureLinkType::LinuxSll2 {
                let mut reserved = frame.clone();
                reserved[2] = 1;
                assert!(super::parse_transport_packet(&reserved, link).is_none());
            }
            for protocol in [1u16, 4, 0x0806, 0xffff] {
                let mut invalid = frame.clone();
                let offset = if link == CaptureLinkType::LinuxSll {
                    14
                } else {
                    0
                };
                invalid[offset..offset + 2].copy_from_slice(&protocol.to_be_bytes());
                assert!(super::parse_transport_packet(&invalid, link).is_none());
            }
            let mut ipv4_fragment = build_test_udp_packet_ipv4();
            ipv4_fragment[20..22].copy_from_slice(&0x2000u16.to_be_bytes());
            assert!(
                super::parse_transport_packet(&cooked_test_frame(&ipv4_fragment, link), link)
                    .is_none()
            );
            let mut ipv6_fragment =
                build_ipv6_transport_packet(&[44], 17, &build_test_udp_packet_ipv4()[34..]);
            ipv6_fragment[56..58].copy_from_slice(&1u16.to_be_bytes());
            assert!(
                super::parse_transport_packet(&cooked_test_frame(&ipv6_fragment, link), link)
                    .is_none()
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn native_replay_keeps_dns_sni_and_health_across_supported_link_types() {
        use std::io::Write as _;
        let dns = build_test_stacked_vlan_packet(&[]);
        let mut tls = build_test_tcp_packet_ipv4();
        tls.extend_from_slice(&build_tls_client_hello("cooked-native.test"));
        let ip_len = u16::try_from(tls.len() - 14).unwrap();
        tls[16..18].copy_from_slice(&ip_len.to_be_bytes());
        let flow_for = |ethernet: &[u8]| {
            let parsed = parse_transport_packet(ethernet).unwrap();
            FlowKey {
                local_ip: parsed.src_ip,
                local_port: parsed.src_port,
                remote_ip: parsed.dst_ip,
                remote_port: parsed.dst_port,
            }
        };
        let mut fixtures: Vec<_> = [
            pcap::Linktype::ETHERNET,
            pcap::Linktype::LINUX_SLL,
            pcap::Linktype::LINUX_SLL2,
        ]
        .into_iter()
        .map(|native| {
            let link = validate_datalink(native).unwrap();
            (
                native.0 as u32,
                link,
                [cooked_test_frame(&dns, link), cooked_test_frame(&tls, link)],
                flow_for(&tls),
            )
        })
        .collect();
        for (dns, tls) in [
            (dns.clone(), tls.clone()),
            (
                build_ipv6_transport_packet(&[0, 60], 17, &dns[34..]),
                build_ipv6_transport_packet(&[43], 6, &tls[34..]),
            ),
        ] {
            let flow = flow_for(&tls);
            for ((link, dns), (tls_link, tls)) in loopback_raw_test_frames(&dns)
                .into_iter()
                .zip(loopback_raw_test_frames(&tls))
            {
                assert_eq!(link, tls_link);
                // Savefiles use standardized LINKTYPE numbers even where the
                // reader's native DLT value differs, notably RAW and LOOP.
                let file_link = match link {
                    CaptureLinkType::Null => 0,
                    CaptureLinkType::Loop => 108,
                    CaptureLinkType::Raw => 101,
                    CaptureLinkType::Ipv4 => 228,
                    CaptureLinkType::Ipv6 => 229,
                    _ => unreachable!(),
                };
                fixtures.push((file_link, link, [dns, tls], flow));
            }
        }
        for (index, (file_link, link, frames, flow)) in fixtures.into_iter().enumerate() {
            let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let path = std::env::temp_dir().join(format!(
                "rano-link-{}-{file_link}-{index}-{}.pcap",
                std::process::id(),
                timestamp.as_nanos()
            ));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            file.write_all(&0xa1b2c3d4u32.to_le_bytes()).unwrap();
            file.write_all(&2u16.to_le_bytes()).unwrap();
            file.write_all(&4u16.to_le_bytes()).unwrap();
            for word in [0u32, 0, 65_535, file_link] {
                file.write_all(&word.to_le_bytes()).unwrap();
            }
            for frame in frames {
                for word in [
                    timestamp.as_secs() as u32,
                    timestamp.subsec_micros(),
                    frame.len() as u32,
                    frame.len() as u32,
                ] {
                    file.write_all(&word.to_le_bytes()).unwrap();
                }
                file.write_all(&frame).unwrap();
            }
            drop(file);
            let mut capture = pcap::Capture::from_file(&path).unwrap();
            assert_eq!(validate_datalink(capture.get_datalink()).unwrap(), link);
            capture
                .filter(&link.filter(DEFAULT_SNI_PORTS), true)
                .unwrap();
            let (sender, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
            let stop = Arc::new(AtomicBool::new(false));
            let counters = Arc::new(CaptureCounters {
                offline: true,
                ..CaptureCounters::default()
            });
            let worker = spawn_capture(
                capture,
                link,
                DEFAULT_SNI_PORTS.to_vec(),
                sender,
                stop.clone(),
                counters.clone(),
            );
            let handle = PcapHandle {
                receiver,
                stop,
                counters,
                handle: Some(worker),
            };
            let mut cache = DomainCache::with_max_entries(100);
            let deadline = Instant::now() + Duration::from_secs(5);
            handle.drain_into(&mut cache, || Instant::now() < deadline);
            let health = handle.shutdown(Some(&mut cache));
            assert_eq!(health.state, "complete", "{health:?}");
            assert!(!health.unhealthy(), "{health:?}");
            assert_eq!(
                (
                    health.packets,
                    health.mappings,
                    health.delivered,
                    health.drained,
                    health.mapping_lost
                ),
                (2, 2, 2, 2, 0)
            );
            let dns_evidence = cache.lookup_dns("93.184.216.34".parse().unwrap());
            assert_eq!(dns_evidence.hostname.as_deref(), Some("example.com"));
            assert_eq!(dns_evidence.source, Some(DomainSource::Dns));
            // The actual capture worker delivered exactly one SniMapping,
            // retaining its hostname and complete directional tuple.
            assert_eq!(cache.by_flow.keys().copied().collect::<Vec<_>>(), [flow]);
            let sni = cache.by_flow[&flow].mapping.as_ref().unwrap();
            assert_eq!(sni.hostname, "cooked-native.test");
            assert_eq!(sni.source, DomainSource::Sni);
            assert!(sni.offline);
            let tls_evidence = cache.lookup(flow, 1, UNIX_EPOCH);
            assert_eq!(tls_evidence.hostname.as_deref(), Some("cooked-native.test"));
            assert_eq!(tls_evidence.source, Some(DomainSource::Sni));
            assert!(tls_evidence.offline);
            let reverse = FlowKey {
                local_ip: flow.remote_ip,
                local_port: flow.remote_port,
                remote_ip: flow.local_ip,
                remote_port: flow.local_port,
            };
            assert_ne!(
                cache.lookup(reverse, 2, UNIX_EPOCH).source,
                Some(DomainSource::Sni)
            );
            eprintln!("native replay fixture retained at {}", path.display());
        }
    }

    #[test]
    #[cfg(feature = "pcap")]
    fn tls_record_and_handshake_boundaries_reject_trailing_bytes() {
        let valid = build_tls_client_hello("bounded.test");
        assert_eq!(parse_tls_sni(&valid).as_deref(), Some("bounded.test"));
        for length in [
            0u16,
            1,
            3,
            4,
            5,
            12,
            u16::from_be_bytes([valid[3], valid[4]]) - 1,
        ] {
            let mut packet = valid.clone();
            packet[3..5].copy_from_slice(&length.to_be_bytes());
            assert!(
                parse_tls_sni(&packet).is_none(),
                "accepted truncated record length {length}"
            );
        }
        let mut packet = valid;
        packet[6..9].copy_from_slice(&[0, 0, 1]);
        assert!(parse_tls_sni(&packet).is_none());
    }

    // ============================================================
    // DomainCache tests (no pcap feature required)
    // ============================================================

    #[test]
    fn domain_cache_new_is_empty() {
        let mut cache = DomainCache::with_max_entries(DEFAULT_CACHE_MAX_ENTRIES);
        let ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert!(
            cache
                .lookup(flow(ip, 443, 12345), 1, UNIX_EPOCH)
                .hostname
                .is_none()
        );
    }

    #[test]
    fn domain_cache_dns_insert_and_lookup() {
        let mut cache = DomainCache::with_max_entries(DEFAULT_CACHE_MAX_ENTRIES);
        let ip = IpAddr::V4(Ipv4Addr::new(142, 250, 189, 206));

        cache.apply_msg(PcapMsg::DnsMapping {
            ip,
            hostname: "www.google.com".to_string(),
            captured_at: SystemTime::now(),
            ttl_seconds: 300,
            offline: false,
        });

        // Lookup by IP (any port) should find DNS mapping
        for port in [443, 80] {
            let evidence = cache.lookup(flow(ip, port, 12345), 1, UNIX_EPOCH);
            assert_eq!(evidence.hostname.as_deref(), Some("www.google.com"));
            assert_eq!(evidence.source, Some(DomainSource::Dns));
            assert_eq!(evidence.scope, "host-ip");
        }
    }

    #[test]
    fn domain_cache_sni_insert_and_lookup() {
        let mut cache = DomainCache::with_max_entries(DEFAULT_CACHE_MAX_ENTRIES);
        let ip = IpAddr::V4(Ipv4Addr::new(104, 18, 32, 7));

        cache.apply_msg(PcapMsg::SniMapping {
            flow: flow(ip, 443, 12345),
            hostname: "api.anthropic.com".to_string(),
            captured_at: SystemTime::now(),
            offline: false,
        });

        let evidence = cache.lookup(flow(ip, 443, 12345), 1, UNIX_EPOCH);
        assert_eq!(evidence.hostname.as_deref(), Some("api.anthropic.com"));
        assert_eq!(evidence.source, Some(DomainSource::Sni));
        assert_eq!(evidence.scope, "socket-tuple");
        // Different port should not find SNI mapping
        assert!(
            cache
                .lookup(flow(ip, 80, 12345), 1, UNIX_EPOCH)
                .hostname
                .is_none()
        );
        assert!(
            cache
                .lookup(flow(ip, 443, 12346), 1, UNIX_EPOCH)
                .hostname
                .is_none()
        );
    }

    #[test]
    fn domain_cache_sni_preferred_over_dns() {
        let mut cache = DomainCache::with_max_entries(DEFAULT_CACHE_MAX_ENTRIES);
        let ip = IpAddr::V4(Ipv4Addr::new(104, 18, 32, 7));

        // Insert DNS mapping first (broader match)
        cache.apply_msg(PcapMsg::DnsMapping {
            ip,
            hostname: "cloudflare.net".to_string(),
            captured_at: SystemTime::now(),
            ttl_seconds: 300,
            offline: false,
        });

        // Insert SNI mapping (more specific)
        cache.apply_msg(PcapMsg::SniMapping {
            flow: flow(ip, 443, 12345),
            hostname: "api.anthropic.com".to_string(),
            captured_at: SystemTime::now(),
            offline: false,
        });

        // SNI should be preferred for exact port match
        let evidence = cache.lookup(flow(ip, 443, 12345), 1, UNIX_EPOCH);
        assert_eq!(evidence.hostname.as_deref(), Some("api.anthropic.com"));
        assert_eq!(evidence.source, Some(DomainSource::Sni));
        // DNS should be used for other ports
        let evidence = cache.lookup(flow(ip, 80, 12345), 1, UNIX_EPOCH);
        assert_eq!(evidence.hostname.as_deref(), Some("cloudflare.net"));
        assert_eq!(evidence.source, Some(DomainSource::Dns));
    }

    #[test]
    fn domain_cache_ipv6_support() {
        let mut cache = DomainCache::with_max_entries(DEFAULT_CACHE_MAX_ENTRIES);
        let ip = IpAddr::V6(Ipv6Addr::new(
            0x2607, 0xf8b0, 0x4004, 0x800, 0, 0, 0, 0x200e,
        ));

        cache.apply_msg(PcapMsg::DnsMapping {
            ip,
            hostname: "ipv6.google.com".to_string(),
            captured_at: SystemTime::now(),
            ttl_seconds: 300,
            offline: false,
        });

        let evidence = cache.lookup(flow(ip, 443, 12345), 1, UNIX_EPOCH);
        assert_eq!(evidence.hostname.as_deref(), Some("ipv6.google.com"));
        assert_eq!(evidence.source, Some(DomainSource::Dns));
    }

    #[test]
    fn mapped_ipv4_sockets_share_capture_evidence_without_conflating_flows() {
        let mut cache = DomainCache::with_max_entries(100);
        let captured_at = SystemTime::now();
        let native = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mapped = FlowKey {
            local_ip: "::ffff:127.0.0.1".parse().unwrap(),
            remote_ip: "::ffff:192.0.2.10".parse().unwrap(),
            ..native
        };
        let second_mapped = FlowKey {
            local_port: 40002,
            ..mapped
        };
        for (flow, hostname) in [(native, "first.test"), (second_mapped, "second.test")] {
            cache.apply_msg(PcapMsg::SniMapping {
                flow,
                hostname: hostname.to_string(),
                captured_at,
                offline: false,
            });
        }
        cache.apply_msg(PcapMsg::DnsMapping {
            ip: native.remote_ip,
            hostname: "fallback.test".to_string(),
            captured_at,
            ttl_seconds: 30,
            offline: false,
        });

        for observed in [native, mapped] {
            let evidence = cache.lookup(observed, 11, UNIX_EPOCH);
            assert_eq!(evidence.hostname.as_deref(), Some("first.test"));
            assert_eq!(evidence.source, Some(DomainSource::Sni));
            assert_eq!(evidence.scope, "socket-tuple");
            assert_eq!(evidence.dns_candidates, ["fallback.test"]);
        }
        let evidence = cache.lookup(
            FlowKey {
                local_port: 40002,
                ..native
            },
            12,
            UNIX_EPOCH,
        );
        assert_eq!(evidence.hostname.as_deref(), Some("second.test"));
        assert_eq!(evidence.source, Some(DomainSource::Sni));
        let evidence = cache.lookup(
            FlowKey {
                local_port: 40003,
                ..mapped
            },
            13,
            UNIX_EPOCH,
        );
        assert_eq!(evidence.hostname.as_deref(), Some("fallback.test"));
        assert_eq!(evidence.source, Some(DomainSource::Dns));
        assert_eq!(cache.by_flow.len(), 2);
    }

    #[test]
    fn mapped_ipv4_dns_retains_ambiguity_and_zero_ttl_removes_either_spelling() {
        let mut cache = DomainCache::with_max_entries(100);
        let captured_at = SystemTime::now();
        let native: IpAddr = "192.0.2.10".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        for (ip, hostname) in [(native, "first.test"), (mapped, "second.test")] {
            cache.apply_msg(PcapMsg::DnsMapping {
                ip,
                hostname: hostname.to_string(),
                captured_at,
                ttl_seconds: 30,
                offline: true,
            });
        }
        for ip in [native, mapped] {
            let evidence = cache.lookup_dns(ip);
            assert!(evidence.hostname.is_none() && evidence.source.is_none());
            assert_eq!(evidence.dns_candidates, ["first.test", "second.test"]);
            assert_eq!(evidence.dns_candidate_count, 2);
            assert_eq!(evidence.scope, "host-ip");
        }
        cache.apply_msg(PcapMsg::DnsMapping {
            ip: mapped,
            hostname: "first.test".to_string(),
            captured_at,
            ttl_seconds: 0,
            offline: true,
        });
        for ip in [native, mapped] {
            let evidence = cache.lookup_dns(ip);
            assert_eq!(evidence.hostname.as_deref(), Some("second.test"));
            assert_eq!(evidence.source, Some(DomainSource::Dns));
            assert_eq!(evidence.dns_candidate_count, 1);
            assert!(evidence.offline);
        }
        assert_eq!(cache.by_ip.len(), 1);
        assert_eq!(cache.dns_entries, 1);
    }

    #[test]
    fn mapped_ipv4_reuse_and_retirement_cannot_keep_old_sni() {
        let mut cache = DomainCache::with_max_entries(100);
        let native = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mapped = FlowKey {
            local_ip: "::ffff:127.0.0.1".parse().unwrap(),
            remote_ip: "::ffff:192.0.2.10".parse().unwrap(),
            ..native
        };
        let old = SystemTime::now() - Duration::from_secs(1);
        let message = |flow, hostname: &str, captured_at| PcapMsg::SniMapping {
            flow,
            hostname: hostname.to_string(),
            captured_at,
            offline: false,
        };
        cache.apply_msg(message(native, "old.test", old));
        assert_eq!(
            cache.lookup(mapped, 11, UNIX_EPOCH).hostname.as_deref(),
            Some("old.test")
        );
        assert!(cache.lookup(native, 22, UNIX_EPOCH).hostname.is_none());
        cache.apply_msg(message(mapped, "old.test", old));
        assert!(cache.lookup(mapped, 22, UNIX_EPOCH).hostname.is_none());

        cache.apply_msg(message(mapped, "fresh.test", SystemTime::now()));
        assert_eq!(
            cache.lookup(native, 22, UNIX_EPOCH).hostname.as_deref(),
            Some("fresh.test")
        );
        cache.retire_flow(mapped, 22, SystemTime::now());
        cache.apply_msg(message(native, "old.test", old));
        assert!(cache.lookup(native, 33, UNIX_EPOCH).hostname.is_none());
        assert_eq!(cache.by_flow.len(), 1);
    }

    #[test]
    fn ipv4_compatible_and_translated_ipv6_remain_distinct_evidence() {
        let mut cache = DomainCache::with_max_entries(100);
        let native = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let captured_at = SystemTime::now();
        cache.apply_msg(PcapMsg::DnsMapping {
            ip: native.remote_ip,
            hostname: "ipv4-dns.test".to_string(),
            captured_at,
            ttl_seconds: 30,
            offline: false,
        });
        cache.apply_msg(PcapMsg::SniMapping {
            flow: native,
            hostname: "ipv4-sni.test".to_string(),
            captured_at,
            offline: false,
        });
        for (local, remote) in [
            ("::127.0.0.1", "::192.0.2.10"),
            ("64:ff9b::127.0.0.1", "64:ff9b::192.0.2.10"),
            ("::1", "2001:db8::c000:20a"),
        ] {
            let separate = FlowKey {
                local_ip: local.parse().unwrap(),
                remote_ip: remote.parse().unwrap(),
                ..native
            };
            assert!(cache.lookup(separate, 11, UNIX_EPOCH).hostname.is_none());
            assert!(cache.lookup_dns(separate.remote_ip).hostname.is_none());
        }
    }

    #[test]
    fn domain_cache_preserves_conflicting_dns_candidates() {
        let mut cache = DomainCache::with_max_entries(DEFAULT_CACHE_MAX_ENTRIES);
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));

        cache.apply_msg(PcapMsg::DnsMapping {
            ip,
            hostname: "old.example.com".to_string(),
            captured_at: SystemTime::now(),
            ttl_seconds: 300,
            offline: false,
        });
        cache.apply_msg(PcapMsg::DnsMapping {
            ip,
            hostname: "new.example.com".to_string(),
            captured_at: SystemTime::now(),
            ttl_seconds: 300,
            offline: false,
        });

        let evidence = cache.lookup(flow(ip, 443, 12345), 1, UNIX_EPOCH);
        assert!(evidence.hostname.is_none() && evidence.source.is_none());
        assert_eq!(evidence.scope, "host-ip");
        assert_eq!(
            evidence.dns_candidates,
            ["new.example.com", "old.example.com"]
        );
    }

    #[test]
    fn separate_flows_keep_names_and_out_of_order_capture_cannot_overwrite() {
        let mut cache = DomainCache::with_max_entries(100);
        let now = SystemTime::now();
        let ip = "127.0.0.1".parse().unwrap();
        let first = flow(ip, 443, 40001);
        let second = flow(ip, 443, 40002);
        for (flow, hostname, age) in [
            (first, "a.test", 1),
            (second, "b.test", 1),
            (first, "older.test", 2),
        ] {
            cache.apply_msg(PcapMsg::SniMapping {
                flow,
                hostname: hostname.to_string(),
                captured_at: now - Duration::from_secs(age),
                offline: false,
            });
        }
        assert_eq!(
            cache.lookup(first, 11, UNIX_EPOCH).hostname.as_deref(),
            Some("a.test")
        );
        assert_eq!(
            cache.lookup(second, 12, UNIX_EPOCH).hostname.as_deref(),
            Some("b.test")
        );
        assert!(
            cache
                .lookup(flow(ip, 443, 40003), 13, UNIX_EPOCH)
                .hostname
                .is_none()
        );
    }

    #[test]
    fn reused_or_retired_flow_requires_a_new_capture() {
        let mut cache = DomainCache::with_max_entries(100);
        let flow = flow("127.0.0.1".parse().unwrap(), 443, 40001);
        let old = SystemTime::now() - Duration::from_secs(1);
        let message = |name: &str, captured_at| PcapMsg::SniMapping {
            flow,
            hostname: name.to_string(),
            captured_at,
            offline: false,
        };
        cache.apply_msg(message("old.test", old));
        assert_eq!(
            cache.lookup(flow, 11, UNIX_EPOCH).hostname.as_deref(),
            Some("old.test")
        );
        assert!(cache.lookup(flow, 22, UNIX_EPOCH).hostname.is_none());
        cache.apply_msg(message("old.test", old));
        assert!(cache.lookup(flow, 22, UNIX_EPOCH).hostname.is_none());
        cache.apply_msg(message("new.test", SystemTime::now()));
        assert_eq!(
            cache.lookup(flow, 22, UNIX_EPOCH).hostname.as_deref(),
            Some("new.test")
        );
        cache.retire_flow(flow, 22, SystemTime::now());
        cache.apply_msg(message("old.test", old));
        assert!(cache.lookup(flow, 33, UNIX_EPOCH).hostname.is_none());
        cache.apply_msg(message("next.test", SystemTime::now()));
        assert_eq!(
            cache.lookup(flow, 33, UNIX_EPOCH).hostname.as_deref(),
            Some("next.test")
        );
    }

    #[test]
    fn retirement_records_missing_and_unbound_flows_before_delayed_capture() {
        let now = SystemTime::now();
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mapped = FlowKey {
            local_ip: "::ffff:127.0.0.1".parse().unwrap(),
            remote_ip: "::ffff:192.0.2.10".parse().unwrap(),
            ..tuple
        };
        for unbound in [false, true] {
            let mut cache = DomainCache::with_max_entries(100);
            let old_capture = now - Duration::from_secs(3);
            if unbound {
                cache.insert_sni(tuple, "old.test".to_string(), old_capture, false);
                assert!(cache.by_flow[&tuple].inode.is_none());
            }
            let retired_at = now - Duration::from_secs(1);
            cache.retire_flow(mapped, 11, retired_at);
            let record = &cache.by_flow[&tuple];
            assert!(record.mapping.is_none() && record.inode.is_none());
            assert!(record.not_before.is_some_and(|floor| floor >= retired_at));
            assert_eq!(cache.by_flow.len(), 1);
            // The packet reaches the queue after the closing poll's drain.
            cache.insert_sni(tuple, "late-old.test".to_string(), old_capture, false);
            assert!(cache.lookup(mapped, 22, UNIX_EPOCH).hostname.is_none());
            let fresh_at = SystemTime::now();
            cache.insert_sni(tuple, "fresh.test".to_string(), fresh_at, false);
            let evidence = cache.lookup(mapped, 22, UNIX_EPOCH);
            assert_eq!(evidence.hostname.as_deref(), Some("fresh.test"));
            assert_eq!(evidence.source, Some(DomainSource::Sni));
            assert_eq!(evidence.captured_at, Some(fresh_at));
        }
    }

    #[test]
    fn retirement_preserves_a_differently_bound_replacement() {
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mut cache = DomainCache::with_max_entries(100);
        let captured_at = SystemTime::now() - Duration::from_secs(1);
        cache.insert_sni(tuple, "replacement.test".to_string(), captured_at, false);
        cache.lookup(tuple, 22, UNIX_EPOCH);
        let last_seen = cache.by_flow[&tuple].last_seen;
        cache.retire_flow(tuple, 11, SystemTime::now());
        let record = &cache.by_flow[&tuple];
        assert_eq!(record.inode, Some(22));
        assert_eq!(record.last_seen, last_seen);
        assert_eq!(record.not_before, Some(UNIX_EPOCH));
        assert_eq!(record.mapping.as_ref().unwrap().captured_at, captured_at);
        assert!(cache.sni_forgotten_before.is_none());
        assert_eq!(
            cache
                .lookup_observed(tuple, 22, UNIX_EPOCH, SystemTime::now())
                .hostname
                .as_deref(),
            Some("replacement.test")
        );
    }

    #[test]
    fn evicted_sni_guards_leave_a_floor_for_recreated_records() {
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        for bound in [false, true] {
            let now = SystemTime::now();
            let old_capture = now - Duration::from_secs(3);
            let mut cache = DomainCache::with_max_entries(2);
            if bound {
                cache.insert_sni(tuple, "old.test".to_string(), old_capture, false);
                cache.lookup(tuple, 11, UNIX_EPOCH);
            } else {
                cache.retire_flow(tuple, 11, now - Duration::from_secs(1));
            }
            let previous_bound = cache.by_flow[&tuple].last_seen;
            for local_port in [40002, 40003] {
                cache.insert_sni(
                    FlowKey {
                        local_port,
                        ..tuple
                    },
                    "unrelated.test".to_string(),
                    SystemTime::now(),
                    false,
                );
            }
            assert!(!cache.by_flow.contains_key(&tuple));
            let forgotten = cache.sni_forgotten_before.unwrap();
            assert!(forgotten >= previous_bound);
            let retained = cache.by_flow.len();
            cache.insert_sni(tuple, "late-old.test".to_string(), old_capture, false);
            assert!(!cache.by_flow.contains_key(&tuple));
            assert_eq!(cache.by_flow.len(), retained);
            // New retirement records inherit the lost boundary as well.
            cache.retire_flow(tuple, 11, now - Duration::from_secs(10));
            if let Some(record) = cache.by_flow.get(&tuple) {
                assert_eq!(record.not_before, Some(forgotten));
            } else {
                // A backdated tombstone can itself be the oldest entry. Its
                // eviction must preserve the inherited boundary globally.
                assert_eq!(cache.sni_forgotten_before, Some(forgotten));
            }
            let fresh_at = SystemTime::now();
            cache.insert_sni(tuple, "fresh.test".to_string(), fresh_at, false);
            assert_eq!(
                cache.lookup(tuple, 22, UNIX_EPOCH).hostname.as_deref(),
                Some("fresh.test")
            );
            assert!(cache.dns_entries + cache.by_flow.len() <= 2);
        }
    }

    #[test]
    fn forgotten_sni_floor_does_not_restrict_continuously_retained_flows() {
        let now = SystemTime::now();
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let retained = FlowKey {
            local_port: 40002,
            ..tuple
        };
        let mut cache = DomainCache::with_max_entries(3);
        cache.retire_flow(tuple, 11, now - Duration::from_secs(10));
        cache.insert_sni(
            retained,
            "retained.test".to_string(),
            now - Duration::from_secs(20),
            false,
        );
        for local_port in [40003, 40004] {
            cache.insert_sni(
                FlowKey {
                    local_port,
                    ..tuple
                },
                "unrelated.test".to_string(),
                SystemTime::now(),
                false,
            );
        }
        assert!(!cache.by_flow.contains_key(&tuple));
        assert!(cache.sni_forgotten_before.is_some());
        assert!(cache.by_flow[&retained].not_before.is_none());
        let delayed_at = now - Duration::from_secs(15);
        assert!(delayed_at < cache.sni_forgotten_before.unwrap());
        cache.insert_sni(
            retained,
            "later-retained.test".to_string(),
            delayed_at,
            false,
        );
        assert_eq!(
            cache.lookup(retained, 22, UNIX_EPOCH).hostname.as_deref(),
            Some("later-retained.test")
        );
    }

    #[test]
    fn future_sni_guards_survive_rollback_lookup_retirement_and_eviction() {
        let now = SystemTime::now();
        let future = now + Duration::from_secs(10);
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        for bound in [false, true] {
            let mut cache = DomainCache::with_max_entries(2);
            cache.retire_flow(tuple, 11, future);
            cache.last_cleanup = future;
            cache.maybe_cleanup(now);
            assert_eq!(cache.by_flow[&tuple].not_before, Some(future));
            if bound {
                assert!(cache.lookup(tuple, 22, UNIX_EPOCH).hostname.is_none());
                cache.lookup(tuple, 33, UNIX_EPOCH);
                assert_eq!(cache.by_flow[&tuple].not_before, Some(future));
            } else {
                cache.retire_flow(tuple, 11, now);
            }
            assert_eq!(cache.by_flow[&tuple].last_seen, future);
            for (local_port, seconds) in [(40002, 1), (40003, 2)] {
                cache.retire_flow(
                    FlowKey {
                        local_port,
                        ..tuple
                    },
                    44,
                    future + Duration::from_secs(seconds),
                );
            }
            assert!(!cache.by_flow.contains_key(&tuple));
            assert_eq!(cache.sni_forgotten_before, Some(future));
            cache.insert_sni(
                tuple,
                "pre-retirement.test".to_string(),
                now - Duration::from_secs(1),
                false,
            );
            assert!(!cache.by_flow.contains_key(&tuple));
            assert_eq!(cache.by_flow.len(), 2);
        }
    }

    #[test]
    fn expired_sni_guards_are_not_forgotten_after_clock_rolls_back() {
        let now = SystemTime::now();
        let retired_at = now + Duration::from_secs(10);
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        for bound in [false, true] {
            let mut cache = DomainCache::with_max_entries(2);
            cache.retire_flow(tuple, 11, retired_at);
            if bound {
                cache.lookup(tuple, 22, UNIX_EPOCH);
            }
            cache.last_cleanup = retired_at;
            // Advance past TTL, then model a clock rollback to the actual now.
            cache.maybe_cleanup(retired_at + Duration::from_secs(SNI_TTL_SECS));
            assert!(cache.by_flow.is_empty());
            let forgotten = cache.sni_forgotten_before.unwrap();
            assert!(forgotten >= retired_at);
            cache.maybe_cleanup(now);
            let old_capture = now - Duration::from_secs(1);
            assert!(now.duration_since(old_capture).unwrap().as_secs() < SNI_TTL_SECS);
            cache.insert_sni(tuple, "late-old.test".to_string(), old_capture, false);
            assert!(cache.by_flow.is_empty());
            assert_eq!(cache.sni_forgotten_before, Some(forgotten));
        }
    }

    #[test]
    fn retirement_pressure_and_rejected_deliveries_stay_within_the_cache_cap() {
        let now = SystemTime::now();
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mut cache = DomainCache::with_max_entries(3);
        cache.insert_dns(
            tuple.remote_ip,
            "fallback.test".to_string(),
            now,
            300,
            false,
        );
        for local_port in 41000..41256 {
            cache.retire_flow(
                FlowKey {
                    local_port,
                    ..tuple
                },
                u64::from(local_port),
                now - Duration::from_secs(1),
            );
            assert!(cache.dns_entries + cache.by_flow.len() <= 3);
        }
        assert_eq!(cache.dns_entries, 1);
        let retained: std::collections::HashSet<_> = cache.by_flow.keys().copied().collect();
        let forgotten = cache.sni_forgotten_before.unwrap();
        for local_port in 45000..45512 {
            cache.insert_sni(
                FlowKey {
                    local_port,
                    ..tuple
                },
                "rejected.test".to_string(),
                now - Duration::from_secs(2),
                false,
            );
        }
        assert_eq!(
            cache
                .by_flow
                .keys()
                .copied()
                .collect::<std::collections::HashSet<_>>(),
            retained
        );
        assert_eq!(cache.sni_forgotten_before, Some(forgotten));
        assert_eq!(cache.dns_entries, 1);
        cache.insert_sni(tuple, "fresh.test".to_string(), SystemTime::now(), false);
        let fresh = cache.lookup(tuple, 99, UNIX_EPOCH);
        assert_eq!(fresh.hostname.as_deref(), Some("fresh.test"));
        assert_eq!(fresh.source, Some(DomainSource::Sni));
        assert!(cache.dns_entries + cache.by_flow.len() <= 3);
    }

    #[test]
    fn first_binding_preserves_its_floor_across_weaker_same_inode_lookups() {
        let now = SystemTime::now();
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let first_observed = now - Duration::from_secs(1);
        let stale_capture = now - Duration::from_secs(2);
        let mut cache = DomainCache::with_max_entries(100);
        cache.insert_sni(tuple, "old.test".to_string(), stale_capture, false);
        assert!(cache.lookup(tuple, 22, first_observed).hostname.is_none());
        assert_eq!(cache.by_flow[&tuple].not_before, Some(first_observed));
        cache.insert_sni(tuple, "late-old.test".to_string(), stale_capture, false);
        assert!(cache.lookup(tuple, 22, UNIX_EPOCH).hostname.is_none());
        assert_eq!(cache.by_flow[&tuple].not_before, Some(first_observed));
        let fresh_at = SystemTime::now();
        cache.insert_sni(tuple, "fresh.test".to_string(), fresh_at, false);
        assert_eq!(
            cache.lookup(tuple, 22, UNIX_EPOCH).hostname.as_deref(),
            Some("fresh.test")
        );
    }

    #[test]
    fn captured_ttl_future_clock_and_observation_floor_are_enforced() {
        let now = SystemTime::now();
        let ip = "127.0.0.1".parse().unwrap();
        let flow = flow(ip, 443, 40001);
        let mut cache = DomainCache::with_max_entries(100);
        cache.apply_msg(PcapMsg::DnsMapping {
            ip,
            hostname: "expired.test".to_string(),
            captured_at: now - Duration::from_secs(2),
            ttl_seconds: 1,
            offline: true,
        });
        cache.apply_msg(PcapMsg::DnsMapping {
            ip,
            hostname: "LIVE.test".to_string(),
            captured_at: now,
            ttl_seconds: 30,
            offline: true,
        });
        let evidence = cache.lookup(flow, 1, UNIX_EPOCH);
        assert_eq!(evidence.hostname.as_deref(), Some("live.test"));
        assert_eq!(evidence.dns_candidates, ["live.test"]);
        assert!(evidence.offline);
        cache.apply_msg(PcapMsg::DnsMapping {
            ip,
            hostname: "live.test".to_string(),
            captured_at: now,
            ttl_seconds: 0,
            offline: true,
        });
        assert!(cache.lookup(flow, 1, UNIX_EPOCH).hostname.is_none());
        for captured_at in [
            now - Duration::from_secs(601),
            now + Duration::from_secs(60),
        ] {
            cache.apply_msg(PcapMsg::SniMapping {
                flow,
                hostname: "invalid-time.test".to_string(),
                captured_at,
                offline: false,
            });
            assert!(cache.lookup(flow, 1, UNIX_EPOCH).hostname.is_none());
        }
        // Independent flow avoids the deliberate newer-capture ordering guard.
        let fresh = FlowKey {
            local_port: 40002,
            ..flow
        };
        cache.apply_msg(PcapMsg::SniMapping {
            flow: fresh,
            hostname: "prior.test".to_string(),
            captured_at: now - Duration::from_secs(2),
            offline: false,
        });
        assert!(
            cache
                .lookup(fresh, 2, now - Duration::from_secs(1))
                .hostname
                .is_none()
        );
    }

    #[test]
    fn equal_time_conflicting_sni_is_unresolved_and_dns_eviction_preserves_ambiguity() {
        let now = SystemTime::now();
        let ip = "127.0.0.1".parse().unwrap();
        let flow = flow(ip, 443, 40001);
        let mut cache = DomainCache::with_max_entries(2);
        for name in ["a.test", "b.test", "a.test"] {
            cache.apply_msg(PcapMsg::SniMapping {
                flow,
                hostname: name.to_string(),
                captured_at: now,
                offline: false,
            });
        }
        let evidence = cache.lookup(flow, 1, UNIX_EPOCH);
        assert!(evidence.hostname.is_none() && evidence.sni_ambiguous);
        for name in ["first.test", "second.test"] {
            cache.apply_msg(PcapMsg::DnsMapping {
                ip,
                hostname: name.to_string(),
                captured_at: now - Duration::from_secs(1),
                ttl_seconds: 30,
                offline: false,
            });
        }
        assert!(
            cache.lookup(flow, 1, UNIX_EPOCH).hostname.is_none(),
            "eviction promoted one retained DNS alias to false uniqueness"
        );
        assert!(cache.dns_entries + cache.by_flow.len() <= 2);
    }

    #[test]
    fn dns_candidate_pressure_cannot_promote_a_later_alias_to_unique_evidence() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let mut cache = DomainCache::with_max_entries(100);
        // Use the smallest supported production cap, then feed another alias
        // after the first overfull group has been evicted. All names are still
        // within TTL, regardless of how few fit in the retained sample.
        for index in 0..102 {
            cache.apply_msg(PcapMsg::DnsMapping {
                ip,
                hostname: format!("alias-{index}.test"),
                captured_at: now - Duration::from_secs(1),
                ttl_seconds: 300,
                offline: false,
            });
            if index == 100 {
                let evicted = cache.lookup_dns(ip);
                assert_eq!(evicted.dns_candidate_count, 0);
                assert!(evicted.dns_candidates.is_empty());
                assert!(evicted.hostname.is_none() && evicted.dns_incomplete);
            }
        }
        let evidence = cache.lookup_dns(ip);
        assert_eq!(evidence.dns_candidate_count, 1);
        assert_eq!(evidence.dns_candidates, ["alias-101.test"]);
        assert!(evidence.dns_incomplete);
        assert!(
            evidence.hostname.is_none() && evidence.source.is_none(),
            "an evicted, still-valid DNS candidate group was reported as one proven name"
        );
        assert!(cache.dns_entries + cache.by_flow.len() <= 100);
    }

    #[test]
    fn dns_eviction_uncertainty_survives_reinsertion_and_keeps_retained_groups_usable() {
        let now = SystemTime::now();
        let shared = "192.0.2.10".parse().unwrap();
        let retained = "192.0.2.20".parse().unwrap();
        let other = "192.0.2.30".parse().unwrap();
        let mut cache = DomainCache::with_max_entries(2);
        let mapping = |ip, hostname: &str, age, ttl_seconds| PcapMsg::DnsMapping {
            ip,
            hostname: hostname.to_string(),
            captured_at: now - Duration::from_secs(age),
            ttl_seconds,
            offline: false,
        };
        for name in ["original.test", "alternate.test"] {
            cache.apply_msg(mapping(shared, name, 20, 60));
        }
        cache.apply_msg(mapping(retained, "retained.test", 1, 300));
        let retained_evidence = cache.lookup_dns(retained);
        assert_eq!(retained_evidence.hostname.as_deref(), Some("retained.test"));
        assert!(!retained_evidence.dns_incomplete);
        cache.apply_msg(mapping(shared, "replacement.test", 5, 10));
        assert!(cache.lookup_dns(shared).hostname.is_none());

        // Evict the incomplete group again. Its short-lived replacement must
        // not erase the uncertainty from the original, longer-lived aliases.
        cache.apply_msg(mapping(other, "other.test", 0, 300));
        assert!(!cache.by_ip.contains_key(&shared));
        cache.apply_msg(mapping(shared, "last.test", 0, 300));
        let evidence = cache.lookup_dns(shared);
        assert_eq!(evidence.dns_candidates, ["last.test"]);
        assert!(evidence.dns_incomplete);
        assert!(evidence.hostname.is_none() && evidence.source.is_none());
        assert!(cache.dns_entries + cache.by_flow.len() <= 2);
    }

    #[test]
    fn dns_eviction_recovers_at_expiry_without_refresh_or_zero_ttl_erasing_omissions() {
        let now = SystemTime::now();
        let shared = "192.0.2.10".parse().unwrap();
        let retained = "192.0.2.20".parse().unwrap();
        let mut cache = DomainCache::with_max_entries(2);
        let mapping = |ip, hostname: &str, age, ttl_seconds| PcapMsg::DnsMapping {
            ip,
            hostname: hostname.to_string(),
            captured_at: now - Duration::from_secs(age),
            ttl_seconds,
            offline: false,
        };
        // The older capture has a later expiry: the horizon must compare TTLs,
        // not simply keep the most recently captured discarded record.
        cache.apply_msg(mapping(shared, "long-lived.test", 20, 40));
        cache.apply_msg(mapping(shared, "short-lived.test", 10, 15));
        cache.apply_msg(mapping(retained, "retained.test", 1, 300));
        cache.apply_msg(mapping(shared, "replacement.test", 1, 300));
        assert!(cache.lookup_dns(shared).dns_incomplete);

        // Removing the sole retained alias does not prove the discarded names
        // disappeared. Nor do a strictly later refresh or an expired answer.
        cache.apply_msg(mapping(shared, "replacement.test", 1, 0));
        assert!(!cache.by_ip.contains_key(&shared));
        cache.apply_msg(mapping(shared, "replacement.test", 0, 300));
        cache.apply_msg(mapping(shared, "replacement.test", 600, 300));
        let before_expiry = cache.dns_evidence(shared, now + Duration::from_secs(19));
        assert!(before_expiry.dns_incomplete && before_expiry.hostname.is_none());
        assert_eq!(before_expiry.dns_candidates, ["replacement.test"]);

        // All omitted names have expired exactly at this boundary. A valid
        // retained name can now supply host-IP evidence again without recapture.
        let at_expiry = cache.dns_evidence(shared, now + Duration::from_secs(20));
        assert!(!at_expiry.dns_incomplete);
        assert_eq!(at_expiry.hostname.as_deref(), Some("replacement.test"));
        assert_eq!(at_expiry.source, Some(DomainSource::Dns));
        assert_eq!(at_expiry.scope, "host-ip");

        // Moving the wall clock backwards cannot establish the expiry of
        // omitted candidates, even though future retained captures are unusable.
        let backwards = cache.dns_evidence(shared, now - Duration::from_secs(30));
        assert!(backwards.dns_incomplete && backwards.hostname.is_none());
        assert!(backwards.dns_candidates.is_empty());
    }

    #[test]
    fn dns_eviction_keeps_exact_sni_with_incomplete_mapped_ip_candidates() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let mapped = "::ffff:192.0.2.10".parse().unwrap();
        let tuple = flow(ip, 443, 40001);
        let mut cache = DomainCache::with_max_entries(2);
        for hostname in ["first.test", "second.test", "third.test", "retained.test"] {
            cache.apply_msg(PcapMsg::DnsMapping {
                ip,
                hostname: hostname.to_string(),
                captured_at: now - Duration::from_secs(1),
                ttl_seconds: 300,
                offline: false,
            });
        }
        cache.apply_msg(PcapMsg::SniMapping {
            flow: tuple,
            hostname: "actual.test".to_string(),
            captured_at: now,
            offline: false,
        });
        let evidence = cache.lookup(tuple, 1, UNIX_EPOCH);
        assert_eq!(evidence.hostname.as_deref(), Some("actual.test"));
        assert_eq!(evidence.source, Some(DomainSource::Sni));
        assert_eq!(evidence.scope, "socket-tuple");
        assert_eq!(evidence.dns_candidates, ["retained.test"]);
        assert!(evidence.dns_incomplete);
        let dns = cache.lookup_dns(mapped);
        assert_eq!(dns.dns_candidate_count, 1);
        assert!(dns.dns_incomplete && dns.hostname.is_none());
        assert!(cache.dns_entries + cache.by_flow.len() <= 2);
    }

    #[test]
    fn sni_provenance_retains_conflict_time_independently_of_dns_and_mapped_addresses() {
        let now = SystemTime::now();
        let dns_at = now - Duration::from_secs(20);
        let sni_at = now - Duration::from_secs(10);
        let first_seen = now - Duration::from_secs(15);
        let last_seen = now - Duration::from_secs(5);
        let native = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mapped = FlowKey {
            local_ip: "::ffff:127.0.0.1".parse().unwrap(),
            remote_ip: "::ffff:192.0.2.10".parse().unwrap(),
            ..native
        };
        let mut cache = DomainCache::with_max_entries(100);
        cache.insert_dns(
            native.remote_ip,
            "fallback.test".to_string(),
            dns_at,
            300,
            false,
        );
        for hostname in ["first.test", "second.test"] {
            cache.insert_sni(native, hostname.to_string(), sni_at, true);
        }
        for tuple in [native, mapped] {
            let historical = cache.lookup_observed(tuple, 11, first_seen, last_seen);
            let live = cache.lookup(tuple, 11, first_seen);
            for evidence in [historical, live] {
                assert_eq!(evidence.hostname.as_deref(), Some("fallback.test"));
                assert_eq!(evidence.source, Some(DomainSource::Dns));
                assert_eq!(evidence.scope, "host-ip");
                assert_eq!(evidence.captured_at, Some(dns_at));
                assert!(!evidence.offline);
                assert!(evidence.sni_ambiguous);
                assert_eq!(evidence.sni_captured_at, Some(sni_at));
            }
        }
        for evidence in [
            cache.lookup_dns(mapped.remote_ip),
            cache.lookup_dns_observed(native.remote_ip, last_seen),
        ] {
            assert!(!evidence.sni_ambiguous);
            assert!(evidence.sni_captured_at.is_none());
        }

        let fresh_at = now - Duration::from_secs(2);
        cache.insert_sni(mapped, "fresh.test".to_string(), fresh_at, false);
        let fresh = cache.lookup(native, 11, first_seen);
        assert_eq!(fresh.hostname.as_deref(), Some("fresh.test"));
        assert_eq!(fresh.source, Some(DomainSource::Sni));
        assert_eq!(fresh.captured_at, Some(fresh_at));
        assert_eq!(fresh.sni_captured_at, Some(fresh_at));
        assert!(!fresh.sni_ambiguous);
        let earlier = cache.lookup_observed(mapped, 11, first_seen, last_seen);
        assert_eq!(earlier.source, Some(DomainSource::Dns));
        assert!(earlier.sni_captured_at.is_none() && !earlier.sni_ambiguous);
        let current = cache.lookup_observed(mapped, 11, first_seen, fresh_at);
        assert_eq!(current.source, Some(DomainSource::Sni));
        assert_eq!(current.sni_captured_at, Some(fresh_at));
    }

    #[test]
    fn sni_provenance_omits_conflicts_outside_capture_floor_clock_and_ttl_bounds() {
        let now = SystemTime::now();
        let dns_at = now - Duration::from_secs(20);
        let sni_at = now - Duration::from_secs(10);
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        for invalid in ["caller-floor", "record-floor", "expired", "future"] {
            let mut cache = DomainCache::with_max_entries(100);
            cache.insert_dns(
                tuple.remote_ip,
                "fallback.test".to_string(),
                dns_at,
                300,
                false,
            );
            for hostname in ["first.test", "second.test"] {
                cache.insert_sni(tuple, hostname.to_string(), sni_at, false);
            }
            let mut floor = UNIX_EPOCH;
            let record = cache.by_flow.get_mut(&tuple).unwrap();
            match invalid {
                "caller-floor" => floor = sni_at + Duration::from_nanos(1),
                "record-floor" => record.not_before = Some(sni_at + Duration::from_nanos(1)),
                "expired" => record.mapping.as_mut().unwrap().ttl = Duration::from_secs(1),
                "future" => {
                    // Simulate a backwards clock after the capture was accepted.
                    record.mapping.as_mut().unwrap().captured_at = now + Duration::from_secs(60);
                }
                _ => unreachable!(),
            }
            if invalid == "expired" {
                let earlier =
                    cache.lookup_observed(tuple, 11, floor, sni_at + Duration::from_millis(500));
                assert!(earlier.sni_ambiguous);
                assert_eq!(earlier.sni_captured_at, Some(sni_at));
            }
            let historical = cache.lookup_observed(tuple, 11, floor, now - Duration::from_secs(1));
            let live = cache.lookup(tuple, 11, floor);
            for evidence in [historical, live] {
                assert_eq!(evidence.hostname.as_deref(), Some("fallback.test"));
                assert_eq!(evidence.source, Some(DomainSource::Dns));
                assert_eq!(evidence.captured_at, Some(dns_at));
                assert!(!evidence.sni_ambiguous, "invalid={invalid}");
                assert!(evidence.sni_captured_at.is_none(), "invalid={invalid}");
            }
        }
    }

    #[test]
    fn sni_provenance_never_carries_a_different_inodes_conflict() {
        let now = SystemTime::now();
        let captured_at = now - Duration::from_secs(10);
        let native = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mapped = FlowKey {
            local_ip: "::ffff:127.0.0.1".parse().unwrap(),
            remote_ip: "::ffff:192.0.2.10".parse().unwrap(),
            ..native
        };
        let mut cache = DomainCache::with_max_entries(100);
        for hostname in ["first.test", "second.test"] {
            cache.insert_sni(native, hostname.to_string(), captured_at, false);
        }
        let bound = cache.lookup(native, 11, UNIX_EPOCH);
        assert!(bound.sni_ambiguous);
        assert_eq!(bound.sni_captured_at, Some(captured_at));
        let other = cache.lookup_observed(mapped, 22, UNIX_EPOCH, now);
        assert!(other.sni_captured_at.is_none() && !other.sni_ambiguous);
        assert_eq!(cache.by_flow[&native].inode, Some(11));
        assert!(cache.by_flow[&native].ambiguous);

        let replacement = cache.lookup(mapped, 22, UNIX_EPOCH);
        assert!(replacement.sni_captured_at.is_none() && !replacement.sni_ambiguous);
        let old = cache.lookup_observed(native, 11, UNIX_EPOCH, now);
        assert!(old.sni_captured_at.is_none() && !old.sni_ambiguous);
        assert_eq!(cache.by_flow[&native].inode, Some(22));
    }

    #[test]
    fn historical_sni_recovers_delayed_mapped_evidence_without_binding() {
        let now = SystemTime::now();
        let captured_at = now - Duration::from_secs(3);
        let first_seen = now - Duration::from_secs(5);
        let last_seen = now - Duration::from_secs(1);
        let native = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mapped = FlowKey {
            local_ip: "::ffff:127.0.0.1".parse().unwrap(),
            remote_ip: "::ffff:192.0.2.10".parse().unwrap(),
            ..native
        };
        let mut cache = DomainCache::with_max_entries(100);
        cache.insert_dns(
            native.remote_ip,
            "fallback.test".to_string(),
            first_seen,
            300,
            false,
        );
        // Reassembly or queue delivery completes after the socket's final
        // observation, while its original first-byte capture is inside it.
        cache.insert_sni(native, "DELAYED.test".to_string(), captured_at, true);
        let record_seen = cache.by_flow[&native].last_seen;
        let last_cleanup = cache.last_cleanup;
        for tuple in [native, mapped] {
            let evidence = cache.lookup_observed(tuple, 11, first_seen, last_seen);
            assert_eq!(evidence.hostname.as_deref(), Some("delayed.test"));
            assert_eq!(evidence.source, Some(DomainSource::Sni));
            assert_eq!(evidence.scope, "socket-tuple");
            assert_eq!(evidence.captured_at, Some(captured_at));
            assert!(evidence.offline);
            assert_eq!(evidence.dns_candidates, ["fallback.test"]);
            assert!(!evidence.dns_incomplete && !evidence.sni_ambiguous);
        }
        let boundary = cache.lookup_observed(native, 11, captured_at, captured_at);
        assert_eq!(boundary.source, Some(DomainSource::Sni));
        for (first, last) in [
            (captured_at + Duration::from_nanos(1), last_seen),
            (first_seen, captured_at - Duration::from_nanos(1)),
        ] {
            let evidence = cache.lookup_observed(native, 11, first, last);
            assert_eq!(evidence.hostname.as_deref(), Some("fallback.test"));
            assert_eq!(evidence.source, Some(DomainSource::Dns));
            assert!(!evidence.sni_ambiguous);
        }
        let record = &cache.by_flow[&native];
        assert!(record.inode.is_none() && record.not_before.is_none());
        assert_eq!(record.last_seen, record_seen);
        assert_eq!(cache.last_cleanup, last_cleanup);
        assert_eq!(cache.by_flow.len(), 1);
        assert_eq!(cache.dns_entries, 1);
    }

    #[test]
    fn historical_sni_rejects_other_inodes_and_post_observation_tuple_evidence() {
        let now = SystemTime::now();
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mut cache = DomainCache::with_max_entries(100);
        cache.insert_sni(
            tuple,
            "bound.test".to_string(),
            now - Duration::from_secs(10),
            false,
        );
        assert_eq!(
            cache.lookup(tuple, 22, UNIX_EPOCH).source,
            Some(DomainSource::Sni)
        );
        let record_seen = cache.by_flow[&tuple].last_seen;
        let last_seen = now - Duration::from_secs(2);
        let other = cache.lookup_observed(tuple, 11, UNIX_EPOCH, last_seen);
        assert!(other.hostname.is_none() && !other.sni_ambiguous);
        assert_eq!(cache.by_flow[&tuple].inode, Some(22));
        assert_eq!(cache.by_flow[&tuple].last_seen, record_seen);
        assert_eq!(cache.by_flow[&tuple].not_before, Some(UNIX_EPOCH));
        assert_eq!(
            cache.by_flow[&tuple].mapping.as_ref().unwrap().hostname,
            "bound.test"
        );

        // The cache may still carry the old binding when a new tuple user
        // supplies another ClientHello. Even that matching inode is insufficient
        // to claim packets captured after this socket was last observed.
        cache.insert_sni(
            tuple,
            "replacement.test".to_string(),
            now - Duration::from_secs(1),
            false,
        );
        for inode in [11, 22] {
            let evidence = cache.lookup_observed(tuple, inode, UNIX_EPOCH, last_seen);
            assert!(evidence.hostname.is_none() && !evidence.sni_ambiguous);
        }
        assert_eq!(cache.by_flow[&tuple].inode, Some(22));
        assert_eq!(cache.by_flow[&tuple].not_before, Some(UNIX_EPOCH));
        assert_eq!(
            cache.lookup(tuple, 22, UNIX_EPOCH).hostname.as_deref(),
            Some("replacement.test"),
            "retrospective reconciliation damaged the live socket's evidence"
        );
    }

    #[test]
    fn historical_sni_conflict_and_retirement_guards_follow_capture_bounds() {
        let now = SystemTime::now();
        let captured_at = now - Duration::from_secs(3);
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mut cache = DomainCache::with_max_entries(100);
        cache.insert_dns(
            tuple.remote_ip,
            "fallback.test".to_string(),
            now - Duration::from_secs(5),
            300,
            false,
        );
        for hostname in ["first.test", "second.test", "first.test"] {
            cache.insert_sni(tuple, hostname.to_string(), captured_at, false);
        }
        let evidence = cache.lookup_observed(tuple, 11, UNIX_EPOCH, now);
        assert_eq!(evidence.hostname.as_deref(), Some("fallback.test"));
        assert_eq!(evidence.source, Some(DomainSource::Dns));
        assert!(evidence.sni_ambiguous);
        let earlier =
            cache.lookup_observed(tuple, 11, UNIX_EPOCH, captured_at - Duration::from_nanos(1));
        assert!(!earlier.sni_ambiguous);
        assert_eq!(earlier.source, Some(DomainSource::Dns));

        cache.lookup(tuple, 22, UNIX_EPOCH);
        let last_binding = cache.by_flow[&tuple].last_seen;
        let other = cache.lookup_observed(tuple, 11, UNIX_EPOCH, now);
        assert!(!other.sni_ambiguous);
        assert_eq!(other.source, Some(DomainSource::Dns));
        let retired_at = now - Duration::from_secs(2);
        cache.retire_flow(tuple, 22, retired_at);
        cache.insert_sni(tuple, "late-old.test".to_string(), captured_at, false);
        let retired = cache.lookup_observed(tuple, 22, UNIX_EPOCH, now);
        assert_eq!(retired.source, Some(DomainSource::Dns));
        assert!(!retired.sni_ambiguous);
        assert!(cache.by_flow[&tuple].mapping.is_none());
        assert!(cache.by_flow[&tuple].inode.is_none());
        assert_eq!(
            cache.by_flow[&tuple].not_before,
            Some(retired_at.max(last_binding))
        );
    }

    #[test]
    fn historical_evidence_uses_observation_ttl_without_cleanup_or_future_windows() {
        let now = SystemTime::now();
        let captured_at = now - Duration::from_secs(30);
        let tuple = flow("192.0.2.10".parse().unwrap(), 443, 40001);
        let mut cache = DomainCache::with_max_entries(100);
        cache.insert_dns(
            tuple.remote_ip,
            "dns.test".to_string(),
            captured_at,
            300,
            false,
        );
        cache.insert_sni(tuple, "sni.test".to_string(), captured_at, false);
        // Simulate retained entries expiring between the last observation and
        // reconciliation, without wall-clock sleeps or actual cache cleanup.
        cache
            .by_ip
            .get_mut(&tuple.remote_ip)
            .unwrap()
            .names
            .get_mut("dns.test")
            .unwrap()
            .ttl = Duration::from_secs(10);
        cache
            .by_flow
            .get_mut(&tuple)
            .unwrap()
            .mapping
            .as_mut()
            .unwrap()
            .ttl = Duration::from_secs(10);
        cache.last_cleanup = now - Duration::from_secs(120);
        let last_cleanup = cache.last_cleanup;
        let within_ttl = captured_at + Duration::from_secs(9);
        let expired_at = captured_at + Duration::from_secs(10);
        assert_eq!(
            cache
                .lookup_observed(tuple, 11, captured_at, within_ttl)
                .source,
            Some(DomainSource::Sni)
        );
        assert_eq!(
            cache
                .lookup_dns_observed(tuple.remote_ip, within_ttl)
                .source,
            Some(DomainSource::Dns)
        );
        let expired = cache.lookup_observed(tuple, 11, captured_at, expired_at);
        assert!(expired.hostname.is_none() && expired.dns_candidates.is_empty());
        assert!(!expired.sni_ambiguous);
        assert!(
            cache
                .lookup_observed(tuple, 11, expired_at, within_ttl)
                .hostname
                .is_none()
        );
        let future = now + Duration::from_secs(60);
        assert!(
            cache
                .lookup_observed(tuple, 11, captured_at, future)
                .hostname
                .is_none()
        );
        assert!(
            cache
                .lookup_dns_observed(tuple.remote_ip, future)
                .hostname
                .is_none()
        );
        assert_eq!(cache.last_cleanup, last_cleanup);
        assert_eq!(cache.by_flow.len(), 1);
        assert_eq!(cache.dns_entries, 1);
    }

    #[test]
    fn historical_dns_excludes_later_candidates_without_inventing_uniqueness() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let mut cache = DomainCache::with_max_entries(100);
        cache.insert_dns(
            ip,
            "earlier.test".to_string(),
            now - Duration::from_secs(20),
            300,
            false,
        );
        cache.insert_dns(
            ip,
            "later.test".to_string(),
            now - Duration::from_secs(1),
            300,
            false,
        );
        let evidence = cache.lookup_dns_observed(ip, now - Duration::from_secs(10));
        assert_eq!(evidence.dns_candidates, ["earlier.test"]);
        assert_eq!(evidence.dns_candidate_count, 1);
        assert_eq!(evidence.scope, "host-ip");
        assert!(evidence.dns_incomplete && evidence.hostname.is_none());
        assert!(evidence.source.is_none() && evidence.captured_at.is_none());
        let current = cache.lookup_dns(ip);
        assert_eq!(current.dns_candidate_count, 2);
        assert!(!current.dns_incomplete);
    }

    #[test]
    fn historical_dns_remembers_refresh_and_zero_ttl_history_without_changing_live_answers() {
        let now = SystemTime::now();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        let captured_at = now - Duration::from_secs(20);
        let changed_at = now - Duration::from_secs(5);
        for ttl in [0, 300] {
            let mut cache = DomainCache::with_max_entries(100);
            for hostname in ["retained.test", "changed.test"] {
                cache.insert_dns(ip, hostname.to_string(), captured_at, 300, false);
            }
            cache.insert_dns(mapped, "changed.test".to_string(), changed_at, ttl, false);
            assert_eq!(cache.dns_history_lost_at, Some(changed_at));
            for address in [ip, mapped] {
                let earlier = cache.lookup_dns_observed(address, now - Duration::from_secs(10));
                assert_eq!(earlier.dns_candidates, ["retained.test"]);
                assert_eq!(earlier.dns_candidate_count, 1);
                assert!(earlier.dns_incomplete && earlier.hostname.is_none());
                let later = cache.lookup_dns_observed(address, changed_at + Duration::from_secs(1));
                assert!(!later.dns_incomplete);
                let current = cache.lookup_dns(address);
                assert!(!current.dns_incomplete);
                if ttl == 0 {
                    assert_eq!(current.hostname.as_deref(), Some("retained.test"));
                    assert_eq!(later.hostname.as_deref(), Some("retained.test"));
                } else {
                    assert!(current.hostname.is_none() && later.hostname.is_none());
                    assert_eq!(current.dns_candidate_count, 2);
                    assert_eq!(later.dns_candidate_count, 2);
                }
            }
        }
    }

    #[test]
    fn expired_dns_revision_survives_delayed_positives_and_allows_fresh_evidence() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let mapped = "::ffff:192.0.2.10".parse().unwrap();
        let earlier = now - Duration::from_secs(20);
        let revision = now - Duration::from_secs(10);
        for ttl in [0, 1] {
            for initial in [false, true] {
                let mut cache = DomainCache::with_max_entries(8);
                if initial {
                    cache.insert_dns(ip, "delayed.test".into(), earlier, 300, false);
                }
                cache.insert_dns(ip, "Delayed.Test".into(), revision, ttl, false);
                cache.insert_dns(mapped, "delayed.test".into(), earlier, 300, false);
                assert_eq!(cache.lookup_dns(ip).dns_candidate_count, 0);
                cache.insert_dns(ip, "unrelated.test".into(), earlier, 300, false);
                assert_eq!(
                    cache.lookup_dns(mapped).hostname.as_deref(),
                    Some("unrelated.test")
                );
                assert!(cache.lookup_dns_observed(ip, earlier).dns_incomplete);
                cache.insert_dns(ip, "delayed.test".into(), now, 300, false);
                cache.insert_dns(ip, "delayed.test".into(), revision, 0, false);
                assert_eq!(
                    cache.lookup_dns(ip).dns_candidates,
                    ["delayed.test", "unrelated.test"]
                );
                assert!(cache.dns_removed.is_empty());
            }
        }
    }

    #[test]
    fn equal_time_dns_revisions_keep_shortest_ttl_and_replay_provenance() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let mapped = "::ffff:192.0.2.10".parse().unwrap();
        let captured_at = now - Duration::from_secs(10);
        for (updates, expected_offline, history_lost) in [
            ([(120, false), (60, true)], true, true),
            ([(60, true), (120, false)], true, true),
            ([(60, false), (60, false)], false, false),
            ([(60, false), (60, true)], true, true),
            ([(60, true), (60, false)], true, true),
        ] {
            let mut cache = DomainCache::with_max_entries(8);
            for (address, (ttl_seconds, offline)) in [ip, mapped].into_iter().zip(updates) {
                cache.apply_msg(PcapMsg::DnsMapping {
                    ip: address,
                    hostname: "Equal.Test".into(),
                    captured_at,
                    ttl_seconds,
                    offline,
                });
            }
            let record = &cache.by_ip[&ip].names["equal.test"];
            assert_eq!(record.ttl, Duration::from_secs(60));
            assert_eq!(record.offline, expected_offline);
            assert_eq!(record.captured_at, captured_at);
            let valid = cache.dns_evidence(ip, captured_at + Duration::from_secs(59));
            assert_eq!(valid.hostname.as_deref(), Some("equal.test"));
            assert_eq!(valid.offline, expected_offline);
            let expired = cache.dns_evidence(mapped, captured_at + Duration::from_secs(60));
            assert_eq!(expired.dns_candidate_count, 0);
            assert!(expired.hostname.is_none());
            assert_eq!(
                cache.lookup_dns_observed(ip, captured_at).dns_incomplete,
                history_lost
            );
            assert_eq!(cache.dns_entries, 1);
            assert_eq!(cache.dns_age.len(), 1);
            assert!(
                cache
                    .dns_age
                    .contains(&(captured_at, ip, "equal.test".into()))
            );
            assert!(cache.dns_removed.is_empty());

            let fresh = now - Duration::from_secs(1);
            cache.insert_dns(ip, "equal.test".into(), fresh, 90, false);
            let current = cache.lookup_dns(mapped);
            assert_eq!(current.hostname.as_deref(), Some("equal.test"));
            assert_eq!(current.captured_at, Some(fresh));
            assert!(!current.offline && !current.dns_incomplete);
            assert_eq!(
                cache.by_ip[&ip].names["equal.test"].ttl,
                Duration::from_secs(90)
            );
            assert_eq!(cache.dns_age.len(), 1);
            assert!(cache.dns_age.contains(&(fresh, ip, "equal.test".into())));
        }
    }

    #[test]
    fn equal_time_dns_withdrawals_and_expired_revisions_cannot_be_revived() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let mapped = "::ffff:192.0.2.10".parse().unwrap();
        let captured_at = now - Duration::from_secs(10);
        for short_ttl in [0, 5] {
            for updates in [[short_ttl, 300], [300, short_ttl]] {
                let mut cache = DomainCache::with_max_entries(8);
                cache.insert_dns(ip, "retained.test".into(), captured_at, 300, false);
                for (address, ttl) in [ip, mapped].into_iter().zip(updates) {
                    cache.insert_dns(address, "Revision.Test".into(), captured_at, ttl, false);
                }
                // A further duplicate must not revive the discarded revision,
                // whether the shorter answer was withdrawn or already expired.
                cache.insert_dns(mapped, "revision.test".into(), captured_at, 300, false);
                let current = cache.lookup_dns(ip);
                assert_eq!(current.hostname.as_deref(), Some("retained.test"));
                assert_eq!(current.dns_candidate_count, 1);
                assert!(!current.dns_incomplete);
                let historical = cache.lookup_dns_observed(mapped, captured_at);
                assert!(historical.dns_incomplete && historical.hostname.is_none());
                assert_eq!(
                    cache
                        .dns_removed
                        .get(&(ip, "revision.test".into()))
                        .map(|guard| guard.captured_at),
                    Some(captured_at)
                );
                assert_eq!(cache.dns_entries, 1);
                assert_eq!(cache.dns_age.len(), 1);

                let fresh = now - Duration::from_secs(1);
                cache.insert_dns(ip, "revision.test".into(), fresh, 300, false);
                cache.insert_dns(ip, "revision.test".into(), captured_at, 0, false);
                let current = cache.lookup_dns(mapped);
                assert_eq!(current.dns_candidates, ["retained.test", "revision.test"]);
                assert!(!current.dns_incomplete);
                assert_eq!(cache.by_ip[&ip].names["revision.test"].captured_at, fresh);
                assert!(cache.dns_removed.is_empty());
                assert_eq!(cache.dns_entries, 2);
                assert_eq!(cache.dns_age.len(), 2);
            }
        }
    }

    #[test]
    fn equal_time_dns_revision_guard_remains_effective_after_budget_collapse() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let captured_at = now - Duration::from_secs(10);
        let mut cache = DomainCache::with_max_entries(1);
        cache.insert_dns(ip, "withdrawn.test".into(), captured_at, 0, false);
        cache.insert_dns(ip, "retained.test".into(), now, 300, false);
        assert!(cache.dns_removed.is_empty());
        assert_eq!(
            cache.dns_removed_floor.map(|guard| guard.captured_at),
            Some(captured_at)
        );
        cache.insert_dns(ip, "withdrawn.test".into(), captured_at, 300, false);
        let current = cache.lookup_dns(ip);
        assert_eq!(current.dns_candidates, ["retained.test"]);
        assert_eq!(current.dns_candidate_count, 1);
        assert!(current.dns_incomplete && current.hostname.is_none());
        assert!(cache.lookup_dns_observed(ip, captured_at).dns_incomplete);
        assert_eq!(cache.dns_age.len(), 1);
        assert_eq!(
            cache.dns_entries + cache.by_flow.len() + cache.dns_removed.len(),
            1
        );
    }

    #[test]
    fn equal_time_dns_eviction_recovery_keeps_bounded_lifetimes_and_indexes() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let other = "192.0.2.20".parse().unwrap();
        let captured_at = now - Duration::from_secs(10);
        for restored in ["a-evicted.test", "z-evicted.test"] {
            let mut cache = DomainCache::with_max_entries(3);
            for hostname in ["a-evicted.test", "z-evicted.test"] {
                cache.insert_dns(ip, hostname.into(), captured_at, 60, true);
            }
            cache.insert_dns(other, "pressure.test".into(), now, 300, false);
            cache.insert_dns(other, "more-pressure.test".into(), now, 300, false);
            assert!(!cache.by_ip.contains_key(&ip));
            assert!(
                !cache
                    .dns_removed
                    .contains_key(&(ip, "a-evicted.test".into()))
            );
            assert!(
                cache
                    .dns_removed
                    .contains_key(&(ip, "z-evicted.test".into()))
            );
            cache.insert_dns(ip, restored.into(), captured_at, 120, false);
            // Same-time live eviction may recover as incomplete evidence. It
            // cannot extend the original sixty-second lifetime or claim live
            // provenance, even if its exact guard was collapsed by pressure.
            let record = &cache.by_ip[&ip].names[restored];
            assert_eq!(record.ttl, Duration::from_secs(60));
            assert!(record.offline);
            let current = cache.lookup_dns(ip);
            assert_eq!(current.dns_candidates, [restored]);
            assert!(current.dns_incomplete && current.hostname.is_none());
            assert_eq!(
                cache
                    .dns_evidence(ip, captured_at + Duration::from_secs(60))
                    .dns_candidate_count,
                0
            );
            assert_eq!(cache.dns_age.len(), cache.dns_entries);
            assert!(cache.dns_entries + cache.by_flow.len() + cache.dns_removed.len() <= 3);
        }
    }

    #[test]
    fn forgotten_dns_revision_cannot_restore_a_stale_candidate_under_pressure() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let earlier = now - Duration::from_secs(20);
        let revision = now - Duration::from_secs(10);
        let mut cache = DomainCache::with_max_entries(1);
        cache.insert_dns(ip, "withdrawn.test".into(), revision, 0, false);
        cache.insert_dns(ip, "retained.test".into(), now, 300, false);
        assert_eq!(
            cache.lookup_dns(ip).hostname.as_deref(),
            Some("retained.test")
        );
        assert!(cache.dns_removed.is_empty());
        assert_eq!(
            cache.dns_removed_floor.map(|guard| guard.captured_at),
            Some(revision)
        );
        cache.insert_dns(ip, "withdrawn.test".into(), earlier, 300, false);
        let current = cache.lookup_dns(ip);
        assert_eq!(current.dns_candidates, ["retained.test"]);
        assert!(current.dns_incomplete && current.hostname.is_none());
        assert_eq!(
            cache.dns_entries + cache.by_flow.len() + cache.dns_removed.len(),
            1
        );
    }

    #[test]
    fn historical_dns_accounts_for_answers_already_expired_when_delivered() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let captured_at = now - Duration::from_secs(20);
        let mut cache = DomainCache::with_max_entries(100);
        cache.insert_dns(ip, "retained.test".to_string(), captured_at, 300, false);
        cache.insert_dns(ip, "delayed.test".to_string(), captured_at, 15, false);
        let expires_at = captured_at + Duration::from_secs(15);
        assert_eq!(cache.dns_history_lost_at, Some(expires_at));
        let earlier = cache.lookup_dns_observed(ip, now - Duration::from_secs(10));
        assert_eq!(earlier.dns_candidates, ["retained.test"]);
        assert!(earlier.dns_incomplete && earlier.hostname.is_none());
        let later = cache.lookup_dns_observed(ip, expires_at + Duration::from_secs(1));
        assert!(!later.dns_incomplete);
        assert_eq!(later.hostname.as_deref(), Some("retained.test"));
        assert_eq!(cache.dns_entries, 1);
    }

    #[test]
    fn historical_dns_cleanup_cannot_erase_earlier_ambiguity() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let captured_at = now - Duration::from_secs(30);
        let last_seen = now - Duration::from_secs(15);
        let mut cache = DomainCache::with_max_entries(100);
        for hostname in ["retained.test", "expired.test"] {
            cache.insert_dns(ip, hostname.to_string(), captured_at, 300, false);
        }
        cache
            .by_ip
            .get_mut(&ip)
            .unwrap()
            .names
            .get_mut("expired.test")
            .unwrap()
            .ttl = Duration::from_secs(20);
        let before = cache.lookup_dns_observed(ip, last_seen);
        assert_eq!(before.dns_candidate_count, 2);
        assert!(!before.dns_incomplete && before.hostname.is_none());
        cache.last_cleanup = now - Duration::from_secs(61);
        cache.maybe_cleanup(now);
        let after = cache.lookup_dns_observed(ip, last_seen);
        assert_eq!(after.dns_candidates, ["retained.test"]);
        assert!(after.dns_incomplete && after.hostname.is_none());
        assert_eq!(cache.dns_history_lost_at, Some(now));
        let current = cache.lookup_dns(ip);
        assert_eq!(current.hostname.as_deref(), Some("retained.test"));
        assert!(!current.dns_incomplete);
        // A delayed long-lived version of the name removed by lazy cleanup
        // cannot turn the current answer ambiguous again.
        cache.insert_dns(
            ip,
            "expired.test".to_string(),
            captured_at - Duration::from_secs(1),
            300,
            false,
        );
        assert_eq!(cache.lookup_dns(ip).dns_candidates, ["retained.test"]);
    }

    #[test]
    fn historical_dns_reinsertion_retains_uncertainty_after_live_eviction_horizon() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let other = "192.0.2.20".parse().unwrap();
        let captured_at = now - Duration::from_secs(20);
        let mut cache = DomainCache::with_max_entries(2);
        for hostname in ["first.test", "second.test"] {
            cache.insert_dns(ip, hostname.to_string(), captured_at, 300, false);
        }
        // Both names were valid at last_seen but expire before the group is
        // evicted. A later group consequently inherits no live TTL uncertainty.
        for mapping in cache.by_ip.get_mut(&ip).unwrap().names.values_mut() {
            mapping.ttl = Duration::from_secs(10);
        }
        cache.insert_dns(
            other,
            "other.test".to_string(),
            now - Duration::from_secs(5),
            300,
            false,
        );
        assert!(!cache.by_ip.contains_key(&ip));
        assert!(!cache.dns_evicted.unwrap().active(now));
        cache.insert_dns(
            ip,
            "delayed.test".to_string(),
            now - Duration::from_secs(18),
            300,
            false,
        );
        assert!(cache.by_ip[&ip].incomplete.is_none());
        let current = cache.lookup_dns(ip);
        assert_eq!(current.hostname.as_deref(), Some("delayed.test"));
        assert!(!current.dns_incomplete);
        let historical = cache.lookup_dns_observed(ip, now - Duration::from_secs(15));
        assert_eq!(historical.dns_candidates, ["delayed.test"]);
        assert!(historical.dns_incomplete && historical.hostname.is_none());
        assert!(cache.dns_entries + cache.by_flow.len() <= 2);
    }

    #[test]
    fn historical_dns_clock_reversal_cannot_remove_or_reclassify_future_candidates() {
        let now = SystemTime::now();
        let ip = "192.0.2.10".parse().unwrap();
        let other = "192.0.2.20".parse().unwrap();
        let mut cache = DomainCache::with_max_entries(2);
        for hostname in ["earlier.test", "later.test"] {
            cache.insert_dns(
                ip,
                hostname.to_string(),
                now - Duration::from_secs(10),
                300,
                false,
            );
        }
        // Simulate time moving backwards after both captures were accepted.
        let later_capture = now + Duration::from_secs(60);
        cache
            .by_ip
            .get_mut(&ip)
            .unwrap()
            .names
            .get_mut("later.test")
            .unwrap()
            .captured_at = later_capture;
        cache
            .dns_age
            .remove(&(now - Duration::from_secs(10), ip, "later.test".to_string()));
        cache
            .dns_age
            .insert((later_capture, ip, "later.test".to_string()));
        cache.last_cleanup = now + Duration::from_secs(1);
        cache.maybe_cleanup(now);
        assert_eq!(cache.dns_entries, 2);
        assert!(cache.dns_history_lost_at.is_none());
        let during_reversal = cache.lookup_dns_observed(ip, now);
        assert_eq!(during_reversal.dns_candidates, ["earlier.test"]);
        assert!(during_reversal.dns_incomplete && during_reversal.hostname.is_none());
        assert!(
            cache
                .lookup_dns_observed(ip, later_capture)
                .hostname
                .is_none()
        );
        let after_recovery = cache.dns_evidence(ip, later_capture);
        assert_eq!(after_recovery.dns_candidate_count, 2);
        assert!(after_recovery.hostname.is_none());

        // Capacity limits still apply while the clock is behind. Forgetting the
        // future answer must protect its entire historical validity interval,
        // including if the IP is reinserted after its live TTL horizon expires.
        cache.insert_dns(other, "other.test".to_string(), now, 300, false);
        assert!(!cache.by_ip.contains_key(&ip));
        assert_eq!(
            cache.dns_history_lost_at,
            Some(later_capture + Duration::from_secs(300))
        );
        assert!(cache.dns_entries + cache.by_flow.len() <= 2);
        assert_eq!(
            cache.lookup_dns(other).hostname.as_deref(),
            Some("other.test")
        );
    }

    #[test]
    fn domain_cache_eviction_when_full() {
        // Create cache with small max_entries for testing
        let mut cache = DomainCache::with_max_entries(3);

        // Insert 4 entries - should trigger eviction
        for i in 0..4u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
            cache.apply_msg(PcapMsg::DnsMapping {
                ip,
                hostname: format!("host{}.example.com", i),
                captured_at: SystemTime::now(),
                ttl_seconds: 300,
                offline: false,
            });
            // Small sleep to ensure different timestamps
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // Total entries should be <= max_entries
        let latest_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let evidence = cache.lookup(flow(latest_ip, 443, 12345), 1, UNIX_EPOCH);
        assert_eq!(evidence.hostname.as_deref(), Some("host3.example.com"));
        assert_eq!(evidence.source, Some(DomainSource::Dns));
        assert_eq!(cache.dns_entries + cache.by_flow.len(), 3);
    }

    #[test]
    fn cache_age_indexes_do_not_retain_refresh_or_retirement_history() {
        let mut cache = DomainCache::with_max_entries(3);
        let now = SystemTime::now();
        let ip = "192.0.2.1".parse().unwrap();
        let tuple = flow(ip, 443, 40001);
        for refresh in 0..2048 {
            let captured_at = now - Duration::from_secs(3) + Duration::from_micros(refresh);
            cache.insert_dns(ip, "refresh.test".to_string(), captured_at, 300, false);
            // Neither an older deletion nor an exact duplicate may accumulate
            // age entries or remove the newer usable answer.
            cache.insert_dns(
                ip,
                "refresh.test".to_string(),
                captured_at - Duration::from_secs(1),
                0,
                false,
            );
            cache.insert_dns(ip, "refresh.test".to_string(), captured_at, 300, false);
            cache.insert_sni(tuple, "secure.test".to_string(), SystemTime::now(), false);
            assert_eq!(
                cache.lookup(tuple, 11, UNIX_EPOCH).hostname.as_deref(),
                Some("secure.test")
            );
            cache.retire_flow(tuple, 11, SystemTime::now());
            cache.insert_sni(tuple, "stale.test".to_string(), captured_at, false);
            assert_eq!(cache.dns_age.len(), 1);
            assert_eq!(cache.flow_age.len(), 1);
            assert_eq!(cache.by_flow.len() + cache.dns_entries, 2);
            assert!(cache.by_flow[&tuple].mapping.is_none());
        }
        assert_eq!(
            cache.lookup_dns(ip).hostname.as_deref(),
            Some("refresh.test")
        );
        cache.insert_dns(ip, "refresh.test".to_string(), SystemTime::now(), 0, false);
        assert!(cache.lookup_dns(ip).hostname.is_none());
        assert!(cache.dns_age.is_empty() && cache.by_ip.is_empty());

        // Cleanup must remove both retained records and their bounded indexes.
        cache.insert_dns(ip, "expiry.test".to_string(), now, 300, false);
        cache.maybe_cleanup(SystemTime::now() + Duration::from_secs(SNI_TTL_SECS + 1));
        assert!(cache.by_flow.is_empty() && cache.by_ip.is_empty());
        assert!(cache.dns_age.is_empty() && cache.flow_age.is_empty());
        assert_eq!(cache.dns_entries, 0);
        assert!(cache.sni_forgotten_before.is_some());
        assert!(cache.dns_history_lost_at.is_some());
    }

    #[test]
    fn cache_eviction_tracks_refreshed_names_whole_groups_and_live_flows() {
        let now = SystemTime::now();
        let shared = "192.0.2.1".parse().unwrap();
        let refreshed = "192.0.2.2".parse().unwrap();
        let next = "192.0.2.3".parse().unwrap();
        let tuple = flow(shared, 443, 40001);
        let mut cache = DomainCache::with_max_entries(3);
        for (ip, name, age) in [
            (shared, "old.test", 5),
            (refreshed, "refreshed.test", 4),
            (shared, "alias.test", 3),
        ] {
            cache.insert_dns(
                ip,
                name.to_string(),
                now - Duration::from_secs(age),
                300,
                false,
            );
        }
        cache.insert_sni(tuple, "secure.test".to_string(), now, false);
        assert!(!cache.by_ip.contains_key(&shared));
        assert_eq!(
            cache.dns_age.len(),
            1,
            "both evicted aliases must leave the index"
        );
        assert!(cache.lookup_dns(shared).dns_incomplete);
        assert_eq!(
            cache.lookup_dns(refreshed).hostname.as_deref(),
            Some("refreshed.test")
        );

        cache.insert_dns(refreshed, "refreshed.test".to_string(), now, 300, false);
        cache.insert_dns(
            next,
            "next.test".to_string(),
            now - Duration::from_secs(2),
            300,
            false,
        );
        cache.insert_dns(
            shared,
            "new.test".to_string(),
            now - Duration::from_secs(1),
            300,
            false,
        );
        assert!(
            !cache.by_ip.contains_key(&next),
            "refresh must retire the old eviction age"
        );
        assert_eq!(
            cache.lookup_dns(refreshed).hostname.as_deref(),
            Some("refreshed.test")
        );
        assert!(cache.lookup_dns(shared).dns_incomplete);
        assert!(cache.lookup_dns(shared).hostname.is_none());
        assert_eq!(cache.dns_age.len() + cache.flow_age.len(), 3);
        assert_eq!(
            cache.lookup(tuple, 11, UNIX_EPOCH).hostname.as_deref(),
            Some("secure.test")
        );

        let mut cache = DomainCache::with_max_entries(2);
        let second = FlowKey {
            local_port: 40002,
            ..tuple
        };
        let third = FlowKey {
            local_port: 40003,
            ..tuple
        };
        cache.retire_flow(tuple, 11, now - Duration::from_secs(3));
        cache.retire_flow(second, 22, now - Duration::from_secs(2));
        cache.lookup(tuple, 11, UNIX_EPOCH);
        cache.retire_flow(third, 33, now - Duration::from_secs(1));
        assert!(cache.by_flow.contains_key(&tuple));
        assert!(
            !cache.by_flow.contains_key(&second),
            "observed flow recency must affect eviction"
        );
        assert!(cache.by_flow.contains_key(&third));
        assert_eq!(cache.flow_age.len(), 2);
    }

    #[test]
    fn domain_source_enum_equality() {
        assert_eq!(DomainSource::Dns, DomainSource::Dns);
        assert_eq!(DomainSource::Sni, DomainSource::Sni);
        assert_ne!(DomainSource::Dns, DomainSource::Sni);
        assert_eq!(DomainSource::Ptr, DomainSource::Ptr);
        assert_eq!(DomainSource::Dns.label(), "dns");
        assert_eq!(DomainSource::Sni.label(), "sni");
        assert_eq!(DomainSource::Ptr.label(), "ptr");
    }
    #[test]
    fn pcap_msg_debug_format() {
        let dns_msg = PcapMsg::DnsMapping {
            ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            hostname: "dns.google".to_string(),
            captured_at: SystemTime::now(),
            ttl_seconds: 300,
            offline: false,
        };
        let debug_str = format!("{:?}", dns_msg);
        assert!(debug_str.contains("DnsMapping"));
        assert!(debug_str.contains("dns.google"));

        let sni_msg = PcapMsg::SniMapping {
            flow: flow(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443, 12345),
            hostname: "example.com".to_string(),
            captured_at: SystemTime::now(),
            offline: false,
        };
        let debug_str = format!("{:?}", sni_msg);
        assert!(debug_str.contains("SniMapping"));
        assert!(debug_str.contains("443"));
    }

    #[test]
    fn pcap_supported_returns_correct_value() {
        // This test verifies the function exists and returns a boolean
        let supported = pcap_supported();
        #[cfg(feature = "pcap")]
        assert!(supported);
        #[cfg(not(feature = "pcap"))]
        assert!(!supported);
    }

    // ============================================================
    // DNS parsing tests (requires pcap feature)
    // ============================================================

    #[cfg(feature = "pcap")]
    fn dns_wire_name(name: &str) -> Vec<u8> {
        let mut encoded = Vec::new();
        for label in name.split('.') {
            encoded.push(u8::try_from(label.len()).unwrap());
            encoded.extend_from_slice(label.as_bytes());
        }
        encoded.push(0);
        encoded
    }

    #[cfg(feature = "pcap")]
    fn dns_response_with_records(
        question: &str,
        question_type: u16,
        records: &[(&str, u16, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
        packet.extend_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        packet.extend_from_slice(&dns_wire_name(question));
        packet.extend_from_slice(&question_type.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        for (owner, rtype, ttl, data) in records {
            packet.extend_from_slice(&dns_wire_name(owner));
            packet.extend_from_slice(&rtype.to_be_bytes());
            packet.extend_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&ttl.to_be_bytes());
            packet.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            packet.extend_from_slice(data);
        }
        packet
    }

    #[cfg(feature = "pcap")]
    fn append_dns_section_record(
        packet: &mut Vec<u8>,
        count_offset: usize,
        owner: &str,
        rtype: u16,
        class: u16,
        ttl: u32,
        data: &[u8],
    ) {
        let count = u16::from_be_bytes([packet[count_offset], packet[count_offset + 1]]);
        packet[count_offset..count_offset + 2].copy_from_slice(&(count + 1).to_be_bytes());
        if owner.is_empty() {
            packet.push(0);
        } else {
            packet.extend_from_slice(&dns_wire_name(owner));
        }
        packet.extend_from_slice(&rtype.to_be_bytes());
        packet.extend_from_slice(&class.to_be_bytes());
        packet.extend_from_slice(&ttl.to_be_bytes());
        packet.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        packet.extend_from_slice(data);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_accepts_complete_sections_and_edns_without_using_glue_as_answers() {
        for opt_first in [false, true] {
            let mut packet = dns_response_with_records(
                "alias.test",
                1,
                &[
                    ("alias.test", 5, 7, dns_wire_name("canonical.test")),
                    ("canonical.test", 1, 300, vec![10, 0, 0, 1]),
                ],
            );
            append_dns_section_record(&mut packet, 8, "test", 2, 1, 600, &dns_wire_name("ns.test"));
            // EDNS options are opaque when unknown, but their framing must
            // still be complete. DO and zero-length unknown options are valid.
            let options = [
                0xfd, 0xe9, 0, 2, 0xaa, 0xbb, 0, 12, 0, 2, 0, 0, 0xfd, 0xea, 0, 0,
            ];
            if opt_first {
                append_dns_section_record(&mut packet, 10, "", 41, 1232, 0x8000, &options);
            }
            append_dns_section_record(&mut packet, 10, "ns.test", 1, 1, 600, &[10, 0, 0, 53]);
            append_dns_section_record(
                &mut packet,
                10,
                "canonical.test",
                1,
                1,
                600,
                &[10, 0, 0, 99],
            );
            if !opt_first {
                append_dns_section_record(&mut packet, 10, "", 41, 1232, 0x8000, &options);
            }
            let response = parse_dns_response(&packet).unwrap();
            assert_eq!(response.hostname, "alias.test");
            assert_eq!(response.answers, [("10.0.0.1".parse().unwrap(), 7)]);
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_rejects_truncated_authority_and_additional_sections() {
        let base = dns_response_with_records(
            "answer.test",
            1,
            &[("answer.test", 1, 30, vec![10, 0, 0, 1])],
        );
        for count_offset in [8, 10] {
            let mut packet = base.clone();
            append_dns_section_record(
                &mut packet,
                count_offset,
                "test",
                2,
                1,
                600,
                &dns_wire_name("ns.test"),
            );
            for end in base.len()..packet.len() {
                assert!(
                    parse_dns_response(&packet[..end]).is_none(),
                    "accepted a section {count_offset} truncated at byte {end}"
                );
            }
            assert!(parse_dns_response(&packet).is_some());
            packet[count_offset..count_offset + 2].copy_from_slice(&u16::MAX.to_be_bytes());
            assert!(parse_dns_response(&packet).is_none());
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_rejects_bytes_outside_the_declared_sections() {
        let base = dns_response_with_records(
            "answer.test",
            1,
            &[("answer.test", 1, 30, vec![10, 0, 0, 1])],
        );
        for tail in [vec![0], vec![0xc0, 0x0c], vec![0; 12]] {
            let mut packet = base.clone();
            packet.extend_from_slice(&tail);
            assert!(parse_dns_response(&packet).is_none());
        }
        let mut packet = base;
        append_dns_section_record(&mut packet, 10, "", 41, 1232, 0, &[]);
        packet[10..12].copy_from_slice(&0u16.to_be_bytes());
        assert!(parse_dns_response(&packet).is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_checks_edns_errors_and_opt_placement() {
        let base = dns_response_with_records(
            "answer.test",
            1,
            &[("answer.test", 1, 30, vec![10, 0, 0, 1])],
        );
        // BADVERS is extended RCODE 16: the ordinary header RCODE is zero.
        for ttl in [1 << 24, 2 << 24, 255 << 24] {
            let mut packet = base.clone();
            append_dns_section_record(&mut packet, 10, "", 41, 1232, ttl, &[]);
            assert!(
                parse_dns_response(&packet).is_none(),
                "accepted OPT TTL {ttl:#x}"
            );
        }
        // VERSION advertises capabilities; unknown flags are ignored. Neither
        // changes the meaning of a well-framed successful address answer.
        for ttl in [0x0001_0000, 0x00ff_8001] {
            let mut packet = base.clone();
            append_dns_section_record(&mut packet, 10, "", 41, 1232, ttl, &[]);
            assert!(parse_dns_response(&packet).is_some());
        }
        for count_offset in [6, 8] {
            let mut packet = base.clone();
            append_dns_section_record(&mut packet, count_offset, "", 41, 1232, 0, &[]);
            assert!(parse_dns_response(&packet).is_none());
        }
        let mut packet = base.clone();
        append_dns_section_record(&mut packet, 10, "", 41, 1232, 0, &[]);
        append_dns_section_record(&mut packet, 10, "", 41, 1232, 0, &[]);
        assert!(parse_dns_response(&packet).is_none());

        let mut packet = base;
        append_dns_section_record(&mut packet, 10, "answer.test", 41, 1232, 0, &[]);
        assert!(parse_dns_response(&packet).is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_rejects_malformed_edns_option_lengths() {
        let base = dns_response_with_records(
            "answer.test",
            1,
            &[("answer.test", 1, 30, vec![10, 0, 0, 1])],
        );
        for options in [
            vec![0],
            vec![0, 12],
            vec![0, 12, 0],
            vec![0, 12, 0, 2, 0],
            vec![0, 12, 0, 0, 0],
            vec![0xfd, 0xe9, 0xff, 0xff],
        ] {
            let mut packet = base.clone();
            append_dns_section_record(&mut packet, 10, "", 41, 1232, 0, &options);
            assert!(
                parse_dns_response(&packet).is_none(),
                "accepted {options:?}"
            );
        }
        let mut packet = base;
        append_dns_section_record(&mut packet, 10, "", 41, 1232, 0, &[]);
        assert!(parse_dns_response(&packet).is_some());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn malformed_dns_sections_do_not_publish_mappings_between_valid_tcp_frames() {
        let valid = dns_response_with_records(
            "answer.test",
            1,
            &[("answer.test", 1, 30, vec![10, 0, 0, 1])],
        );
        let mut error = valid.clone();
        append_dns_section_record(&mut error, 10, "", 41, 1232, 1 << 24, &[]);
        let mut truncated = valid.clone();
        truncated[8..10].copy_from_slice(&1u16.to_be_bytes());
        truncated.extend_from_slice(&[0xc0, 0x0c]);
        for invalid in [&error, &truncated] {
            let frames = frame_tcp_dns(&[&valid, invalid, &valid]);
            let (messages, health) = capture_tcp_dns_messages(&frames);
            assert_eq!(messages.len(), 2);
            assert_eq!(health.mappings, 2);
            assert_eq!(health.delivered, 2);
            assert_eq!(health.mapping_lost, 0);
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_does_not_attribute_unrelated_answer_owners() {
        let unrelated = ("other.test", 1, 300, vec![10, 0, 0, 99]);
        let packet = dns_response_with_records("queried.test", 1, std::slice::from_ref(&unrelated));
        assert!(parse_dns_response(&packet).is_none());

        let packet = dns_response_with_records(
            "queried.test",
            1,
            &[unrelated, ("queried.test", 1, 90, vec![10, 0, 0, 1])],
        );
        let response = parse_dns_response(&packet).unwrap();
        assert_eq!(response.hostname, "queried.test");
        assert_eq!(response.answers, [("10.0.0.1".parse().unwrap(), 90)]);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_follows_unordered_case_insensitive_cname_chain_and_ttl() {
        let packet = dns_response_with_records(
            "Alias.Example",
            1,
            &[
                ("FINAL.EXAMPLE", 1, 300, vec![10, 0, 0, 1]),
                ("unrelated.example", 1, 1, vec![10, 0, 0, 99]),
                ("middle.example", 5, 40, dns_wire_name("final.example")),
                ("alias.example", 5, 2, dns_wire_name("MIDDLE.EXAMPLE")),
            ],
        );
        let response = parse_dns_response(&packet).unwrap();
        assert_eq!(response.hostname, "alias.example");
        assert_eq!(response.answers, [("10.0.0.1".parse().unwrap(), 2)]);

        let ip = response.answers[0].0;
        let mut cache = DomainCache::with_max_entries(100);
        cache.apply_msg(PcapMsg::DnsMapping {
            ip,
            hostname: response.hostname,
            captured_at: SystemTime::now() - Duration::from_secs(3),
            ttl_seconds: response.answers[0].1,
            offline: false,
        });
        assert!(
            cache.by_ip.is_empty(),
            "the expired alias must not be cached"
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_respects_question_type_and_query_opcode() {
        let records = [
            ("answer.test", 1, 300, vec![10, 0, 0, 1]),
            ("answer.test", 28, 60, Ipv6Addr::LOCALHOST.octets().to_vec()),
        ];
        for (qtype, expected) in [(1, "10.0.0.1"), (28, "::1")] {
            let packet = dns_response_with_records("answer.test", qtype, &records);
            let response = parse_dns_response(&packet).unwrap();
            assert_eq!(response.answers.len(), 1);
            assert_eq!(response.answers[0].0, expected.parse::<IpAddr>().unwrap());
        }
        let any = dns_response_with_records("answer.test", 255, &records);
        assert_eq!(parse_dns_response(&any).unwrap().answers.len(), 2);

        for qtype in [5, 15, 16] {
            let packet = dns_response_with_records("answer.test", qtype, &records);
            assert!(parse_dns_response(&packet).is_none());
        }
        let mut packet = dns_response_with_records("answer.test", 1, &records);
        packet[2] |= 0x28; // UPDATE, not an ordinary query response.
        assert!(parse_dns_response(&packet).is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_rejects_ambiguous_cyclic_and_incomplete_cname_paths() {
        let destination = ("canonical.test", 1, 300, vec![10, 0, 0, 1]);
        let cases = [
            vec![
                ("alias.test", 5, 60, dns_wire_name("canonical.test")),
                ("alias.test", 5, 60, dns_wire_name("different.test")),
                destination.clone(),
            ],
            vec![
                ("alias.test", 5, 60, dns_wire_name("middle.test")),
                ("middle.test", 5, 60, dns_wire_name("alias.test")),
                destination.clone(),
            ],
            vec![
                ("alias.test", 5, 60, dns_wire_name("canonical.test")),
                ("alias.test", 1, 60, vec![10, 0, 0, 2]),
                destination.clone(),
            ],
            vec![
                ("alias.test", 5, 60, dns_wire_name("missing.test")),
                destination,
            ],
        ];
        for records in cases {
            let packet = dns_response_with_records("alias.test", 1, &records);
            assert!(parse_dns_response(&packet).is_none());
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_cname_compression_is_bounded_by_its_rdata() {
        let canonical_offset = 12 + dns_wire_name("alias.test").len() + 4;
        let pointer = (0xc000 | u16::try_from(canonical_offset).unwrap())
            .to_be_bytes()
            .to_vec();
        let packet = dns_response_with_records(
            "alias.test",
            1,
            &[
                ("canonical.test", 1, 300, vec![10, 0, 0, 1]),
                ("alias.test", 5, 7, pointer.clone()),
            ],
        );
        assert_eq!(
            parse_dns_response(&packet).unwrap().answers,
            [("10.0.0.1".parse().unwrap(), 7)]
        );

        for data in [
            vec![3, b'a'],
            [dns_wire_name("canonical.test"), vec![0]].concat(),
            [pointer, vec![0]].concat(),
        ] {
            let packet = dns_response_with_records(
                "alias.test",
                1,
                &[
                    ("canonical.test", 1, 300, vec![10, 0, 0, 1]),
                    ("alias.test", 5, 7, data),
                ],
            );
            assert!(parse_dns_response(&packet).is_none());
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_duplicate_records_and_zero_ttl_cannot_extend_evidence() {
        for alias_ttl in [0, 1, 600] {
            let packet = dns_response_with_records(
                "alias.test",
                1,
                &[
                    ("alias.test", 5, 700, dns_wire_name("canonical.test")),
                    ("alias.test", 5, alias_ttl, dns_wire_name("CANONICAL.TEST")),
                    ("canonical.test", 1, 60, vec![10, 0, 0, 1]),
                    ("canonical.test", 1, 300, vec![10, 0, 0, 1]),
                ],
            );
            assert_eq!(
                parse_dns_response(&packet).unwrap().answers,
                [("10.0.0.1".parse().unwrap(), alias_ttl.min(60))]
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_parse_a_record() {
        // Minimal DNS response with A record for "example.com" -> 93.184.216.34
        // Header: ID=0x1234, Flags=0x8180 (response, no error), QD=1, AN=1
        let packet = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // Flags: response, recursion available
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            // Question: example.com
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
            0x01, // QTYPE = A
            0x00, 0x01, // QCLASS = IN
            // Answer: example.com -> 93.184.216.34
            0xc0, 0x0c, // Name pointer to offset 12
            0x00, 0x01, // TYPE = A
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x0e, 0x10, // TTL = 3600
            0x00, 0x04, // RDLENGTH = 4
            93, 184, 216, 34, // RDATA = 93.184.216.34
        ];

        let result = parse_dns_response(&packet);
        assert!(result.is_some());
        let response = result.unwrap();
        assert_eq!(response.hostname, "example.com");
        assert_eq!(
            response.answers,
            [(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 3600)]
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_parse_aaaa_record() {
        // DNS response with AAAA record for "ipv6.example.com" -> 2001:db8::1
        let packet = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // Flags: response
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            // Question: ipv6.example.com
            0x04, b'i', b'p', b'v', b'6', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03,
            b'c', b'o', b'm', 0x00, 0x00, 0x1c, // QTYPE = AAAA
            0x00, 0x01, // QCLASS = IN
            // Answer
            0xc0, 0x0c, // Name pointer
            0x00, 0x1c, // TYPE = AAAA (28)
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x0e, 0x10, // TTL
            0x00, 0x10, // RDLENGTH = 16
            // 2001:0db8:0000:0000:0000:0000:0000:0001
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];

        let result = parse_dns_response(&packet);
        assert!(result.is_some());
        let response = result.unwrap();
        assert_eq!(response.hostname, "ipv6.example.com");
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0],
            (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                3600
            )
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_parse_multiple_a_records() {
        // DNS response with multiple A records (round-robin)
        let packet = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // Flags
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x02, // ANCOUNT = 2
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            // Question: multi.example.com
            0x05, b'm', b'u', b'l', b't', b'i', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, // QTYPE = A
            0x00, 0x01, // QCLASS = IN
            // Answer 1
            0xc0, 0x0c, // Name pointer
            0x00, 0x01, // TYPE = A
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x0e, 0x10, // TTL
            0x00, 0x04, // RDLENGTH
            10, 0, 0, 1, // 10.0.0.1
            // Answer 2
            0xc0, 0x0c, // Name pointer
            0x00, 0x01, // TYPE = A
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x0e, 0x10, // TTL
            0x00, 0x04, // RDLENGTH
            10, 0, 0, 2, // 10.0.0.2
        ];

        let result = parse_dns_response(&packet);
        assert!(result.is_some());
        let response = result.unwrap();
        assert_eq!(response.hostname, "multi.example.com");
        assert_eq!(response.answers.len(), 2);
        assert!(
            response
                .answers
                .contains(&(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 3600))
        );
        assert!(
            response
                .answers
                .contains(&(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 3600))
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_rejects_query() {
        // DNS query (not response) should be rejected
        let packet = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Flags: query (QR=0)
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, 0x00, 0x00, // Question
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
            0x01, 0x00, 0x01,
        ];

        let result = parse_dns_response(&packet);
        assert!(result.is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_rejects_no_answers() {
        // DNS response with no answers
        let packet = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // Flags: response
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, 0x00, 0x00, // Question
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
            0x01, 0x00, 0x01,
        ];

        let result = parse_dns_response(&packet);
        assert!(result.is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_response_rejects_truncated() {
        // Truncated packet (too short)
        let packet = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01];
        let result = parse_dns_response(&packet);
        assert!(result.is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_name_parse_simple() {
        // Simple domain name: "test.com"
        let packet = vec![0x04, b't', b'e', b's', b't', 0x03, b'c', b'o', b'm', 0x00];
        let mut offset = 0;
        let result = parse_dns_name(&packet, &mut offset, 0);
        assert_eq!(result, Some("test.com".to_string()));
        assert_eq!(offset, 10); // Advanced past the name
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_name_parse_with_pointer() {
        // Name with compression pointer
        let packet = vec![
            // Offset 0: "example.com"
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm',
            0x00, // Offset 13: pointer to offset 0
            0xc0, 0x00,
        ];
        let mut offset = 13;
        let result = parse_dns_name(&packet, &mut offset, 0);
        assert_eq!(result, Some("example.com".to_string()));
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_name_preserves_wire_label_boundaries_and_limits_expanded_names() {
        let mut offset = 0;
        assert!(parse_dns_name(b"\x08api.test\0", &mut offset, 0).is_none());

        let label = "a".repeat(63);
        let maximum = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        let packet = dns_wire_name(&maximum);
        let mut offset = 0;
        assert_eq!(parse_dns_name(&packet, &mut offset, 0), Some(maximum));

        let too_long = format!("{label}.{label}.{label}.{label}");
        let packet = dns_wire_name(&too_long);
        let mut offset = 0;
        assert!(parse_dns_name(&packet, &mut offset, 0).is_none());

        let mut compressed = dns_wire_name(&format!("{label}.{label}.{label}"));
        let mut offset = compressed.len();
        compressed.extend_from_slice(&dns_wire_name(&label)[..64]);
        compressed.extend_from_slice(&[0xc0, 0]);
        assert!(parse_dns_name(&compressed, &mut offset, 0).is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn dns_name_rejects_deep_recursion() {
        // Malicious packet with deep pointer recursion
        // This creates a chain of pointers that exceeds MAX_DNS_PTR_DEPTH
        let mut packet = vec![0xc0, 0x02, 0xc0, 0x04, 0xc0, 0x06, 0xc0, 0x08];
        packet.extend_from_slice(&[0xc0, 0x0a, 0xc0, 0x0c, 0xc0, 0x0e, 0xc0, 0x00]);
        let mut offset = 0;
        let result = parse_dns_name(&packet, &mut offset, 0);
        // Should return None due to recursion depth limit
        assert!(result.is_none());
    }

    // ============================================================
    // TLS SNI parsing tests (requires pcap feature)
    // ============================================================

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_parse_client_hello() {
        // Minimal TLS ClientHello with SNI extension for "api.example.com"
        let client_hello = build_tls_client_hello("api.example.com");
        let result = parse_tls_sni(&client_hello);
        assert_eq!(result, Some("api.example.com".to_string()));
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_parse_long_hostname() {
        // Test with longer hostname
        let hostname = "very-long-subdomain.api.services.example.com";
        let client_hello = build_tls_client_hello(hostname);
        let result = parse_tls_sni(&client_hello);
        assert_eq!(result, Some(hostname.to_string()));
    }

    #[cfg(feature = "pcap")]
    fn fragment_client_hello(hello: &[u8], cuts: &[usize]) -> Vec<u8> {
        let handshake = &hello[5..];
        let mut records = Vec::new();
        let mut start = 0;
        for end in cuts.iter().copied().chain(std::iter::once(handshake.len())) {
            assert!(start < end && end <= handshake.len());
            let len = u16::try_from(end - start).unwrap();
            records.extend_from_slice(&[0x16, 3, 1]);
            records.extend_from_slice(&len.to_be_bytes());
            records.extend_from_slice(&handshake[start..end]);
            start = end;
        }
        records
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_reassembles_client_hello_across_every_record_boundary() {
        let hello = build_tls_client_hello("records.test");
        for cut in 1..hello.len() - 5 {
            let records = fragment_client_hello(&hello, &[cut]);
            assert_eq!(parse_tls_sni(&records).as_deref(), Some("records.test"));
            assert!(parse_tls_sni(&records[..records.len() - 1]).is_none());
        }
        let records = fragment_client_hello(&hello, &[1, 2, 3, 4, 47]);
        assert_eq!(parse_tls_sni(&records).as_deref(), Some("records.test"));
        for end in 0..records.len() {
            assert!(parse_tls_sni(&records[..end]).is_none());
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_supports_hellos_larger_than_a_plaintext_record() {
        let mut extensions = build_tls_client_hello("large.test")[52..].to_vec();
        extensions.extend_from_slice(&[0, 21]); // TLS padding extension
        extensions.extend_from_slice(&20_000u16.to_be_bytes());
        extensions.resize(extensions.len() + 20_000, 0);
        let hello = client_hello_with_extensions(&extensions);
        assert!(
            parse_tls_sni(&hello).is_none(),
            "an oversized single record is invalid"
        );
        let records = fragment_client_hello(&hello, &[1, 4, 16_004]);
        assert_eq!(parse_tls_sni(&records).as_deref(), Some("large.test"));

        let mut malformed = hello;
        malformed.push(0);
        fix_test_client_hello_lengths(&mut malformed);
        assert!(parse_tls_sni(&fragment_client_hello(&malformed, &[16_000])).is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_rejects_interrupted_oversized_and_excessively_fragmented_hellos() {
        let hello = build_tls_client_hello("bounded-records.test");
        let records = fragment_client_hello(&hello, &[3]);
        let second = 5 + 3;
        for header in [[20, 3, 3, 0, 1], [0x16, 3, 4, 0, 1], [0x16, 3, 3, 0, 0]] {
            let mut invalid = records[..second].to_vec();
            invalid.extend_from_slice(&header);
            if header[4] != 0 {
                invalid.push(0);
            }
            invalid.extend_from_slice(&records[second..]);
            assert!(parse_tls_sni(&invalid).is_none());
        }
        let mut oversized = hello.clone();
        oversized[6..9].copy_from_slice(&(TLS_CLIENT_HELLO_MAX_BYTES as u32).to_be_bytes()[1..]);
        assert!(parse_tls_sni(&fragment_client_hello(&oversized, &[1, 2, 3])).is_none());

        let mut extensions = hello[52..].to_vec();
        extensions.extend_from_slice(&[0, 21, 1, 0]);
        extensions.extend_from_slice(&[0; 256]);
        let padded = client_hello_with_extensions(&extensions);
        let at_limit: Vec<usize> = (1..TLS_CLIENT_HELLO_MAX_RECORDS).collect();
        assert_eq!(
            parse_tls_sni(&fragment_client_hello(&padded, &at_limit)).as_deref(),
            Some("bounded-records.test")
        );
        let over_limit: Vec<usize> = (1..=TLS_CLIENT_HELLO_MAX_RECORDS).collect();
        assert!(parse_tls_sni(&fragment_client_hello(&padded, &over_limit)).is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_rejects_non_handshake() {
        // Non-TLS data
        let data = vec![0x17, 0x03, 0x03, 0x00, 0x20]; // Application data record
        let result = parse_tls_sni(&data);
        assert!(result.is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_rejects_server_hello() {
        // Server Hello (handshake type 0x02, not ClientHello 0x01)
        let data = vec![
            0x16, // Handshake record
            0x03, 0x03, // TLS 1.2
            0x00, 0x10, // Length
            0x02, // ServerHello (not ClientHello)
            0x00, 0x00, 0x0c, // Handshake length
            0x03, 0x03, // Version
                  // ... rest would be server hello data
        ];
        let result = parse_tls_sni(&data);
        assert!(result.is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_rejects_truncated() {
        // Truncated TLS record
        let data = vec![0x16, 0x03, 0x03];
        let result = parse_tls_sni(&data);
        assert!(result.is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_handles_no_sni_extension() {
        // ClientHello without SNI extension (e.g., connecting by IP)
        let client_hello = build_tls_client_hello_no_sni();
        let result = parse_tls_sni(&client_hello);
        assert!(result.is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_rejects_duplicate_names_and_extensions() {
        let first = build_tls_client_hello("first.test")[52..].to_vec();
        let second = build_tls_client_hello("second.test")[52..].to_vec();
        for duplicate in [&first, &second] {
            let mut extensions = first.clone();
            extensions.extend_from_slice(duplicate);
            assert!(parse_tls_sni(&client_hello_with_extensions(&extensions)).is_none());

            let mut repeated_name = first.clone();
            repeated_name.extend_from_slice(&duplicate[6..]);
            let extension_len = (repeated_name.len() - 4) as u16;
            let list_len = (repeated_name.len() - 6) as u16;
            repeated_name[2..4].copy_from_slice(&extension_len.to_be_bytes());
            repeated_name[4..6].copy_from_slice(&list_len.to_be_bytes());
            assert!(parse_tls_sni(&client_hello_with_extensions(&repeated_name)).is_none());
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_validates_every_extension_and_name_list_byte_before_accepting() {
        let sni = build_tls_client_hello("complete.test")[52..].to_vec();
        // A well-framed unknown extension may appear before or after SNI.
        let opaque_extension = [0x12, 0x34, 0, 2, 0xaa, 0xbb];
        for extensions in [
            [&opaque_extension[..], &sni].concat(),
            [&sni[..], &opaque_extension].concat(),
        ] {
            assert_eq!(
                parse_tls_sni(&client_hello_with_extensions(&extensions)).as_deref(),
                Some("complete.test")
            );
        }
        for tail in [vec![0], vec![0, 1, 0], vec![0, 1, 0, 3, 42]] {
            let mut extensions = sni.clone();
            extensions.extend_from_slice(&tail);
            assert!(parse_tls_sni(&client_hello_with_extensions(&extensions)).is_none());

            let mut malformed_list = sni.clone();
            malformed_list.extend_from_slice(&tail);
            let extension_len = (malformed_list.len() - 4) as u16;
            let list_len = (malformed_list.len() - 6) as u16;
            malformed_list[2..4].copy_from_slice(&extension_len.to_be_bytes());
            malformed_list[4..6].copy_from_slice(&list_len.to_be_bytes());
            assert!(parse_tls_sni(&client_hello_with_extensions(&malformed_list)).is_none());
        }

        let mut trailing = client_hello_with_extensions(&sni);
        trailing.push(0);
        fix_test_client_hello_lengths(&mut trailing);
        assert!(parse_tls_sni(&trailing).is_none());

        let mut unsupported_type = sni;
        unsupported_type[6] = 1;
        assert!(parse_tls_sni(&client_hello_with_extensions(&unsupported_type)).is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_sni_rejects_invalid_client_hello_vectors_and_versions() {
        let valid = build_tls_client_hello("framing.test");
        let mut invalid = Vec::new();
        for (start, end, replacement) in [
            (43, 44, [vec![33], vec![0; 33]].concat()),
            (44, 48, vec![0, 0]),
            (44, 48, vec![0, 1, 0]),
            (48, 50, vec![0]),
            (48, 50, vec![1, 1]),
        ] {
            let mut hello = valid.clone();
            hello.splice(start..end, replacement);
            fix_test_client_hello_lengths(&mut hello);
            invalid.push(hello);
        }
        for (offset, version) in [(1, [1, 3]), (1, [3, 4]), (9, [0, 0]), (9, [3, 4])] {
            let mut hello = valid.clone();
            hello[offset..offset + 2].copy_from_slice(&version);
            invalid.push(hello);
        }
        for hello in invalid {
            assert!(parse_tls_sni(&hello).is_none());
        }

        // Another complete TLS record in the same TCP segment does not belong
        // to the ClientHello and must not invalidate its otherwise valid SNI.
        let mut coalesced = valid;
        coalesced.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        assert_eq!(parse_tls_sni(&coalesced).as_deref(), Some("framing.test"));
    }

    #[cfg(feature = "pcap")]
    fn client_hello_with_extensions(extensions: &[u8]) -> Vec<u8> {
        let mut hello = build_tls_client_hello_no_sni();
        hello[50..52].copy_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(extensions);
        fix_test_client_hello_lengths(&mut hello);
        hello
    }

    #[cfg(feature = "pcap")]
    fn fix_test_client_hello_lengths(hello: &mut [u8]) {
        let record_len = (hello.len() - 5) as u16;
        let handshake_len = (hello.len() - 9) as u32;
        hello[3..5].copy_from_slice(&record_len.to_be_bytes());
        hello[6..9].copy_from_slice(&handshake_len.to_be_bytes()[1..]);
    }

    // ============================================================
    // Transport packet parsing tests (requires pcap feature)
    // ============================================================

    #[cfg(feature = "pcap")]
    #[test]
    fn transport_parse_ipv4_udp() {
        // Ethernet + IPv4 + UDP packet
        let packet = build_test_udp_packet_ipv4();
        let result = parse_transport_packet(&packet);
        assert!(result.is_some());
        let tp = result.unwrap();
        assert!(matches!(tp.proto, TransportProto::Udp));
        assert_eq!(tp.src_port, 12345);
        assert_eq!(tp.dst_port, 53);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn transport_parse_ipv4_tcp() {
        // Ethernet + IPv4 + TCP packet
        let packet = build_test_tcp_packet_ipv4();
        let result = parse_transport_packet(&packet);
        assert!(result.is_some());
        let tp = result.unwrap();
        assert!(matches!(tp.proto, TransportProto::Tcp));
        assert_eq!(tp.dst_port, 443);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn transport_parse_qinq_double_tagged_dns() {
        // QinQ frame: 802.1ad outer (0x88A8) + 802.1Q inner (0x8100), UDP src 53
        // carrying a valid DNS response. The DNS payload must parse end to end.
        let packet = build_test_stacked_vlan_packet(&[0x88A8, 0x8100]);
        let result = parse_transport_packet(&packet);
        assert!(result.is_some(), "QinQ double-tagged frame should parse");
        let tp = result.unwrap();
        assert!(matches!(tp.proto, TransportProto::Udp));
        assert_eq!(tp.src_port, 53);

        let response = parse_dns_response(tp.payload).expect("DNS payload should parse");
        assert_eq!(response.hostname, "example.com");
        assert_eq!(
            response.answers,
            [(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 3600)]
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn transport_rejects_triple_vlan_stack() {
        // Three stacked tags exceed the supported depth: reject instead of looping.
        let packet = build_test_stacked_vlan_packet(&[0x88A8, 0x8100, 0x9100]);
        let result = parse_transport_packet(&packet);
        assert!(
            result.is_none(),
            "triple-stacked VLAN frames must be rejected"
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn transport_parse_vlan_tagged() {
        // VLAN-tagged packet (802.1Q)
        let packet = build_test_vlan_packet();
        let result = parse_transport_packet(&packet);
        assert!(result.is_some());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn transport_rejects_short_packet() {
        // Too short to be valid Ethernet frame
        let packet = vec![0; 10];
        let result = parse_transport_packet(&packet);
        assert!(result.is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn transport_rejects_non_ip() {
        // Ethernet frame with non-IP ethertype (ARP = 0x0806)
        let mut packet = vec![0; 14];
        packet[12] = 0x08;
        packet[13] = 0x06;
        let result = parse_transport_packet(&packet);
        assert!(result.is_none());
    }

    // ============================================================
    // Integration tests for the full pipeline
    // ============================================================

    #[cfg(feature = "pcap")]
    fn frame_tcp_dns(messages: &[&[u8]]) -> Vec<u8> {
        let mut payload = Vec::new();
        for message in messages {
            payload.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(message);
        }
        payload
    }

    #[cfg(feature = "pcap")]
    fn capture_tcp_dns_messages(payload: &[u8]) -> (Vec<PcapMsg>, CaptureHealth) {
        let mut packet = build_test_tcp_packet_ipv4();
        packet[34..36].copy_from_slice(&53u16.to_be_bytes());
        packet[36..38].copy_from_slice(&54321u16.to_be_bytes());
        packet[47] = 0x18; // PSH + ACK
        packet.extend_from_slice(payload);
        let total = u16::try_from(packet.len() - 14).unwrap();
        packet[16..18].copy_from_slice(&total.to_be_bytes());
        let transport = parse_transport_packet(&packet).expect("complete TCP DNS segment");
        let (sender, receiver) = mpsc::sync_channel(8);
        let counters = CaptureCounters::default();
        handle_transport_packet(
            transport,
            DEFAULT_SNI_PORTS,
            SystemTime::now(),
            &sender,
            &AtomicBool::new(false),
            &counters,
        );
        (receiver.try_iter().collect(), counters.snapshot())
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn coalesced_tcp_dns_responses_preserve_each_hostname_and_ttl() {
        let first = dns_response_with_records(
            "first.test",
            1,
            &[("first.test", 1, 120, vec![203, 0, 113, 10])],
        );
        let second = dns_response_with_records(
            "second.test",
            28,
            &[("second.test", 28, 45, Ipv6Addr::LOCALHOST.octets().to_vec())],
        );
        let captured_at = SystemTime::now();
        let payload = frame_tcp_dns(&[&first, &second]);
        let (messages, health) = capture_tcp_dns_messages(&payload);
        assert_eq!(
            (health.mappings, health.delivered, health.mapping_lost),
            (2, 2, 0)
        );
        let mut observed = Vec::new();
        let mut cache = DomainCache::with_max_entries(100);
        for message in messages {
            match &message {
                PcapMsg::DnsMapping {
                    ip,
                    hostname,
                    ttl_seconds,
                    captured_at: timestamp,
                    offline,
                } => {
                    assert!(*timestamp >= captured_at);
                    assert!(!offline);
                    observed.push((*ip, hostname.clone(), *ttl_seconds));
                }
                _ => panic!("DNS TCP traffic must not produce SNI evidence"),
            }
            cache.apply_msg(message);
        }
        assert_eq!(
            observed,
            [
                (
                    "203.0.113.10".parse().unwrap(),
                    "first.test".to_string(),
                    120
                ),
                ("::1".parse().unwrap(), "second.test".to_string(), 45),
            ]
        );
        for (ip, expected) in [("203.0.113.10", "first.test"), ("::1", "second.test")] {
            let evidence = cache.lookup_dns(ip.parse().unwrap());
            assert_eq!(evidence.hostname.as_deref(), Some(expected));
            assert_eq!(evidence.source, Some(DomainSource::Dns));
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_dns_keeps_complete_responses_around_invalid_messages_and_truncated_tail() {
        let first = dns_response_with_records(
            "first.test",
            1,
            &[("first.test", 1, 60, vec![203, 0, 113, 1])],
        );
        let second = dns_response_with_records(
            "second.test",
            1,
            &[("second.test", 1, 90, vec![203, 0, 113, 2])],
        );
        let mut query = first.clone();
        query[2] &= 0x7f;
        for tail in [vec![], vec![0], vec![0, 20, 0x12, 0x34]] {
            let mut payload = frame_tcp_dns(&[&first, &[0, 1, 2], &[], &query, &second]);
            payload.extend_from_slice(&tail);
            let (messages, health) = capture_tcp_dns_messages(&payload);
            let names: Vec<_> = messages
                .into_iter()
                .map(|message| match message {
                    PcapMsg::DnsMapping { hostname, .. } => hostname,
                    _ => panic!("unexpected SNI mapping"),
                })
                .collect();
            assert_eq!(names, ["first.test", "second.test"]);
            assert_eq!(
                (health.mappings, health.delivered, health.mapping_lost),
                (2, 2, 0)
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn truncated_tcp_dns_frame_cannot_resynchronize_at_embedded_response() {
        let good = dns_response_with_records(
            "complete.test",
            1,
            &[("complete.test", 1, 60, vec![203, 0, 113, 1])],
        );
        let embedded = frame_tcp_dns(&[&good]);
        let mut partial = vec![0xff, 0xff];
        partial.extend_from_slice(&embedded);
        assert!(capture_tcp_dns_messages(&partial).0.is_empty());
        let mut payload = embedded;
        payload.extend_from_slice(&partial);
        let (messages, health) = capture_tcp_dns_messages(&payload);
        assert_eq!(messages.len(), 1);
        assert_eq!(
            (health.mappings, health.delivered, health.mapping_lost),
            (1, 1, 0)
        );
        // UDP supplies one datagram, not a sequence of TCP length prefixes.
        assert_eq!(parse_dns_responses(&good, false).count(), 1);
        assert_eq!(
            parse_dns_responses(&frame_tcp_dns(&[&good, &good]), false).count(),
            0
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn integration_dns_to_cache() {
        let mut cache = DomainCache::with_max_entries(DEFAULT_CACHE_MAX_ENTRIES);

        // Simulate DNS response message
        let msg = PcapMsg::DnsMapping {
            ip: IpAddr::V4(Ipv4Addr::new(140, 82, 114, 4)),
            hostname: "github.com".to_string(),
            captured_at: SystemTime::now(),
            ttl_seconds: 300,
            offline: false,
        };
        cache.apply_msg(msg);

        // Connection to that IP should resolve
        let evidence = cache.lookup(
            flow(IpAddr::V4(Ipv4Addr::new(140, 82, 114, 4)), 443, 12345),
            1,
            UNIX_EPOCH,
        );
        assert_eq!(evidence.hostname.as_deref(), Some("github.com"));
        assert_eq!(evidence.source, Some(DomainSource::Dns));
    }

    #[cfg(feature = "pcap")]
    struct TcpTestCapture {
        streams: TcpReassembly,
        sender: SyncSender<PcapMsg>,
        receiver: Receiver<PcapMsg>,
        counters: CaptureCounters,
        stop: AtomicBool,
    }

    #[cfg(feature = "pcap")]
    impl TcpTestCapture {
        fn new() -> Self {
            let (sender, receiver) = mpsc::sync_channel(16);
            Self {
                streams: TcpReassembly::new(DEFAULT_SNI_PORTS.to_vec()),
                sender,
                receiver,
                counters: CaptureCounters {
                    offline: true,
                    ..CaptureCounters::default()
                },
                stop: AtomicBool::new(false),
            }
        }

        fn feed(
            &mut self,
            flow: FlowKey,
            header: (u32, u32, u8),
            payload: &[u8],
            captured_at: SystemTime,
            now: Instant,
        ) -> Vec<PcapMsg> {
            self.feed_options(
                flow,
                (header.0, header.1, header.2, &[]),
                payload,
                captured_at,
                now,
            )
        }

        fn feed_options(
            &mut self,
            flow: FlowKey,
            header: (u32, u32, u8, &[u8]),
            payload: &[u8],
            captured_at: SystemTime,
            now: Instant,
        ) -> Vec<PcapMsg> {
            let mut bytes = build_test_tcp_packet_ipv4();
            let (IpAddr::V4(src), IpAddr::V4(dst)) = (flow.local_ip, flow.remote_ip) else {
                panic!("this fixture uses IPv4")
            };
            bytes[26..30].copy_from_slice(&src.octets());
            bytes[30..34].copy_from_slice(&dst.octets());
            bytes[34..36].copy_from_slice(&flow.local_port.to_be_bytes());
            bytes[36..38].copy_from_slice(&flow.remote_port.to_be_bytes());
            bytes[38..42].copy_from_slice(&header.0.to_be_bytes());
            bytes[42..46].copy_from_slice(&header.1.to_be_bytes());
            assert!(header.3.len() <= 40 && header.3.len().is_multiple_of(4));
            bytes[46] = ((20 + header.3.len()) / 4) as u8 * 16;
            bytes[47] = header.2;
            bytes.extend_from_slice(header.3);
            bytes.extend_from_slice(payload);
            let total = u16::try_from(bytes.len() - 14).unwrap();
            bytes[16..18].copy_from_slice(&total.to_be_bytes());
            let packet = parse_transport_packet(&bytes).unwrap();
            self.streams.handle_packet(
                packet,
                captured_at,
                now,
                &self.sender,
                &self.stop,
                &self.counters,
            );
            assert_eq!(
                self.streams.allocated_bytes,
                self.streams
                    .flows
                    .values()
                    .map(TcpStream::allocated_bytes)
                    .sum::<usize>()
            );
            assert!(self.streams.allocated_bytes <= self.streams.max_bytes);
            assert!(self.streams.flows.len() <= self.streams.max_flows);
            assert!(self.streams.reorder_seen.len() <= self.streams.max_history);
            for stream in self.streams.flows.values() {
                assert!(stream.pending.len() <= TCP_REASSEMBLY_MAX_PENDING);
                for segment in &stream.pending {
                    let ahead = segment.sequence.wrapping_sub(stream.next_sequence) as usize;
                    assert!(ahead > 0);
                    assert!(ahead + segment.payload.len() <= TCP_REASSEMBLY_MAX_WINDOW);
                }
            }
            self.receiver.try_iter().collect()
        }
    }

    #[cfg(feature = "pcap")]
    fn reverse_test_flow(flow: FlowKey) -> FlowKey {
        FlowKey {
            local_ip: flow.remote_ip,
            local_port: flow.remote_port,
            remote_ip: flow.local_ip,
            remote_port: flow.local_port,
        }
    }

    #[cfg(feature = "pcap")]
    fn tcp_timestamp_options(value: u32, echo: u32) -> [u8; 12] {
        let mut options = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        options[4..8].copy_from_slice(&value.to_be_bytes());
        options[8..12].copy_from_slice(&echo.to_be_bytes());
        options
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_timestamp_options_validate_framing_without_interpreting_other_options() {
        for value in [0, 1, u32::MAX] {
            let options = tcp_timestamp_options(value, 0x12345678);
            assert_eq!(parse_tcp_timestamp(&options), Some(Some(value)));
            let mut prefixed = vec![30, 4, 8, 10];
            prefixed.extend_from_slice(&options);
            assert_eq!(parse_tcp_timestamp(&prefixed), Some(Some(value)));
            let mut duplicate = options.to_vec();
            duplicate.extend_from_slice(&options);
            assert_eq!(parse_tcp_timestamp(&duplicate), None);
            for size in 3..options.len() {
                assert_eq!(parse_tcp_timestamp(&options[..size]), None);
            }
        }
        for options in [&[][..], &[1, 1, 1, 1], &[0, 8, 1, 255], &[30, 2, 0, 0]] {
            assert_eq!(parse_tcp_timestamp(options), Some(None));
        }
        for options in [
            &[8][..],
            &[8, 0],
            &[8, 1],
            &[8, 2],
            &[30, 1],
            &[30, 5, 0, 0],
        ] {
            assert_eq!(parse_tcp_timestamp(options), None);
        }
        // The real TCP data offset determines exactly which bytes are options.
        let mut packet = build_test_tcp_packet_ipv4();
        packet[46] = 0x80;
        packet.extend_from_slice(&tcp_timestamp_options(77, 88));
        packet.extend_from_slice(&[9, 8, 7]);
        let length = u16::try_from(packet.len() - 14).unwrap();
        packet[16..18].copy_from_slice(&length.to_be_bytes());
        let parsed = parse_transport_packet(&packet).unwrap();
        assert_eq!(parsed.tcp_timestamp, Some(77));
        assert_eq!(parsed.payload, [9, 8, 7]);
        packet[37 + 20] = 9; // Timestamp length byte, after Ethernet/IP/TCP/NOPs.
        assert!(parse_transport_packet(&packet).is_none());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_timestamp_floors_handle_wrap_opt_out_and_late_negotiation() {
        for floor in [0, 1000, u32::MAX - 3] {
            let mut evidence = TcpTimestampEvidence::new(Some(floor));
            assert!(!evidence.rejects(None));
            evidence.confirm_peer(Some(6000));
            for valid in [floor, floor.wrapping_add(1), floor.wrapping_add(10)] {
                assert!(!evidence.rejects(Some(valid)));
            }
            for invalid in [
                None,
                Some(floor.wrapping_sub(1)),
                Some(floor.wrapping_add(1 << 31)),
            ] {
                assert!(evidence.rejects(invalid));
            }
            assert!(evidence.rejects_peer(Some(5999)));
            assert!(!evidence.rejects_peer(Some(6000)));
            evidence.confirm_peer(Some(7000));
            assert!(!evidence.rejects_peer(Some(6001)));
        }
        let mut declined = TcpTimestampEvidence::new(Some(1000));
        declined.observe_unconfirmed(None);
        assert!(declined.rejects_offer(Some(6000)));
        assert!(!declined.rejects_offer(None));
        declined.confirm_peer(None);
        declined.confirm_peer(Some(6000));
        assert!(!declined.rejects(None));
        assert!(!declined.rejects_offer(Some(6000)));
        let mut absent = TcpTimestampEvidence::new(None);
        absent.confirm_peer(Some(6000));
        assert!(!absent.rejects(Some(0)) && !absent.rejects_peer(None));
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_timestamp_reused_tuple_rejects_stale_tail_and_accepts_fresh_retry() {
        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let old = build_tls_client_hello("old-epoch.test");
        let mut fresh = build_tls_client_hello("new-epoch.test");
        fresh[11] ^= 0x40;
        let captured = SystemTime::now();
        let now = Instant::now();
        for negotiated in [false, true] {
            let mut capture = TcpTestCapture::new();
            capture.feed_options(
                client,
                (1000, 0, 0x02, &tcp_timestamp_options(1000, 0)),
                &[],
                captured,
                now,
            );
            capture.feed_options(
                server,
                (5000, 1001, 0x12, &tcp_timestamp_options(5000, 1000)),
                &[],
                captured,
                now,
            );
            capture.feed_options(
                client,
                (1001, 5001, 0x18, &tcp_timestamp_options(1001, 5000)),
                &old[..20],
                captured,
                now,
            );
            capture.feed(client, (1021, 5001, 0x04), &[], captured, now);
            capture.feed_options(
                client,
                (1000, 0, 0x02, &tcp_timestamp_options(2000, 0)),
                &[],
                captured,
                now,
            );
            let reply = tcp_timestamp_options(6000, 2000);
            capture.feed_options(
                server,
                (5000, 1001, 0x12, if negotiated { &reply } else { &[] }),
                &[],
                captured,
                now,
            );
            capture.feed_options(
                client,
                (1001, 5001, 0x18, &tcp_timestamp_options(2001, 6000)),
                &fresh[..20],
                captured,
                now,
            );
            let before = capture.counters.snapshot().rejected_frames;
            let stale = capture.feed_options(
                client,
                (1021, 5001, 0x18, &tcp_timestamp_options(1001, 5000)),
                &old[20..],
                captured,
                now,
            );
            if negotiated {
                assert!(stale.is_empty());
                assert_eq!(capture.counters.snapshot().rejected_frames, before + 1);
                let retry = capture.feed_options(
                    client,
                    (1021, 5001, 0x18, &tcp_timestamp_options(2002, 6000)),
                    &fresh[20..],
                    captured,
                    now,
                );
                assert!(
                    matches!(retry.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "new-epoch.test")
                );
            } else {
                // The no-negotiation control exposes the remaining ambiguity.
                assert!(
                    matches!(stale.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "old-epoch.test")
                );
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_timestamp_reordering_keeps_original_floor_and_drops_missing_option() {
        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let hello = build_tls_client_hello("timestamp.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for floor in [1000_u32, u32::MAX - 3] {
            let mut capture = TcpTestCapture::new();
            capture.feed_options(
                client,
                (1000, 0, 0x02, &tcp_timestamp_options(floor, 0)),
                &[],
                captured,
                now,
            );
            capture.feed_options(
                server,
                (5000, 1001, 0x12, &tcp_timestamp_options(6000, floor)),
                &[],
                captured,
                now,
            );
            // A later SYN retransmission must not move the original floor.
            capture.feed_options(
                client,
                (
                    1000,
                    0,
                    0x02,
                    &tcp_timestamp_options(floor.wrapping_add(8), 0),
                ),
                &[],
                captured,
                now,
            );
            assert!(
                capture
                    .feed_options(
                        client,
                        (
                            1021,
                            5001,
                            0x18,
                            &tcp_timestamp_options(floor.wrapping_add(4), 6000)
                        ),
                        &hello[20..],
                        captured,
                        now
                    )
                    .is_empty()
            );
            let before = capture.counters.snapshot().rejected_frames;
            assert!(
                capture
                    .feed(client, (1001, 5001, 0x18), &hello[..20], captured, now)
                    .is_empty()
            );
            assert_eq!(capture.counters.snapshot().rejected_frames, before + 1);
            let result = capture.feed_options(
                client,
                (1001, 5001, 0x18, &tcp_timestamp_options(floor, 6000)),
                &hello[..20],
                captured,
                now,
            );
            assert!(
                matches!(result.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "timestamp.test")
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_timestamp_late_reply_checks_pending_bytes_and_preserves_opt_out() {
        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let hello = build_tls_client_hello("late-timestamp.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for negotiated in [false, true] {
            for valid in [false, true] {
                let mut capture = TcpTestCapture::new();
                capture.feed_options(
                    client,
                    (1000, 0, 0x02, &tcp_timestamp_options(2000, 0)),
                    &[],
                    captured,
                    now,
                );
                capture.feed_options(
                    client,
                    (
                        1001,
                        5001,
                        0x18,
                        &tcp_timestamp_options(if valid { 2001 } else { 1001 }, 6000),
                    ),
                    &hello[..20],
                    captured,
                    now,
                );
                let reply = tcp_timestamp_options(6000, 2000);
                capture.feed_options(
                    server,
                    (5000, 1001, 0x12, if negotiated { &reply } else { &[] }),
                    &[],
                    captured,
                    now,
                );
                let result = capture.feed_options(
                    client,
                    (1021, 5001, 0x18, &tcp_timestamp_options(2002, 6000)),
                    &hello[20..],
                    captured,
                    now,
                );
                assert_eq!(result.len(), usize::from(valid || !negotiated));
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_timestamp_rejected_peer_data_cannot_expand_tls_ack_evidence() {
        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let hello = build_tls_client_hello("peer-timestamp.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for valid_peer in [false, true] {
            let mut capture = TcpTestCapture::new();
            capture.feed_options(
                client,
                (1000, 0, 0x02, &tcp_timestamp_options(2000, 0)),
                &[],
                captured,
                now,
            );
            capture.feed_options(
                server,
                (5000, 1001, 0x12, &tcp_timestamp_options(6000, 2000)),
                &[],
                captured,
                now,
            );
            capture.feed_options(
                client,
                (1001, 5001, 0x18, &tcp_timestamp_options(2001, 6000)),
                &hello[..20],
                captured,
                now,
            );
            capture.feed_options(
                server,
                (
                    5001,
                    1021,
                    0x18,
                    &tcp_timestamp_options(if valid_peer { 6001 } else { 5001 }, 2001),
                ),
                &[1, 2, 3, 4],
                captured,
                now,
            );
            let result = capture.feed_options(
                client,
                (1021, 5005, 0x18, &tcp_timestamp_options(2002, 6001)),
                &hello[20..],
                captured,
                now,
            );
            assert_eq!(result.len(), usize::from(valid_peer));
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_timestamp_dns_reply_retries_missing_stale_and_wrapped_values() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let dns = dns_response_with_records(
            "timestamp.test",
            1,
            &[("timestamp.test", 1, 60, vec![203, 0, 113, 11])],
        );
        let response = frame_tcp_dns(&[&dns]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for floor in [6000_u32, u32::MAX - 3] {
            let mut capture = TcpTestCapture::new();
            capture.feed_options(
                client,
                (1000, 0, 0x02, &tcp_timestamp_options(2000, 0)),
                &[],
                captured,
                now,
            );
            capture.feed_options(
                server,
                (5000, 1001, 0x12, &tcp_timestamp_options(floor, 2000)),
                &[],
                captured,
                now,
            );
            capture.feed_options(
                server,
                (5001, 1001, 0x18, &tcp_timestamp_options(floor, 2000)),
                &response[..20],
                captured,
                now,
            );
            let before = capture.counters.snapshot().rejected_frames;
            assert!(
                capture
                    .feed(server, (5021, 1001, 0x19), &response[20..], captured, now)
                    .is_empty()
            );
            assert!(
                capture
                    .feed_options(
                        server,
                        (
                            5021,
                            1001,
                            0x18,
                            &tcp_timestamp_options(floor.wrapping_sub(1), 2000)
                        ),
                        &response[20..],
                        captured,
                        now
                    )
                    .is_empty()
            );
            assert_eq!(capture.counters.snapshot().rejected_frames, before + 2);
            let result = capture.feed_options(
                server,
                (
                    5021,
                    1001,
                    0x18,
                    &tcp_timestamp_options(floor.wrapping_add(4), 2000),
                ),
                &response[20..],
                captured,
                now,
            );
            assert!(
                matches!(result.as_slice(), [PcapMsg::DnsMapping { hostname, .. }] if hostname == "timestamp.test")
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_timestamp_dns_request_cannot_advance_peer_after_stale_or_retired_evidence() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let dns = dns_response_with_records(
            "request-timestamp.test",
            1,
            &[("request-timestamp.test", 1, 60, vec![203, 0, 113, 11])],
        );
        let response = frame_tcp_dns(&[&dns]);
        let mut question = dns;
        question[2] &= 0x7f;
        question[6..8].copy_from_slice(&[0, 0]);
        let mut end = 12;
        parse_dns_name(&question, &mut end, 0).unwrap();
        question.truncate(end + 4);
        let request = frame_tcp_dns(&[&question]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        // Establish a known replacement so request/response correlation and
        // both directional ACK bounds participate in the acceptance decision.
        capture.feed(client, (9000, 0, 0x02), &[], captured, now);
        capture.feed(client, (9001, 0, 0x04), &[], captured, now);
        capture.feed_options(
            client,
            (1000, 0, 0x02, &tcp_timestamp_options(2000, 0)),
            &[],
            captured,
            now,
        );
        capture.feed_options(
            server,
            (5000, 1001, 0x12, &tcp_timestamp_options(6000, 2000)),
            &[],
            captured,
            now,
        );
        let before = capture.counters.snapshot().rejected_frames;
        capture.feed_options(
            client,
            (1001, 5001, 0x18, &tcp_timestamp_options(1999, 6000)),
            &request,
            captured,
            now,
        );
        assert_eq!(capture.counters.snapshot().rejected_frames, before + 1);
        assert_eq!(capture.streams.flows[&client].next_sequence, 1001);
        assert_eq!(
            capture.streams.flows[&server]
                .peer_ack_range
                .unwrap()
                .contiguous,
            0
        );
        capture.feed_options(
            client,
            (1001, 5001, 0x18, &tcp_timestamp_options(2001, 6000)),
            &request,
            captured,
            now,
        );
        let request_end = 1001 + request.len() as u32;
        assert_eq!(
            capture.streams.flows[&server]
                .peer_ack_range
                .unwrap()
                .contiguous,
            request.len() as u32
        );
        capture.feed_options(
            server,
            (5001, request_end, 0x18, &tcp_timestamp_options(6001, 2001)),
            &response[..20],
            captured,
            now,
        );
        capture.streams.discard(&client, &capture.counters);
        let before = capture.counters.snapshot().rejected_frames;
        capture.feed_options(
            client,
            (request_end, 5021, 0x11, &tcp_timestamp_options(1999, 6001)),
            &[],
            captured,
            now,
        );
        assert_eq!(capture.counters.snapshot().rejected_frames, before + 1);
        assert_eq!(
            capture.streams.flows[&server]
                .peer_ack_range
                .unwrap()
                .contiguous,
            request.len() as u32
        );
        let result = capture.feed_options(
            server,
            (5021, request_end, 0x18, &tcp_timestamp_options(6002, 2001)),
            &response[20..],
            captured,
            now,
        );
        assert!(
            matches!(result.as_slice(), [PcapMsg::DnsMapping { hostname, .. }] if hostname == "request-timestamp.test")
        );
    }

    #[cfg(feature = "pcap")]
    fn connect_test_capture(client: FlowKey, captured: SystemTime, now: Instant) -> TcpTestCapture {
        let mut capture = TcpTestCapture::new();
        capture.streams.sni_ports = vec![client.remote_port];
        capture.feed(client, (1000, 0, 0x02), &[], captured, now);
        capture.feed(
            reverse_test_flow(client),
            (5000, 1001, 0x12),
            &[],
            captured,
            now,
        );
        capture
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn connect_tunnel_split_headers_and_tls_keep_inner_name_flow_and_time() {
        let request = b"CONNECT authority.test:443 HTTP/1.1\r\nHost: authority.test:443\r\nProxy-Authorization: Basic ZmFrZTpmYWtl\r\n\r\n";
        let response = b"HTTP/1.1 200 Connection established\r\nProxy-Agent: fixture\r\n\r\n";
        let hello = fragment_client_hello(&build_tls_client_hello("inner.test"), &[1, 2, 23]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for port in [443, 3128] {
            let client = flow("203.0.113.1".parse().unwrap(), port, 40001);
            let server = reverse_test_flow(client);
            for (phase, length) in [(0, request.len()), (1, response.len()), (2, hello.len())] {
                for split in 0..=length {
                    let mut capture = connect_test_capture(client, captured, now);
                    let request_split = if phase == 0 { split } else { request.len() / 2 };
                    let response_split = if phase == 1 {
                        split
                    } else {
                        response.len() / 2
                    };
                    let hello_split = if phase == 2 { split } else { hello.len() / 2 };
                    let request_end = 1001 + request.len() as u32;
                    let response_end = 5001 + response.len() as u32;
                    for (offset, bytes) in [
                        (0, &request[..request_split]),
                        (request_split, &request[request_split..]),
                    ] {
                        assert!(
                            capture
                                .feed(
                                    client,
                                    (1001 + offset as u32, 5001, 0x18),
                                    bytes,
                                    captured,
                                    now
                                )
                                .is_empty()
                        );
                    }
                    // Request headers, including fake credentials, are dropped
                    // before the server responds and never become a mapping.
                    assert!(capture.streams.flows[&client].buffer.is_empty());
                    for (offset, bytes) in [
                        (0, &response[..response_split]),
                        (response_split, &response[response_split..]),
                    ] {
                        assert!(
                            capture
                                .feed(
                                    server,
                                    (5001 + offset as u32, request_end, 0x18),
                                    bytes,
                                    captured,
                                    now
                                )
                                .is_empty()
                        );
                    }
                    let mut messages = capture.feed(
                        client,
                        (request_end, response_end, 0x18),
                        &hello[..hello_split],
                        captured + Duration::from_secs(1),
                        now,
                    );
                    messages.extend(capture.feed(
                        client,
                        (request_end + hello_split as u32, response_end, 0x18),
                        &hello[hello_split..],
                        captured + Duration::from_secs(2),
                        now,
                    ));
                    let expected_time =
                        captured + Duration::from_secs(if hello_split == 0 { 2 } else { 1 });
                    assert!(matches!(messages.as_slice(),
                        [PcapMsg::SniMapping { hostname, flow, captured_at, offline: true }]
                        if hostname == "inner.test" && *flow == client && *captured_at == expected_time));
                    capture.streams.finish(&capture.counters);
                    assert_eq!(capture.streams.allocated_bytes, 0);
                    assert_eq!(capture.counters.snapshot().rejected_frames, 0);
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn connect_tunnel_coalesced_hello_waits_for_response_and_emits_once() {
        let client = flow("203.0.113.1".parse().unwrap(), 3128, 8443);
        let server = reverse_test_flow(client);
        let request = b"CONNECT [2001:db8::1]:443 HTTP/1.0\r\n\r\n";
        let response = b"HTTP/1.0 201 Tunnel\r\n\r\n";
        let hello = build_tls_client_hello("coalesced-inner.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        // A client port can also be a configured service port; the observed
        // request still determines which direction carries the HTTP response.
        capture.streams.sni_ports = vec![3128, 8443];
        capture.feed(client, (1000, 0, 0x02), &[], captured, now);
        capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
        let mut coalesced = request.to_vec();
        coalesced.extend_from_slice(&hello);
        assert!(
            capture
                .feed(client, (1001, 5001, 0x18), &coalesced, captured, now)
                .is_empty()
        );
        assert!(capture.streams.flows[&client].state == TcpStreamState::AwaitingConnectResponse);
        assert_eq!(capture.streams.flows[&client].buffer, hello);
        let mut server_bytes = response.to_vec();
        server_bytes.extend_from_slice(b"opaque tunnel response");
        let messages = capture.feed(
            server,
            (5001, 1001 + coalesced.len() as u32, 0x18),
            &server_bytes,
            captured + Duration::from_secs(1),
            now,
        );
        assert!(
            matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, flow, captured_at, .. }]
            if hostname == "coalesced-inner.test" && *flow == client && *captured_at == captured)
        );
        assert!(
            capture
                .feed(
                    server,
                    (5001, 1001 + coalesced.len() as u32, 0x18),
                    &server_bytes,
                    captured + Duration::from_secs(2),
                    now
                )
                .is_empty()
        );
        assert_eq!(capture.streams.allocated_bytes, 0);
        assert_eq!(capture.counters.snapshot().mappings, 1);
        assert_eq!(capture.counters.snapshot().rejected_frames, 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn connect_tunnel_rejects_failed_and_malformed_preludes_without_fallback() {
        let client = flow("203.0.113.1".parse().unwrap(), 3128, 40001);
        let server = reverse_test_flow(client);
        let valid_request = b"CONNECT authority.test:443 HTTP/1.1\r\n\r\n";
        let valid_response = b"HTTP/1.1 200 Established\r\n\r\n";
        let hello = build_tls_client_hello("must-not-appear.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for request in [
            &b"GET / HTTP/1.1\r\nHost: authority.test\r\n\r\n"[..],
            &b"CONNECT authority.test HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT authority.test:0 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT authority.test:65536 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT authority.test:443 HTTP/2.0\r\n\r\n"[..],
            &b"CONNECT user:secret@authority.test:443 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT authority.test:443 HTTP/1.1\r\nBad Name: value\r\n\r\n"[..],
            &b"CONNECT authority.test:443 HTTP/1.1\r\n Folded: value\r\n\r\n"[..],
            &b"CONNECT authority.test:443 HTTP/1.1\r\nContent-Length: 1\r\n\r\n"[..],
            &b"CONNECT authority.test:443 HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"[..],
            &b"CONNECT authority.test:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        ] {
            let mut capture = connect_test_capture(client, captured, now);
            assert!(capture.feed(client, (1001, 5001, 0x18), request, captured, now).is_empty());
            assert!(capture.feed(server, (5001, 1001 + request.len() as u32, 0x18), valid_response, captured, now).is_empty());
            assert!(capture.feed(client, (1001 + request.len() as u32, 5001, 0x18), &hello, captured, now).is_empty());
            assert!(capture.streams.flows[&client].state == TcpStreamState::Blocked);
            assert_eq!(capture.streams.allocated_bytes, 0);
            assert!(capture.counters.snapshot().rejected_frames > 0);
        }
        for response in [
            &b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"[..],
            &b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..],
            &b"HTTP/1.1 101 Switching Protocols\r\n\r\n"[..],
            &b"HTTP/2.0 200 Established\r\n\r\n"[..],
            &b"HTTP/1.1 200Established\r\n\r\n"[..],
            &b"HTTP/1.1 2xx Established\r\n\r\n"[..],
            &b"HTTP/1.1 200 Established\r\nBad Name: value\r\n\r\n"[..],
            &b"HTTP/1.1 200 Established\r\nContent-Length: 0\r\n\r\n"[..],
            &b"HTTP/1.1 200 Established\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        ] {
            let mut capture = connect_test_capture(client, captured, now);
            capture.feed(client, (1001, 5001, 0x18), valid_request, captured, now);
            assert!(
                capture
                    .feed(
                        server,
                        (5001, 1001 + valid_request.len() as u32, 0x18),
                        response,
                        captured,
                        now
                    )
                    .is_empty()
            );
            assert!(
                capture
                    .feed(
                        client,
                        (1001 + valid_request.len() as u32, 5001, 0x18),
                        &hello,
                        captured,
                        now
                    )
                    .is_empty()
            );
            assert!(capture.streams.flows[&client].state == TcpStreamState::Blocked);
            assert_eq!(capture.streams.allocated_bytes, 0);
        }
        assert!(valid_connect_header(
            b"CONNECT authority.test:443 HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
            false
        ));
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn connect_tunnel_requires_handshake_contiguous_response_and_request_ack() {
        let client = flow("203.0.113.1".parse().unwrap(), 3128, 40001);
        let server = reverse_test_flow(client);
        let request = b"CONNECT authority.test:443 HTTP/1.1\r\n\r\n";
        let response = b"HTTP/1.1 200 Established\r\n\r\n";
        let hello = build_tls_client_hello("verified-inner.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        let request_end = 1001 + request.len() as u32;
        for case in [
            "no-synack",
            "wrong-ack",
            "future-ack",
            "gap",
            "no-ack",
            "clock",
            "replacement",
        ] {
            let mut capture = if case == "no-synack" {
                let mut capture = TcpTestCapture::new();
                capture.streams.sni_ports = vec![3128];
                capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                capture
            } else {
                connect_test_capture(client, captured, now)
            };
            capture.feed(client, (1001, 5001, 0x18), request, captured, now);
            if case == "replacement" {
                capture.feed(server, (6000, 1001, 0x12), &[], captured, now);
            }
            let sequence = if case == "gap" { 5002 } else { 5001 };
            let ack = match case {
                "wrong-ack" => request_end - 1,
                "future-ack" => request_end + 1,
                _ => request_end,
            };
            let flags = if case == "no-ack" { 0x08 } else { 0x18 };
            let response_time = if case == "clock" {
                captured - Duration::from_secs(1)
            } else {
                captured
            };
            assert!(
                capture
                    .feed(server, (sequence, ack, flags), response, response_time, now)
                    .is_empty(),
                "{case}"
            );
            assert!(
                capture
                    .feed(client, (request_end, 5001, 0x18), &hello, captured, now)
                    .is_empty(),
                "{case}"
            );
            assert_eq!(capture.streams.allocated_bytes, 0, "{case}");
            assert!(capture.counters.snapshot().rejected_frames > 0, "{case}");
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn connect_tunnel_missing_and_partial_preludes_finish_as_unresolved() {
        let client = flow("203.0.113.1".parse().unwrap(), 3128, 40001);
        let server = reverse_test_flow(client);
        let request = b"CONNECT authority.test:443 HTTP/1.1\r\n\r\n";
        let response = b"HTTP/1.1 200 Established\r\n\r\n";
        let hello = build_tls_client_hello("pending-inner.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for case in [
            "request",
            "missing-response",
            "response",
            "missing-hello",
            "partial-hello",
        ] {
            let mut capture = connect_test_capture(client, captured, now);
            let request_bytes = if case == "request" {
                &request[..8]
            } else {
                &request[..]
            };
            capture.feed(client, (1001, 5001, 0x18), request_bytes, captured, now);
            if case == "response" {
                capture.feed(
                    server,
                    (5001, 1001 + request.len() as u32, 0x18),
                    &response[..12],
                    captured,
                    now,
                );
            }
            if matches!(case, "missing-hello" | "partial-hello") {
                capture.feed(
                    server,
                    (5001, 1001 + request.len() as u32, 0x18),
                    response,
                    captured,
                    now,
                );
            }
            if case == "missing-response" {
                assert!(
                    capture
                        .feed(
                            client,
                            (1001 + request.len() as u32, 5001, 0x18),
                            &hello,
                            captured,
                            now
                        )
                        .is_empty()
                );
                assert!(
                    capture.streams.flows[&client].state == TcpStreamState::AwaitingConnectResponse
                );
            }
            if case == "partial-hello" {
                capture.feed(
                    client,
                    (
                        1001 + request.len() as u32,
                        5001 + response.len() as u32,
                        0x18,
                    ),
                    &hello[..10],
                    captured,
                    now,
                );
            }
            assert_eq!(capture.counters.snapshot().mappings, 0, "{case}");
            assert_eq!(capture.counters.snapshot().rejected_frames, 0, "{case}");
            capture.streams.finish(&capture.counters);
            assert_eq!(capture.counters.snapshot().rejected_frames, 1, "{case}");
            assert_eq!(capture.streams.allocated_bytes, 0, "{case}");
            capture.streams.finish(&capture.counters);
            assert_eq!(capture.counters.snapshot().rejected_frames, 1, "{case}");
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn connect_tunnel_header_and_shared_memory_bounds_are_enforced() {
        let client = flow("203.0.113.1".parse().unwrap(), 3128, 40001);
        let server = reverse_test_flow(client);
        let request = b"CONNECT authority.test:443 HTTP/1.1\r\n\r\n";
        let hello = build_tls_client_hello("bounded-inner.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for response in [false, true] {
            let mut capture = connect_test_capture(client, captured, now);
            if response {
                capture.feed(client, (1001, 5001, 0x18), request, captured, now);
            }
            let prefix: &[u8] = if response {
                b"HTTP/1.1 200 Established\r\nPad: "
            } else {
                b"CONNECT authority.test:443 HTTP/1.1\r\nPad: "
            };
            let mut header = prefix.to_vec();
            header.resize(HTTP_CONNECT_MAX_HEADER_BYTES, b'x');
            let (direction, sequence, ack) = if response {
                (server, 5001, 1001 + request.len() as u32)
            } else {
                (client, 1001, 5001)
            };
            assert!(
                capture
                    .feed(direction, (sequence, ack, 0x18), &header, captured, now)
                    .is_empty()
            );
            assert_eq!(capture.streams.allocated_bytes, 0);
            assert!(capture.streams.flows[&client].state == TcpStreamState::Blocked);
            header[HTTP_CONNECT_MAX_HEADER_BYTES - 4..].copy_from_slice(b"\r\n\r\n");
            let mut buffer = Vec::new();
            assert_eq!(
                append_connect_header(&mut buffer, &header, HTTP_CONNECT_MAX_HEADER_BYTES),
                Some((HTTP_CONNECT_MAX_HEADER_BYTES, true))
            );
            assert!(valid_connect_header(&buffer, response));
        }
        let mut capture = connect_test_capture(client, captured, now);
        capture.streams.max_bytes = 64;
        capture.feed(client, (1001, 5001, 0x18), request, captured, now);
        let response = b"HTTP/1.1 200 Established\r\nPad: 01234567890123456789\r\n\r\n";
        capture.feed(
            server,
            (5001, 1001 + request.len() as u32, 0x18),
            &response[..32],
            captured,
            now,
        );
        capture.feed(
            client,
            (1001 + request.len() as u32, 5033, 0x18),
            &hello[..30],
            captured,
            now,
        );
        assert!(capture.streams.allocated_bytes > 32);
        assert!(
            capture
                .feed(
                    server,
                    (5033, 1031 + request.len() as u32, 0x18),
                    &response[32..],
                    captured,
                    now
                )
                .is_empty()
        );
        assert_eq!(capture.streams.allocated_bytes, 0);
        assert!(capture.streams.flows[&client].state == TcpStreamState::Blocked);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn connect_tunnel_response_overlap_is_verified_before_inner_sni() {
        let client = flow("203.0.113.1".parse().unwrap(), 3128, 40001);
        let server = reverse_test_flow(client);
        let request = b"CONNECT authority.test:443 HTTP/1.1\r\n\r\n";
        let response = b"HTTP/1.1 200 Established\r\n\r\n";
        let hello = build_tls_client_hello("overlap-inner.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for conflict in [false, true] {
            let mut capture = connect_test_capture(client, captured, now);
            capture.feed(client, (1001, 5001, 0x18), request, captured, now);
            capture.feed(
                server,
                (5001, 1001 + request.len() as u32, 0x18),
                &response[..16],
                captured,
                now,
            );
            let mut overlap = response[8..].to_vec();
            if conflict {
                overlap[0] = b'\t';
            }
            assert!(
                capture
                    .feed(
                        server,
                        (5009, 1001 + request.len() as u32, 0x18),
                        &overlap,
                        captured,
                        now
                    )
                    .is_empty()
            );
            let messages = capture.feed(
                client,
                (
                    1001 + request.len() as u32,
                    5001 + response.len() as u32,
                    0x18,
                ),
                &hello,
                captured,
                now,
            );
            assert_eq!(messages.len(), usize::from(!conflict));
            assert_eq!(capture.streams.allocated_bytes, 0);
            assert_eq!(
                capture.counters.snapshot().rejected_frames,
                u64::from(conflict)
            );
        }
        let mut capture = connect_test_capture(client, captured, now);
        capture.feed(client, (1001, 5001, 0x18), request, captured, now);
        capture.feed(
            server,
            (5001, 1001 + request.len() as u32, 0x19),
            &response[..16],
            captured,
            now,
        );
        assert!(capture.streams.flows[&client].state == TcpStreamState::Blocked);
        assert_eq!(capture.streams.allocated_bytes, 0);
        assert_eq!(capture.counters.snapshot().rejected_frames, 1);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn connect_tunnel_reused_and_unanchored_epochs_do_not_enable_tunnel_fallback() {
        let client = flow("203.0.113.1".parse().unwrap(), 3128, 40001);
        let server = reverse_test_flow(client);
        let request = b"CONNECT authority.test:443 HTTP/1.1\r\n\r\n";
        let response = b"HTTP/1.1 200 Established\r\n\r\n";
        let hello = build_tls_client_hello("direct-control.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for first_response in [false, true] {
            let mut capture = TcpTestCapture::new();
            capture.streams.sni_ports = vec![3128, 40001];
            if first_response {
                capture.feed(server, (5001, 1001, 0x18), response, captured, now);
            } else {
                capture.feed(client, (1001, 5001, 0x18), request, captured, now);
            }
            assert!(
                capture
                    .feed(client, (2000, 5001, 0x18), &hello, captured, now)
                    .is_empty()
            );
            capture.feed(client, (3000, 0, 0x02), &[], captured, now);
            capture.feed(server, (6000, 3001, 0x12), &[], captured, now);
            assert!(
                capture
                    .feed(client, (3001, 6001, 0x18), request, captured, now)
                    .is_empty()
            );
            assert!(capture.streams.flows[&client].state == TcpStreamState::Blocked);
            // Ordinary direct TLS still recovers in a new ordered epoch.
            capture.feed(client, (7000, 0, 0x02), &[], captured, now);
            capture.feed(server, (8000, 7001, 0x12), &[], captured, now);
            let messages = capture.feed(client, (7001, 8001, 0x18), &hello, captured, now);
            assert!(
                matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "direct-control.test")
            );
        }
        let mut unconfigured = TcpTestCapture::new();
        unconfigured.feed(client, (1000, 0, 0x02), &[], captured, now);
        unconfigured.feed(server, (5000, 1001, 0x12), &[], captured, now);
        unconfigured.feed(client, (1001, 5001, 0x18), request, captured, now);
        unconfigured.feed(
            server,
            (5001, 1001 + request.len() as u32, 0x18),
            response,
            captured,
            now,
        );
        assert!(
            unconfigured
                .feed(
                    client,
                    (
                        1001 + request.len() as u32,
                        5001 + response.len() as u32,
                        0x18
                    ),
                    &hello,
                    captured,
                    now
                )
                .is_empty()
        );
        assert!(unconfigured.streams.flows.is_empty());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn connect_tunnel_timestamps_gate_request_reply_and_pending_inner_sni() {
        let client = flow("203.0.113.1".parse().unwrap(), 3128, 40001);
        let server = reverse_test_flow(client);
        let mut request = b"CONNECT authority.test:443 HTTP/1.1\r\n\r\n".to_vec();
        let hello = build_tls_client_hello("timestamp-inner.test");
        request.extend_from_slice(&hello);
        let request_end = 1001 + request.len() as u32;
        let response = b"HTTP/1.1 200 Established\r\n\r\n";
        let captured = SystemTime::now();
        let now = Instant::now();
        for missing in [false, true] {
            let mut capture = TcpTestCapture::new();
            capture.streams.sni_ports = vec![3128];
            capture.feed_options(
                client,
                (1000, 0, 0x02, &tcp_timestamp_options(2000, 0)),
                &[],
                captured,
                now,
            );
            capture.feed_options(
                server,
                (5000, 1001, 0x12, &tcp_timestamp_options(6000, 2000)),
                &[],
                captured,
                now,
            );
            let old_request = tcp_timestamp_options(1999, 6000);
            let old_response = tcp_timestamp_options(5999, 2001);
            assert!(
                capture
                    .feed_options(
                        client,
                        (1001, 5001, 0x18, if missing { &[] } else { &old_request }),
                        &request,
                        captured,
                        now,
                    )
                    .is_empty()
            );
            assert!(capture.streams.flows[&client].connect.is_none());
            assert_eq!(capture.streams.flows[&client].contiguous_bytes, 0);
            assert!(
                capture
                    .feed_options(
                        client,
                        (1001, 5001, 0x18, &tcp_timestamp_options(2001, 6000)),
                        &request,
                        captured,
                        now,
                    )
                    .is_empty()
            );
            assert!(
                capture.streams.flows[&client].state == TcpStreamState::AwaitingConnectResponse
            );
            assert!(
                capture
                    .feed_options(
                        server,
                        (
                            5001,
                            request_end,
                            0x18,
                            if missing { &[] } else { &old_response },
                        ),
                        response,
                        captured + Duration::from_secs(1),
                        now,
                    )
                    .is_empty()
            );
            let pending = &capture.streams.flows[&client];
            assert!(pending.state == TcpStreamState::AwaitingConnectResponse);
            assert_eq!(pending.buffer, hello);
            assert!(pending.connect.as_ref().unwrap().response.is_empty());
            assert_eq!(pending.peer_ack_range.as_ref().unwrap().contiguous, 0);
            assert_eq!(capture.counters.snapshot().rejected_frames, 2);
            let messages = capture.feed_options(
                server,
                (5001, request_end, 0x18, &tcp_timestamp_options(6001, 2001)),
                response,
                captured + Duration::from_secs(2),
                now,
            );
            assert!(matches!(messages.as_slice(),
                [PcapMsg::SniMapping { hostname, flow, captured_at, .. }]
                if hostname == "timestamp-inner.test" && *flow == client && *captured_at == captured));
            assert_eq!(capture.counters.snapshot().mappings, 1);
            assert_eq!(capture.counters.snapshot().rejected_frames, 2);
            assert_eq!(capture.streams.allocated_bytes, 0);
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn only_resolver_direction_dns_answers_supply_hostname_evidence() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let captured = SystemTime::now();
        let now = Instant::now();
        let dns = dns_response_with_records(
            "resolver.test",
            1,
            &[("resolver.test", 1, 60, vec![203, 0, 113, 11])],
        );
        let framed = frame_tcp_dns(&[&dns]);

        for (flow, response_direction) in [
            (client, false),
            (server, true),
            (
                FlowKey {
                    remote_port: DNS_PORT,
                    ..server
                },
                true,
            ),
        ] {
            let mut capture = TcpTestCapture::new();
            let datagram = TransportPacket {
                src_ip: flow.local_ip,
                dst_ip: flow.remote_ip,
                src_port: flow.local_port,
                dst_port: flow.remote_port,
                proto: TransportProto::Udp,
                tcp_sequence: 0,
                tcp_acknowledgement: 0,
                tcp_flags: 0,
                tcp_timestamp: None,
                payload: &dns,
            };
            capture.streams.handle_packet(
                datagram,
                captured,
                now,
                &capture.sender,
                &capture.stop,
                &capture.counters,
            );
            let udp: Vec<_> = capture.receiver.try_iter().collect();

            // A self-contained frame before SYN takes the midstream fallback.
            let midstream = capture.feed(flow, (900, 1001, 0x18), &framed, captured, now);
            // A captured handshake enables stream reassembly, including split frames.
            capture.feed(flow, (5000, 1001, 0x12), &[], captured, now);
            assert!(
                capture
                    .feed(flow, (5001, 1001, 0x18), &framed[..10], captured, now)
                    .is_empty()
            );
            let reassembled = capture.feed(flow, (5011, 1001, 0x18), &framed[10..], captured, now);
            for messages in [udp, midstream, reassembled] {
                if response_direction {
                    assert!(
                        matches!(messages.as_slice(), [PcapMsg::DnsMapping { hostname, ttl_seconds:60, .. }] if hostname == "resolver.test")
                    );
                } else {
                    assert!(messages.is_empty(), "toward the resolver: {messages:?}");
                }
            }
            assert_eq!(
                capture.counters.snapshot().mappings,
                if response_direction { 3 } else { 0 }
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_reorders_tls_permutations_and_keeps_first_byte_time() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = fragment_client_hello(&build_tls_client_hello("reordered.test"), &[1, 2, 27]);
        let boundaries = [0, 2, 25, 43, hello.len()];
        let captured = SystemTime::now() - Duration::from_secs(10);
        let now = Instant::now();
        for syn_sequence in [1000u32, u32::MAX - 20] {
            for first in 0..4 {
                for second in 0..4 {
                    for third in 0..4 {
                        if first == second || first == third || second == third {
                            continue;
                        }
                        let order = [first, second, third, 6 - first - second - third];
                        let first_byte_time = captured
                            + Duration::from_secs(
                                order.iter().position(|part| *part == 0).unwrap() as u64 + 1,
                            );
                        let mut capture = TcpTestCapture::new();
                        capture.feed(flow, (syn_sequence, 0, 0x02), &[], captured, now);
                        for (arrival, part) in order.into_iter().enumerate() {
                            let start = boundaries[part];
                            let end = boundaries[part + 1];
                            let messages = capture.feed(
                                flow,
                                (syn_sequence.wrapping_add(1 + start as u32), 0, 0x18),
                                &hello[start..end],
                                captured + Duration::from_secs(arrival as u64 + 1),
                                now,
                            );
                            if arrival == 3 {
                                assert!(matches!(
                                    messages.as_slice(),
                                    [PcapMsg::SniMapping { hostname, captured_at, .. }]
                                        if hostname == "reordered.test"
                                            && *captured_at == first_byte_time
                                ));
                            } else {
                                assert!(messages.is_empty(), "a missing range cannot emit SNI");
                            }
                        }
                        assert_eq!(capture.streams.allocated_bytes, 0);
                        assert_eq!(capture.counters.snapshot().rejected_frames, 0);
                    }
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_reorders_dns_without_refreshing_queued_timestamps() {
        let flow = reverse_test_flow(flow("203.0.113.1".parse().unwrap(), 53, 53000));
        let first = dns_response_with_records(
            "earlier-sequence.test",
            1,
            &[("earlier-sequence.test", 1, 120, vec![203, 0, 113, 1])],
        );
        let second = dns_response_with_records(
            "earlier-capture.test",
            1,
            &[("earlier-capture.test", 1, 30, vec![203, 0, 113, 2])],
        );
        let first = frame_tcp_dns(&[&first]);
        let second = frame_tcp_dns(&[&second]);
        let captured = SystemTime::now() - Duration::from_secs(10);
        let now = Instant::now();
        let syn_sequence = u32::MAX - 20;
        let mut capture = TcpTestCapture::new();
        capture.feed(flow, (syn_sequence, 1001, 0x12), &[], captured, now);
        for seconds in [1, 2] {
            assert!(
                capture
                    .feed(
                        flow,
                        (
                            syn_sequence.wrapping_add(1 + first.len() as u32),
                            1001,
                            0x18
                        ),
                        &second,
                        captured + Duration::from_secs(seconds),
                        now,
                    )
                    .is_empty()
            );
            assert_eq!(capture.streams.flows[&flow].pending.len(), 1);
            assert_eq!(capture.streams.allocated_bytes, second.len());
        }
        let messages = capture.feed(
            flow,
            (syn_sequence.wrapping_add(1), 1001, 0x18),
            &[first, second].concat(),
            captured + Duration::from_secs(3),
            now,
        );
        assert_eq!(messages.len(), 2);
        for (message, expected, ttl, seconds) in [
            (&messages[0], "earlier-sequence.test", 120, 3),
            (&messages[1], "earlier-capture.test", 30, 1),
        ] {
            assert!(matches!(
                message,
                PcapMsg::DnsMapping { hostname, ttl_seconds, captured_at, .. }
                    if hostname == expected && *ttl_seconds == ttl
                        && *captured_at == captured + Duration::from_secs(seconds)
            ));
        }
        assert!(capture.streams.flows[&flow].pending.is_empty());
        assert_eq!(capture.counters.snapshot().rejected_frames, 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_checks_queued_overlaps_before_emitting_any_mapping() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("queued-overlap.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for conflict in ["none", "future", "gap-fill"] {
            let mut capture = TcpTestCapture::new();
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            for _ in 0..16 {
                assert!(
                    capture
                        .feed(flow, (1031, 0, 0x18), &hello[30..50], captured, now)
                        .is_empty()
                );
                assert_eq!(capture.streams.allocated_bytes, 20);
                assert_eq!(capture.streams.flows[&flow].pending.len(), 1);
            }
            let mut overlapping = hello[20..60].to_vec();
            if conflict == "future" {
                overlapping[10] ^= 1;
            }
            assert!(
                capture
                    .feed(flow, (1021, 0, 0x18), &overlapping, captured, now)
                    .is_empty()
            );
            let mut fill = hello.clone();
            if conflict == "gap-fill" {
                fill[35] ^= 1;
            }
            let messages = capture.feed(flow, (1001, 0, 0x18), &fill, captured, now);
            if conflict == "none" {
                assert!(
                    matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }]
                    if hostname == "queued-overlap.test")
                );
                assert_eq!(capture.counters.snapshot().rejected_frames, 0);
            } else {
                assert!(messages.is_empty());
                assert!(capture.streams.flows[&flow].state == TcpStreamState::Blocked);
                assert!(
                    capture
                        .feed(flow, (1001, 0, 0x18), &hello, captured, now)
                        .is_empty()
                );
                assert_eq!(capture.counters.snapshot().rejected_frames, 1);
            }
            assert_eq!(capture.streams.allocated_bytes, 0);
        }

        // A later conflict in this same packet must also suppress an otherwise
        // complete earlier DNS frame: validate all queued overlaps before emit.
        let dns_flow = reverse_test_flow(FlowKey {
            remote_port: 53,
            ..flow
        });
        let response = dns_response_with_records(
            "queued-conflict.test",
            1,
            &[("queued-conflict.test", 1, 60, vec![203, 0, 113, 1])],
        );
        let one_frame = frame_tcp_dns(&[&response]);
        let mut both = frame_tcp_dns(&[&response, &response]);
        let queued_start = one_frame.len() + 20;
        let mut capture = TcpTestCapture::new();
        capture.feed(dns_flow, (1000, 1, 0x12), &[], captured, now);
        assert!(
            capture
                .feed(
                    dns_flow,
                    (1001 + queued_start as u32, 1, 0x18),
                    &both[queued_start..],
                    captured,
                    now,
                )
                .is_empty()
        );
        both[queued_start + 5] ^= 1;
        assert!(
            capture
                .feed(dns_flow, (1001, 1, 0x18), &both, captured, now)
                .is_empty()
        );
        assert_eq!(capture.counters.snapshot().mappings, 0);
        assert_eq!(capture.counters.snapshot().rejected_frames, 1);
        assert_eq!(capture.streams.allocated_bytes, 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_bounds_sparse_ranges_and_allows_a_full_queue_to_drain() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("bounded-reordering.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for overflow in [false, true] {
            let mut capture = TcpTestCapture::new();
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            for index in 1..=TCP_REASSEMBLY_MAX_PENDING {
                assert!(
                    capture
                        .feed(
                            flow,
                            (1001 + index as u32, 0, 0x18),
                            &hello[index..index + 1],
                            captured,
                            now,
                        )
                        .is_empty()
                );
            }
            assert_eq!(
                capture.streams.flows[&flow].pending.len(),
                TCP_REASSEMBLY_MAX_PENDING
            );
            assert_eq!(capture.streams.allocated_bytes, TCP_REASSEMBLY_MAX_PENDING);
            if overflow {
                let index = TCP_REASSEMBLY_MAX_PENDING + 1;
                assert!(
                    capture
                        .feed(
                            flow,
                            (1001 + index as u32, 0, 0x18),
                            &hello[index..index + 1],
                            captured,
                            now,
                        )
                        .is_empty()
                );
            }
            let messages = capture.feed(flow, (1001, 0, 0x18), &hello, captured, now);
            if overflow {
                assert!(messages.is_empty());
                assert!(capture.streams.flows[&flow].state == TcpStreamState::Blocked);
                assert_eq!(capture.counters.snapshot().rejected_frames, 1);
            } else {
                assert!(
                    matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }]
                    if hostname == "bounded-reordering.test")
                );
                assert_eq!(capture.counters.snapshot().rejected_frames, 0);
            }
            assert_eq!(capture.streams.allocated_bytes, 0);
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_pending_allocations_and_drain_copies_share_the_budget() {
        let first = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let second = FlowKey {
            local_port: 40002,
            ..first
        };
        let hello = build_tls_client_hello("pending-budget.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.streams.max_bytes = 48;
        for flow in [first, second] {
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            assert!(
                capture
                    .feed(flow, (1021, 0, 0x18), &hello[20..40], captured, now)
                    .is_empty()
            );
        }
        assert_eq!(capture.streams.allocated_bytes, 40);
        assert!(
            capture
                .feed(first, (1046, 0, 0x18), &hello[45..54], captured, now)
                .is_empty()
        );
        assert!(capture.streams.flows[&first].state == TcpStreamState::Blocked);
        assert_eq!(capture.streams.allocated_bytes, 20);
        assert_eq!(capture.counters.snapshot().rejected_frames, 1);

        // Queueing and protocol assembly momentarily own separate copies.
        // The popped segment must remain charged until that copy is dropped.
        let mut capture = TcpTestCapture::new();
        capture.streams.max_bytes = hello.len();
        capture.feed(first, (1000, 0, 0x02), &[], captured, now);
        assert!(
            capture
                .feed(first, (1006, 0, 0x18), &hello[5..], captured, now)
                .is_empty()
        );
        assert_eq!(capture.streams.allocated_bytes, hello.len() - 5);
        assert!(
            capture
                .feed(first, (1001, 0, 0x18), &hello[..5], captured, now)
                .is_empty()
        );
        assert!(capture.streams.flows[&first].state == TcpStreamState::Blocked);
        assert_eq!(capture.streams.allocated_bytes, 0);
        assert_eq!(capture.counters.snapshot().rejected_frames, 1);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_rejects_unbounded_and_half_space_sequence_gaps() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("bounded-gap.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for ahead in [TCP_REASSEMBLY_MAX_WINDOW as u32, 0x8000_0000] {
            let mut capture = TcpTestCapture::new();
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            assert!(
                capture
                    .feed(
                        flow,
                        (1001u32.wrapping_add(ahead), 0, 0x18),
                        &[0],
                        captured,
                        now,
                    )
                    .is_empty()
            );
            assert!(capture.streams.flows[&flow].state == TcpStreamState::Blocked);
            assert_eq!(capture.streams.allocated_bytes, 0);
            assert_eq!(capture.counters.snapshot().rejected_frames, 1);
            assert!(
                capture
                    .feed(flow, (1001, 0, 0x18), &hello, captured, now)
                    .is_empty()
            );
            capture.feed(flow, (2000, 0, 0x02), &[], captured, now);
            assert!(!capture.streams.flows[&flow].reorder_allowed);
            assert!(matches!(
                capture.feed(flow, (2001, 0, 0x18), &hello, captured, now).as_slice(),
                [PcapMsg::SniMapping { hostname, .. }] if hostname == "bounded-gap.test"
            ));
        }
        let mut capture = TcpTestCapture::new();
        capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
        assert!(
            capture
                .feed(
                    flow,
                    (1000 + TCP_REASSEMBLY_MAX_WINDOW as u32, 0, 0x18),
                    &[0],
                    captured,
                    now,
                )
                .is_empty()
        );
        assert_eq!(capture.streams.flows[&flow].pending.len(), 1);
        assert_eq!(capture.streams.allocated_bytes, 1);
        assert_eq!(capture.counters.snapshot().rejected_frames, 0);
        capture.streams.finish(&capture.counters);
        assert_eq!(capture.counters.snapshot().rejected_frames, 1);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_first_syn_ack_inherits_queue_permission_only_once() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "first-epoch.test",
            1,
            &[("first-epoch.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for syn_payload_len in [0, 7] {
            let acknowledgement = 1001 + syn_payload_len as u32;
            let mut capture = TcpTestCapture::new();
            capture.feed(
                client,
                (1000, 0, 0x02),
                &response[..syn_payload_len],
                captured,
                now,
            );
            capture.feed(server, (5000, acknowledgement, 0x12), &[], captured, now);
            assert!(capture.streams.flows[&server].reorder_allowed);
            assert!(
                capture
                    .feed(
                        server,
                        (5021, acknowledgement, 0x18),
                        &response[20..],
                        captured,
                        now,
                    )
                    .is_empty()
            );
            let queued = capture.streams.flows[&server].pending_bytes();
            capture.feed(server, (5000, acknowledgement, 0x12), &[], captured, now);
            assert_eq!(capture.streams.flows[&server].pending_bytes(), queued);
            assert!(capture.streams.flows[&server].reorder_allowed);
            assert!(matches!(
                capture.feed(server, (5001, acknowledgement, 0x18), &response[..20], captured, now).as_slice(),
                [PcapMsg::DnsMapping { hostname, .. }] if hostname == "first-epoch.test"
            ));
            assert_eq!(capture.counters.snapshot().rejected_frames, 0);
        }
        for reason in ["seen-server", "seen-client", "bad-ack", "history-overflow"] {
            let mut capture = TcpTestCapture::new();
            capture.streams.max_history = 2;
            if reason == "seen-client" {
                capture.feed(client, (900, 0, 0x10), &[], captured, now);
            }
            capture.feed(client, (1000, 0, 0x02), &[], captured, now);
            if reason == "seen-server" {
                capture.feed(server, (5001, 1001, 0x10), &[], captured, now);
            }
            if reason == "history-overflow" {
                for local_port in [53001, 53002] {
                    let other = FlowKey {
                        local_port,
                        ..client
                    };
                    capture.feed(other, (900, 0, 0x10), &[], captured, now);
                }
                assert!(!capture.streams.reorder_history_complete);
            }
            let acknowledgement = if reason == "bad-ack" { 999 } else { 1001 };
            capture.feed(server, (5000, acknowledgement, 0x12), &[], captured, now);
            assert!(!capture.streams.flows[&server].reorder_allowed, "{reason}");
            assert!(
                capture
                    .feed(
                        server,
                        (5021, acknowledgement, 0x18),
                        &response[20..],
                        captured,
                        now,
                    )
                    .is_empty()
            );
            assert!(capture.streams.flows[&server].state == TcpStreamState::Blocked);
            assert!(
                capture
                    .feed(
                        server,
                        (5001, acknowledgement, 0x18),
                        &response,
                        captured,
                        now,
                    )
                    .is_empty()
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn configured_sni_ports_select_fallback_and_reassembled_client_hellos() {
        let captured = SystemTime::now();
        let now = Instant::now();
        let hello = build_tls_client_hello("alternate-port.test");
        for ports in [vec![443], vec![8443, 9443]] {
            for port in [443u16, 8443, 9443, 65535] {
                for mode in [
                    "fallback",
                    "ordered",
                    "reordered",
                    "replacement",
                    "stale-ack",
                ] {
                    let client = flow("203.0.113.1".parse().unwrap(), port, 40001);
                    let server = reverse_test_flow(client);
                    let mut capture = TcpTestCapture::new();
                    capture.streams.sni_ports = ports.clone();
                    let mut messages = Vec::new();
                    if mode == "fallback" {
                        messages.extend(capture.feed(
                            client,
                            (1001, 5001, 0x18),
                            &hello,
                            captured,
                            now,
                        ));
                    } else {
                        if matches!(mode, "replacement" | "stale-ack") {
                            capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                            capture.feed(server, (6000, 1001, 0x12), &[], captured, now);
                            capture.feed(client, (1001, 6001, 0x14), &[], captured, now);
                        }
                        capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                        capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
                        let tail_ack = if mode == "stale-ack" { 6001 } else { 5001 };
                        if mode == "reordered" {
                            assert!(
                                capture
                                    .feed(
                                        client,
                                        (1021, tail_ack, 0x18),
                                        &hello[20..],
                                        captured,
                                        now
                                    )
                                    .is_empty()
                            );
                        }
                        messages.extend(capture.feed(
                            client,
                            (1001, 5001, 0x18),
                            &hello[..20],
                            captured,
                            now,
                        ));
                        if mode != "reordered" {
                            messages.extend(capture.feed(
                                client,
                                (1021, tail_ack, 0x18),
                                &hello[20..],
                                captured,
                                now,
                            ));
                        }
                    }
                    let selected = ports.contains(&port) && mode != "stale-ack";
                    assert_eq!(
                        messages.len(),
                        usize::from(selected),
                        "{ports:?} {port} {mode}"
                    );
                    if selected {
                        assert!(
                            matches!(&messages[0], PcapMsg::SniMapping { flow, hostname, captured_at, offline }
                            if *flow == client && hostname == "alternate-port.test" && *captured_at == captured && *offline)
                        );
                    }
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn custom_sni_ports_keep_dns_precedence_and_udp_dns() {
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.streams.sni_ports = vec![8443];
        let client = flow("203.0.113.53".parse().unwrap(), 53, 8443);
        let server = reverse_test_flow(client);
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "dns-still.test",
            1,
            &[("dns-still.test", 1, 120, vec![203, 0, 113, 4])],
        )]);
        capture.feed(client, (1000, 0, 0x02), &[], captured, now);
        capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
        assert!(
            capture
                .feed(server, (5001, 1001, 0x18), &response[..8], captured, now)
                .is_empty()
        );
        assert!(
            matches!(capture.feed(server, (5009, 1001, 0x18), &response[8..], captured, now).as_slice(),
            [PcapMsg::DnsMapping { hostname, .. }] if hostname == "dns-still.test")
        );

        let bytes = build_test_stacked_vlan_packet(&[]);
        capture.streams.handle_packet(
            parse_transport_packet(&bytes).unwrap(),
            captured,
            now,
            &capture.sender,
            &capture.stop,
            &capture.counters,
        );
        assert!(
            matches!(capture.receiver.try_recv().unwrap(), PcapMsg::DnsMapping { hostname, .. } if hostname == "example.com")
        );
        // A configured client-side port must not reinterpret DNS responses as TLS.
        let hello = build_tls_client_hello("not-dns.test");
        let packet = TransportPacket {
            src_ip: server.local_ip,
            dst_ip: server.remote_ip,
            src_port: 53,
            dst_port: 8443,
            proto: TransportProto::Tcp,
            tcp_sequence: 0,
            tcp_acknowledgement: 0,
            tcp_flags: 0x18,
            tcp_timestamp: None,
            payload: &hello,
        };
        handle_transport_packet(
            packet,
            &[8443],
            captured,
            &capture.sender,
            &capture.stop,
            &capture.counters,
        );
        assert!(capture.receiver.try_recv().is_err());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_peer_ack_range_tracks_contiguous_bytes_across_wrap() {
        let captured = SystemTime::now();
        let syn = u32::MAX - 2;
        let mut peer = TcpStream::new(
            TcpStreamKind::Dns,
            syn,
            None,
            0,
            None,
            captured,
            Instant::now(),
        );
        assert!(peer.ack_range().contains(syn + 1));
        assert!(!peer.ack_range().contains(syn) && !peer.ack_range().contains(0));
        assert!(peer.accept(syn + 1, &[0, 8, 1, 2], captured, 32, |_, _| {}));
        for acknowledgement in [syn + 1, u32::MAX, 0, 1, 2] {
            assert!(peer.ack_range().contains(acknowledgement));
        }
        assert!(!peer.ack_range().contains(syn) && !peer.ack_range().contains(3));
        peer.contiguous_bytes = u32::MAX - 1;
        assert!(peer.accept(2, &[3, 4], captured, 32, |_, _| {}));
        assert_eq!(peer.contiguous_bytes, u32::MAX);
        assert!(peer.ack_range().contains(syn));
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn paired_dns_replacement_validates_request_acks_before_admitting_response_tails() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "paired.test",
            1,
            &[("paired.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let mut request = response.clone();
        request[4] &= 0x7f;
        let captured = SystemTime::now();
        let now = Instant::now();
        for (client_isn, server_isn) in [(1000u32, 4000u32), (u32::MAX - 8, u32::MAX - 2)] {
            let start = client_isn + 1;
            let reply = server_isn + 1;
            let consumed = start.wrapping_add(request.len() as u32);
            for (ack, flags, valid) in [
                (reply, 0x18, true),
                (5001, 0x18, false),                  // previous server
                (reply.wrapping_add(1), 0x18, false), // uncaptured bytes
                (reply, 0x08, false),                 // ACK flag absent
            ] {
                for early_request in [false, true] {
                    for history in [0, TCP_REASSEMBLY_MAX_HISTORY] {
                        let mut capture = TcpTestCapture::new();
                        capture.streams.max_history = history;
                        capture.feed(client, (client_isn, 0, 0x02), &[], captured, now);
                        capture.feed(server, (5000, start, 0x12), &[], captured, now);
                        capture.feed(client, (start, 5001, 0x14), &[], captured, now);
                        capture.feed(client, (client_isn, 0, 0x02), &[], captured, now);
                        if early_request {
                            capture.feed(client, (start, ack, flags), &request, captured, now);
                        }
                        capture.feed(server, (server_isn, start, 0x12), &[], captured, now);
                        if !early_request {
                            capture.feed(client, (start, ack, flags), &request, captured, now);
                        }
                        // A repeated handshake must not revive rejected bytes.
                        capture.feed(server, (server_isn, start, 0x12), &[], captured, now);
                        capture.feed(server, (reply, start, 0x18), &response[..9], captured, now);
                        let result = capture.feed(
                            server,
                            (reply.wrapping_add(9), consumed, 0x18),
                            &response[9..],
                            captured,
                            now,
                        );
                        assert_eq!(result.len(), usize::from(valid));
                        if valid {
                            assert!(matches!(&result[0], PcapMsg::DnsMapping { hostname, .. }
                                if hostname == "paired.test"));
                        }
                        assert_eq!(
                            capture.counters.snapshot().rejected_frames,
                            if valid { 0 } else { 2 }
                        );
                    }
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn paired_dns_replacement_matches_transactions_when_both_tcp_ranges_overlap() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let reply = |name: &str, kind| {
            dns_response_with_records(name, kind, &[(name, 1, 90, vec![203, 0, 113, 4])])
        };
        let current = reply("new.test", 1);
        let mut wrong_id = current.clone();
        wrong_id[0] ^= 1;
        let mut request = dns_response_with_records("NeW.TeSt", 1, &[]);
        request[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        let request = frame_tcp_dns(&[&request]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for stale in [reply("old.test", 1), wrong_id, reply("new.test", 255)] {
            for early in [false, true] {
                for history in [0, TCP_REASSEMBLY_MAX_HISTORY] {
                    let mut capture = TcpTestCapture::new();
                    capture.streams.max_history = history;
                    let start = u32::MAX - 6;
                    let response_start = u32::MAX - 4;
                    let consumed = start.wrapping_add(request.len() as u32);
                    let syn = (start - 1, 0, 0x02);
                    let handshake = (response_start - 1, start, 0x12);
                    capture.feed(client, syn, &[], captured, now);
                    capture.feed(server, handshake, &[], captured, now);
                    capture.feed(client, (start, response_start, 0x14), &[], captured, now);
                    capture.feed(client, syn, &[], captured, now);
                    if !early {
                        capture.feed(server, handshake, &[], captured, now);
                    }
                    for (offset, data) in [(0, &request[..8]), (8, &request[8..])] {
                        capture.feed(
                            client,
                            (start.wrapping_add(offset), response_start, 0x18),
                            data,
                            captured,
                            now,
                        );
                    }
                    // Delayed or repeated SYN/ACK, then a client half-close.
                    capture.feed(server, handshake, &[], captured, now);
                    capture.feed(client, (consumed, response_start, 0x11), &[], captured, now);
                    let data = frame_tcp_dns(&[&stale, &current, &current]);
                    let mut emitted = Vec::new();
                    for (offset, bytes) in [(0, &data[..2]), (2, &data[2..])] {
                        emitted.extend(capture.feed(
                            server,
                            (response_start.wrapping_add(offset), consumed + 1, 0x18),
                            bytes,
                            captured,
                            now,
                        ));
                    }
                    assert!(matches!(emitted.as_slice(),
                        [PcapMsg::DnsMapping { hostname, .. }] if hostname == "new.test"));
                    // The stale response and the duplicate answer are rejected.
                    assert_eq!(capture.counters.snapshot().rejected_frames, 2);
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_dns_transactions_support_pipelining_and_bound_ambiguous_ids() {
        let mut transactions = DnsTransactions::default();
        let question = |id: u16, reply: bool| {
            let mut data = dns_response_with_records("lookup.test", 1, &[]);
            data[..2].copy_from_slice(&id.to_be_bytes());
            if !reply {
                data[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
            }
            data
        };
        // Response-only evidence retains its original handling.
        assert!(transactions.observe(&question(0, true), true));
        let limit = TCP_DNS_MAX_QUESTIONS as u16;
        for id in 0..limit {
            assert!(transactions.observe(&question(id, false), false));
        }
        assert!(!transactions.observe(&question(limit, false), false));
        assert!(!transactions.observe(&question(limit, true), true));
        assert_eq!(
            transactions.questions.as_ref().unwrap().len(),
            limit as usize
        );
        assert!(!transactions.observe(&question(0, false), false));
        assert!(!transactions.observe(&question(0, true), true));
        for id in (1..limit).rev() {
            assert!(transactions.observe(&question(id, true), true));
            assert!(!transactions.observe(&question(id, true), true));
        }
        // Completed IDs can be reused, and a free slot accepts a new ID.
        for id in [1, limit] {
            assert!(transactions.observe(&question(id, false), false));
            assert!(transactions.observe(&question(id, true), true));
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn paired_dns_fin_can_only_acknowledge_observed_server_bytes() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "half-close.test",
            1,
            &[("half-close.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let reply = u32::MAX - 2;
        for (ack, flags, accepted) in [
            (reply, 0x11, true),
            (reply.wrapping_add(9), 0x11, true),
            (reply.wrapping_add(10), 0x11, false),
            (reply, 0x01, false),
        ] {
            for acknowledge_fin in [false, true] {
                let mut capture = TcpTestCapture::new();
                capture.feed(client, (500, 0, 0x02), &[], captured, now);
                capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                capture.feed(server, (reply - 1, 1001, 0x12), &[], captured, now);
                capture.feed(server, (reply, 1001, 0x18), &response[..9], captured, now);
                capture.feed(client, (1001, ack, flags), &[], captured, now);
                let result = capture.feed(
                    server,
                    (
                        reply.wrapping_add(9),
                        1001 + u32::from(acknowledge_fin),
                        0x18,
                    ),
                    &response[9..],
                    captured,
                    now,
                );
                // An invalid FIN must not invalidate the previously confirmed range.
                assert_eq!(result.len(), usize::from(accepted || !acknowledge_fin));
                assert_eq!(
                    capture.counters.snapshot().rejected_frames,
                    u64::from(!accepted) + u64::from(!accepted && acknowledge_fin)
                );
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn replacement_dns_without_client_syn_bounds_response_acks() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "response.test",
            1,
            &[("response.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for first in [501u32, u32::MAX - 2] {
            for (request_offset, request_ack, request_flags, acknowledged, valid) in [
                (0, 5001, 0x18, 0, true),
                (0, 5001, 0x18, 4, true),
                (0, 5001, 0x18, 5, false),
                (0, 5001, 0x18, 1001u32.wrapping_sub(first), false),
                (0, 5001, 0x18, u32::MAX, false),
                (1, 5001, 0x18, 4, false),
                (0, 5002, 0x18, 4, false),
                (0, 5001, 0x08, 4, false),
                (0, 5001, 0x08, 0, true),
                (0, 5001, 0x19, 5, true),
                (0, 5001, 0x19, 6, false),
            ] {
                let mut capture = TcpTestCapture::new();
                // The older response used the same server sequence space.
                capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
                capture.feed(server, (5000, first, 0x12), &[], captured, now);
                capture.feed(
                    client,
                    (
                        first.wrapping_add(request_offset),
                        request_ack,
                        request_flags,
                    ),
                    &[0, 2, 1, 2],
                    captured,
                    now,
                );
                if request_flags & 1 != 0 {
                    // Bytes following a peer FIN cannot enlarge its ACK range.
                    capture.feed(
                        client,
                        (first.wrapping_add(5), 5001, 0x18),
                        &[1],
                        captured,
                        now,
                    );
                }
                // A SYN/ACK retransmission must preserve observed request progress.
                capture.feed(server, (5000, first, 0x12), &[], captured, now);
                capture.feed(server, (5001, first, 0x18), &response[..9], captured, now);
                let prior_rejections = capture.counters.snapshot().rejected_frames;
                let messages = capture.feed(
                    server,
                    (5010, first.wrapping_add(acknowledged), 0x18),
                    &response[9..],
                    captured,
                    now,
                );
                assert_eq!(messages.len(), usize::from(valid));
                if valid {
                    assert!(
                        matches!(&messages[0], PcapMsg::DnsMapping { hostname, .. } if hostname == "response.test")
                    );
                }
                assert_eq!(
                    capture.counters.snapshot().rejected_frames - prior_rejections,
                    u64::from(!valid)
                );
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn unpaired_dns_fin_ahead_of_request_preserves_the_preceding_bytes() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "fin.test",
            1,
            &[("fin.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let first = u32::MAX - 2;
        for (request_len, offset, valid) in
            [(0, 5, false), (4, 4, true), (4, 5, true), (8, 6, false)]
        {
            let mut capture = TcpTestCapture::new();
            capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
            capture.feed(server, (5000, first, 0x12), &[], captured, now);
            capture.feed(
                client,
                (first.wrapping_add(4), 5001, 0x11),
                &[],
                captured,
                now,
            );
            capture.feed(
                client,
                (first, 5001, 0x18),
                &[0; 8][..request_len],
                captured,
                now,
            );
            let messages = capture.feed(
                server,
                (5001, first.wrapping_add(offset), 0x18),
                &response,
                captured,
                now,
            );
            assert_eq!(messages.len(), usize::from(valid));
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn unpaired_dns_framer_tracks_split_pipelines_without_duplicate_questions() {
        let mut first = dns_response_with_records("first.test", 1, &[]);
        first[..4].copy_from_slice(&[0, 1, 1, 0]);
        let mut second = dns_response_with_records("second.test", 1, &[]);
        second[..4].copy_from_slice(&[0, 2, 1, 0]);
        let bytes = frame_tcp_dns(&[&first, &second]);
        for start in [1001u32, u32::MAX - 4] {
            for cut in [1, 2, 9, first.len() + 2, bytes.len() - 1] {
                let mut framing = DnsRequestFramer::new(start);
                let mut transactions = DnsTransactions::default();
                assert!(framing.accept(start, &bytes[..cut], 65537, &mut transactions));
                assert!(framing.accept(start, &bytes[..cut], 65537, &mut transactions));
                assert!(framing.accept(
                    start.wrapping_add(cut as u32),
                    &bytes[cut..],
                    65537,
                    &mut transactions,
                ));
                assert!(framing.buffer.is_empty());
                let pending = transactions.questions.as_ref().unwrap();
                assert_eq!(pending.len(), 2);
                assert_eq!(pending[&1].as_ref().unwrap().name, "first.test");
                assert_eq!(pending[&2].as_ref().unwrap().name, "second.test");
                let mut unrelated = dns_response_with_records("different.test", 1, &[]);
                unrelated[..2].copy_from_slice(&1u16.to_be_bytes());
                assert!(!transactions.observe(&unrelated, true));
                for request in [&second, &first] {
                    let mut response = request.clone();
                    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
                    assert!(transactions.observe(&response, true));
                }
                assert!(transactions.questions.as_ref().unwrap().is_empty());
                assert!(!framing.finish());
                assert_eq!(framing.buffer.capacity(), 0);
            }
        }
    }

    #[cfg(feature = "pcap")]
    fn unpaired_dns_test_capture(
        client: FlowKey,
        first: u32,
        captured: SystemTime,
        now: Instant,
    ) -> TcpTestCapture {
        let server = reverse_test_flow(client);
        let mut capture = TcpTestCapture::new();
        // An earlier resolver connection ends normally. The next connection's
        // server handshake is captured, while its active-open SYN is absent.
        capture.feed(server, (3000, 2001, 0x12), &[], captured, now);
        capture.feed(server, (3001, 2001, 0x11), &[], captured, now);
        capture.feed(server, (5000, first, 0x12), &[], captured, now);
        assert!(
            capture.streams.flows[&server]
                .unpaired_dns_request
                .is_some()
        );
        capture
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn unpaired_dns_requests_correlate_normal_pipelined_responses() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let mut responses = Vec::new();
        let mut requests = Vec::new();
        for (id, name) in [(1u16, "one.test"), (2, "two.test")] {
            let mut request = dns_response_with_records(name, 1, &[]);
            request[..2].copy_from_slice(&id.to_be_bytes());
            request[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
            let mut response =
                dns_response_with_records(name, 1, &[(name, 1, 120, vec![203, 0, 113, id as u8])]);
            response[..2].copy_from_slice(&id.to_be_bytes());
            requests.push(request);
            responses.push(response);
        }
        let query = frame_tcp_dns(&[&requests[0], &requests[1]]);
        let reply = frame_tcp_dns(&[&responses[1], &responses[0]]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for start in [1001u32, u32::MAX - 4] {
            let mut capture = unpaired_dns_test_capture(client, start, captured, now);
            for (offset, data) in [(0, &query[..1]), (1, &query[1..])] {
                assert!(
                    capture
                        .feed(
                            client,
                            (start.wrapping_add(offset), 5001, 0x18),
                            data,
                            captured,
                            now,
                        )
                        .is_empty()
                );
            }
            let pending = &capture.streams.flows[&server].dns.questions;
            assert_eq!(pending.as_ref().unwrap().len(), 2);
            // The same SYN/ACK can be repeated without dropping questions.
            capture.feed(server, (5000, start, 0x12), &[], captured, now);
            let mut messages = Vec::new();
            for (offset, data) in [(0, &reply[..9]), (9, &reply[9..])] {
                messages.extend(capture.feed(
                    server,
                    (5001 + offset, start.wrapping_add(query.len() as u32), 0x18),
                    data,
                    captured,
                    now,
                ));
            }
            assert!(matches!(messages.as_slice(),
                [PcapMsg::DnsMapping { hostname: first, .. }, PcapMsg::DnsMapping { hostname: second, .. }]
                if first == "two.test" && second == "one.test"));
            assert!(
                capture.streams.flows[&server]
                    .dns
                    .questions
                    .as_ref()
                    .unwrap()
                    .is_empty()
            );
            let before_finish = capture.counters.snapshot().rejected_frames;
            capture.streams.finish(&capture.counters);
            assert_eq!(capture.counters.snapshot().rejected_frames, before_finish);
            assert_eq!(capture.streams.allocated_bytes, 0);
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn unpaired_dns_request_fin_preserves_completed_questions() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let mut request = dns_response_with_records("half-close.test", 1, &[]);
        request[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        let query = frame_tcp_dns(&[&request]);
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "half-close.test",
            1,
            &[("half-close.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let start = u32::MAX - 3;
        let end = start.wrapping_add(query.len() as u32);
        for early_fin in [true, false] {
            let mut capture = unpaired_dns_test_capture(client, start, captured, now);
            if early_fin {
                capture.feed(client, (end, 5001, 0x11), &[], captured, now);
            }
            capture.feed(client, (start, 5001, 0x18), &query[..1], captured, now);
            capture.feed(
                client,
                (
                    start.wrapping_add(1),
                    5001,
                    if early_fin { 0x18 } else { 0x19 },
                ),
                &query[1..],
                captured,
                now,
            );
            let state = &capture.streams.flows[&server];
            assert_eq!(state.unpaired_request_bytes(), 0);
            assert_eq!(state.dns.questions.as_ref().unwrap().len(), 1);
            let messages = capture.feed(
                server,
                (5001, end.wrapping_add(1), 0x18),
                &response,
                captured,
                now,
            );
            assert!(
                matches!(messages.as_slice(), [PcapMsg::DnsMapping { hostname, .. }]
                if hostname == "half-close.test")
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn unpaired_dns_unbounded_request_progress_can_wrap_the_sequence_space() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let mut request = dns_response_with_records("long-session.test", 1, &[]);
        request[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        let query = frame_tcp_dns(&[&request]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = unpaired_dns_test_capture(client, 1001, captured, now);
        let consumed = u32::MAX - 2;
        let next = 1001u32.wrapping_add(consumed);
        let state = capture.streams.flows.get_mut(&server).unwrap();
        // Represent earlier fully consumed requests without allocating four
        // GiB of fixtures. No FIN has been observed on this connection.
        state.peer_ack_range.as_mut().unwrap().contiguous = consumed;
        state.unpaired_dns_request.as_mut().unwrap().next_sequence = next;
        capture.feed(client, (next, 5001, 0x18), &query, captured, now);
        let state = &capture.streams.flows[&server];
        assert!(
            state
                .unpaired_dns_request
                .as_ref()
                .unwrap()
                .buffer
                .is_empty()
        );
        let question = state.dns.questions.as_ref().unwrap()[&0x1234]
            .as_ref()
            .unwrap();
        assert_eq!(question.name, "long-session.test");
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn unpaired_dns_request_and_response_retire_as_separate_directions() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let mut request = dns_response_with_records("pending.test", 1, &[]);
        request[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        let query = frame_tcp_dns(&[&request]);
        let response = frame_tcp_dns(&[&dns_response_with_records("pending.test", 1, &[])]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for retirement in ["finish", "expire", "reset", "fin", "replace", "evict"] {
            let mut capture = unpaired_dns_test_capture(client, 1001, captured, now);
            capture.feed(client, (1001, 5001, 0x18), &query[..5], captured, now);
            capture.feed(server, (5001, 1006, 0x18), &response[..5], captured, now);
            assert_eq!(capture.streams.flows[&server].unfinished_directions(), 2);
            assert_eq!(capture.streams.allocated_bytes, 10);
            let before = capture.counters.snapshot().rejected_frames;
            match retirement {
                "finish" => capture.streams.finish(&capture.counters),
                "expire" => capture
                    .streams
                    .expire(now + TCP_REASSEMBLY_IDLE_TTL, &capture.counters),
                "reset" => {
                    capture.feed(server, (5006, 1006, 0x14), &[], captured, now);
                }
                "fin" => {
                    capture.feed(server, (5006, 1006, 0x11), &[], captured, now);
                }
                "replace" => {
                    capture.feed(server, (6000, 3001, 0x12), &[], captured, now);
                }
                _ => {
                    capture.streams.max_flows = 1;
                    capture.feed(
                        FlowKey {
                            local_port: 53001,
                            ..client
                        },
                        (8000, 0, 0x02),
                        &[],
                        captured,
                        now,
                    );
                }
            }
            assert_eq!(
                capture.counters.snapshot().rejected_frames - before,
                2,
                "{retirement}"
            );
            assert_eq!(capture.streams.allocated_bytes, 0, "{retirement}");
            capture.streams.finish(&capture.counters);
            assert_eq!(capture.counters.snapshot().rejected_frames - before, 2);
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn unpaired_dns_framing_shares_byte_budget_and_never_guesses_a_restart() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let mut request = dns_response_with_records("bounded-request.test", 1, &[]);
        request[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        let query = frame_tcp_dns(&[&request]);
        let response = frame_tcp_dns(&[&dns_response_with_records("bounded-request.test", 1, &[])]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = unpaired_dns_test_capture(client, 1001, captured, now);
        capture.streams.max_bytes = 20;
        capture.feed(client, (1001, 5001, 0x18), &query[..8], captured, now);
        capture.feed(server, (5001, 1009, 0x18), &response[..4], captured, now);
        capture.feed(client, (1009, 5005, 0x18), &query[8..16], captured, now);
        assert_eq!(capture.streams.allocated_bytes, 20);
        capture.feed(client, (1017, 5005, 0x18), &query[16..], captured, now);
        assert_eq!(capture.streams.allocated_bytes, 4);
        let request_state = capture.streams.flows[&server]
            .unpaired_dns_request
            .as_ref()
            .unwrap();
        assert!(!request_state.reading);
        assert_eq!(request_state.buffer.capacity(), 0);
        capture.streams.max_bytes = 65537;
        capture.feed(
            client,
            (1001 + query.len() as u32, 5005, 0x18),
            &query,
            captured,
            now,
        );
        assert!(capture.streams.flows[&server].dns.questions.is_none());
        let before_finish = capture.counters.snapshot().rejected_frames;
        capture.streams.finish(&capture.counters);
        assert_eq!(
            capture.counters.snapshot().rejected_frames - before_finish,
            1
        );
        assert_eq!(capture.streams.allocated_bytes, 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn replacement_dns_keeps_observed_request_ack_range_after_peer_retirement() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "half-close.test",
            1,
            &[("half-close.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        // A framed request is consumed even though it produces no mapping.
        let mut request = response.clone();
        request[4] &= 0x7f; // clear QR
        let captured = SystemTime::now();
        let now = Instant::now();
        for retirement in ["fin", "evict", "expire", "gap-fin"] {
            for valid_ack in [false, true] {
                let mut capture = TcpTestCapture::new();
                capture.streams.max_flows = 2;
                capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
                let syn = u32::MAX - 8;
                let start = syn + 1;
                let end = start.wrapping_add(request.len() as u32);
                capture.feed(client, (syn, 0, 0x02), &[], captured, now);
                capture.feed(server, (5000, start, 0x12), &[], captured, now);
                capture.feed(client, (start, 5001, 0x18), &request, captured, now);
                let later = now + Duration::from_secs(10);
                capture.feed(server, (5001, end, 0x18), &response[..10], captured, later);
                let mut response_time = later;
                match retirement {
                    "fin" => {
                        capture.feed(client, (end, 5011, 0x11), &[], captured, later);
                    }
                    "gap-fin" => {
                        capture.feed(client, (end + 8, 5011, 0x11), &[], captured, later);
                    }
                    "evict" => {
                        let other = FlowKey {
                            local_port: 53001,
                            ..client
                        };
                        capture.feed(other, (9000, 0, 0x02), &[], captured, later);
                    }
                    _ => {
                        response_time = now + TCP_REASSEMBLY_IDLE_TTL;
                        capture.streams.expire(response_time, &capture.counters);
                    }
                }
                assert!(!capture.streams.flows.contains_key(&client));
                let last_ack = end + u32::from(retirement == "fin");
                let acknowledgement = last_ack + u32::from(!valid_ack);
                let messages = capture.feed(
                    server,
                    (5011, acknowledgement, 0x18),
                    &response[10..],
                    captured,
                    response_time,
                );
                assert_eq!(
                    messages.len(),
                    usize::from(valid_ack),
                    "{retirement}: {acknowledgement}"
                );
                assert_eq!(
                    capture.counters.snapshot().rejected_frames,
                    u64::from(!valid_ack)
                );
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn replacement_tls_without_peer_handshake_cannot_join_different_peer_acks() {
        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let old = build_tls_client_hello("old-epoch.test");
        let fresh = build_tls_client_hello("new-epoch.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for old_ack in [4001, 6001, u32::MAX] {
            for stale_tail in [false, true] {
                let mut capture = TcpTestCapture::new();
                capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                capture.feed(server, (old_ack - 1, 1001, 0x12), &[], captured, now);
                capture.feed(client, (1001, old_ack, 0x18), &old[..20], captured, now);
                capture.feed(client, (1021, old_ack, 0x04), &[], captured, now);

                // Same local sequence space, new SYN. The reply handshake was missed.
                capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                capture.feed(client, (1001, 5001, 0x18), &fresh[..20], captured, now);
                let (ack, tail) = if stale_tail {
                    (old_ack, &old[20..])
                } else {
                    (5001, &fresh[20..])
                };
                let messages = capture.feed(client, (1021, ack, 0x18), tail, captured, now);
                if stale_tail {
                    assert!(
                        messages.is_empty(),
                        "unverified peer ACK {old_ack}: {messages:?}"
                    );
                    assert_eq!(capture.counters.snapshot().rejected_frames, 2);
                } else {
                    assert!(
                        matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "new-epoch.test")
                    );
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_peer_fin_caps_ack_evidence_across_retransmissions_and_wrap() {
        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let hello = build_tls_client_hello("half-close.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for server_syn in [5000u32, u32::MAX - 2] {
            let start = server_syn.wrapping_add(1);
            for ack_offset in [4, 5, 6] {
                let mut capture = TcpTestCapture::new();
                capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                capture.feed(server, (server_syn, 1001, 0x12), &[], captured, now);
                capture.feed(client, (1001, start, 0x18), &hello[..20], captured, now);
                // FIN arrives before the response bytes which precede it.
                capture.feed(
                    server,
                    (start.wrapping_add(4), 1021, 0x11),
                    &[],
                    captured,
                    now,
                );
                capture.feed(server, (start, 1021, 0x18), &[0; 4], captured, now);
                capture.feed(
                    server,
                    (start.wrapping_add(4), 1021, 0x11),
                    &[],
                    captured,
                    now,
                );
                // Late bytes crossing (or strictly following) the peer's FIN
                // cannot extend this epoch's recorded ACK range.
                capture.feed(
                    server,
                    (start.wrapping_add(2), 1021, 0x18),
                    &[0; 8],
                    captured,
                    now,
                );
                capture.feed(
                    server,
                    (start.wrapping_add(5), 1021, 0x18),
                    &[0; 4],
                    captured,
                    now,
                );
                capture.feed(server, (server_syn, 1001, 0x12), &[], captured, now);
                let messages = capture.feed(
                    client,
                    (1021, start.wrapping_add(ack_offset), 0x18),
                    &hello[20..],
                    captured,
                    now,
                );
                assert_eq!(
                    messages.len(),
                    usize::from(ack_offset <= 5),
                    "ACK offset {ack_offset}"
                );
                assert_eq!(
                    capture.counters.snapshot().rejected_frames,
                    u64::from(ack_offset > 5)
                );
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_replacement_rejects_contiguous_old_tail_with_previous_peer_ack() {
        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let old = build_tls_client_hello("old-epoch.test");
        let fresh = build_tls_client_hello("new-epoch.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for new_server in [4000u32, 6000, u32::MAX - 3] {
            for nonconsecutive in [false, true] {
                for stale_ack in [false, true] {
                    let mut capture = TcpTestCapture::new();
                    capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                    capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
                    capture.feed(client, (1001, 5001, 0x18), &old[..20], captured, now);
                    capture.feed(client, (1021, 5001, 0x04), &[], captured, now);
                    if nonconsecutive {
                        capture.feed(client, (2000, 0, 0x02), &[], captured, now);
                        capture.feed(server, (8000, 2001, 0x12), &[], captured, now);
                        capture.feed(client, (2001, 8001, 0x04), &[], captured, now);
                    }
                    let acknowledgement = new_server.wrapping_add(1);
                    capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                    capture.feed(server, (new_server, 1001, 0x12), &[], captured, now);
                    capture.feed(
                        client,
                        (1001, acknowledgement, 0x18),
                        &fresh[..20],
                        captured,
                        now,
                    );
                    let tail = if stale_ack { &old[20..] } else { &fresh[20..] };
                    let acknowledgement = if stale_ack { 5001 } else { acknowledgement };
                    let messages =
                        capture.feed(client, (1021, acknowledgement, 0x18), tail, captured, now);
                    assert_eq!(messages.len(), usize::from(!stale_ack));
                    if !stale_ack {
                        assert!(matches!(messages.as_slice(),
                            [PcapMsg::SniMapping { hostname, .. }] if hostname == "new-epoch.test"));
                    }
                    assert_eq!(capture.streams.allocated_bytes, 0);
                    assert_eq!(
                        capture.counters.snapshot().rejected_frames,
                        1 + u64::from(stale_ack)
                    );
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_peer_syn_ack_validates_already_buffered_and_queued_acknowledgements() {
        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let hello = build_tls_client_hello("late-handshake.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for sequence in [1000u32, u32::MAX - 9] {
            for tail_first in [false, true] {
                for valid_ack in [false, true] {
                    let mut capture = TcpTestCapture::new();
                    capture.feed(client, (sequence, 0, 0x02), &[], captured, now);
                    let acknowledgement = if valid_ack { 5001 } else { 4001 };
                    let (offset, first, second) = if tail_first {
                        (20, &hello[20..], &hello[..20])
                    } else {
                        (0, &hello[..20], &hello[20..])
                    };
                    capture.feed(
                        client,
                        (sequence.wrapping_add(1 + offset), acknowledgement, 0x18),
                        first,
                        captured,
                        now,
                    );
                    capture.feed(
                        server,
                        (5000, sequence.wrapping_add(1), 0x12),
                        &[],
                        captured,
                        now,
                    );
                    let offset = if tail_first { 0 } else { 20 };
                    let messages = capture.feed(
                        client,
                        (sequence.wrapping_add(1 + offset), 5001, 0x18),
                        second,
                        captured,
                        now,
                    );
                    assert_eq!(messages.len(), usize::from(valid_ack));
                    assert_eq!(capture.streams.allocated_bytes, 0);
                    assert_eq!(capture.counters.snapshot().mappings, u64::from(valid_ack));
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tls_peer_ack_bounds_follow_only_observed_contiguous_response_sequence_space() {
        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let hello = build_tls_client_hello("peer-bounds.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for server_syn in [5000u32, u32::MAX - 3] {
            for (case, limit) in [
                ("ordered", 7u32),
                ("overlap", 9),
                ("fin", 8),
                ("syn-data", 7),
                ("gap", 0),
                ("unseen-request", 0),
                ("no-ack", 0),
            ] {
                for acknowledged in [0, limit / 2, limit, limit + 1] {
                    let mut capture = TcpTestCapture::new();
                    // Exercise the same guard with exhausted tuple history.
                    capture.streams.max_history = 0;
                    capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                    let syn_data = if case == "syn-data" {
                        &[0u8; 7][..]
                    } else {
                        &[]
                    };
                    capture.feed(server, (server_syn, 1001, 0x12), syn_data, captured, now);
                    let start = server_syn.wrapping_add(1);
                    capture.feed(client, (1001, start, 0x18), &hello[..20], captured, now);
                    let bytes_before_response = capture.streams.allocated_bytes;
                    if case != "syn-data" {
                        let sequence = start.wrapping_add(u32::from(case == "gap"));
                        let ack = if case == "unseen-request" { 1022 } else { 1021 };
                        let flags = if case == "no-ack" { 0x08 } else { 0x18 };
                        capture.feed(server, (sequence, ack, flags), &[0; 7], captured, now);
                    }
                    if case == "overlap" {
                        capture.feed(
                            server,
                            (start.wrapping_add(3), 1021, 0x18),
                            &[0; 6],
                            captured,
                            now,
                        );
                    }
                    if case == "fin" {
                        capture.feed(
                            server,
                            (start.wrapping_add(7), 1021, 0x11),
                            &[],
                            captured,
                            now,
                        );
                    }
                    // Retransmitting SYN/ACK must preserve later peer evidence.
                    capture.feed(server, (server_syn, 1001, 0x12), syn_data, captured, now);
                    assert_eq!(capture.streams.allocated_bytes, bytes_before_response);
                    assert_eq!(capture.streams.flows.len(), 1);
                    let messages = capture.feed(
                        client,
                        (1021, start.wrapping_add(acknowledged), 0x18),
                        &hello[20..],
                        captured,
                        now,
                    );
                    assert_eq!(messages.len(), usize::from(acknowledged <= limit), "{case}");
                    assert_eq!(capture.streams.allocated_bytes, 0);
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_replacements_cannot_queue_old_epoch_tails() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "old-epoch.test",
            1,
            &[("old-epoch.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for discard_old in [false, true] {
            for new_client in [500, 2000] {
                for new_server in [4900, 5000] {
                    for prefix_first in [false, true] {
                        let mut capture = TcpTestCapture::new();
                        capture.feed(client, (1000, 0, 0x02), &[], captured, now);
                        capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
                        assert!(
                            capture
                                .feed(server, (5021, 1001, 0x18), &response[20..], captured, now)
                                .is_empty()
                        );
                        if discard_old {
                            capture.feed(server, (5001, 1001, 0x04), &[], captured, now);
                        }
                        capture.feed(client, (new_client, 0, 0x02), &[], captured, now);
                        capture.feed(
                            server,
                            (new_server, new_client + 1, 0x12),
                            &[],
                            captured,
                            now,
                        );
                        assert!(!capture.streams.flows[&server].reorder_allowed);
                        if prefix_first {
                            assert!(
                                capture
                                    .feed(
                                        server,
                                        (new_server + 1, new_client + 1, 0x18),
                                        &response[..10],
                                        captured,
                                        now,
                                    )
                                    .is_empty()
                            );
                        }
                        // This old tail is either twenty or 120 bytes beyond
                        // the replacement's start, even if its ACK looks newer.
                        assert!(
                            capture
                                .feed(server, (5021, 1001, 0x18), &response[20..], captured, now)
                                .is_empty()
                        );
                        assert!(capture.streams.flows[&server].state == TcpStreamState::Blocked);
                        assert_eq!(capture.counters.snapshot().mappings, 0);
                        assert_eq!(capture.counters.snapshot().rejected_frames, 2);
                        assert_eq!(capture.streams.allocated_bytes, 0);
                        // Ordered recovery stays available after observed SYN.
                        capture.feed(client, (3000, 0, 0x02), &[], captured, now);
                        capture.feed(server, (7000, 3001, 0x12), &[], captured, now);
                        assert!(!capture.streams.flows[&server].reorder_allowed);
                        assert_eq!(
                            capture
                                .feed(server, (7001, 3001, 0x18), &response, captured, now)
                                .len(),
                            1
                        );
                    }
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_queue_history_survives_retirement_and_overflow() {
        let first = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let second = FlowKey {
            local_port: 40002,
            ..first
        };
        let hello = build_tls_client_hello("history-queue.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for retirement in ["replace", "reset", "expire", "evict"] {
            let mut capture = TcpTestCapture::new();
            capture.streams.max_flows = 1;
            capture.feed(first, (1000, 0, 0x02), &[], captured, now);
            assert!(
                capture
                    .feed(first, (1021, 0, 0x18), &hello[20..], captured, now)
                    .is_empty()
            );
            let later = if retirement == "expire" {
                now + Duration::from_secs(60)
            } else {
                now
            };
            match retirement {
                "reset" => {
                    capture.feed(first, (1001, 0, 0x04), &[], captured, later);
                }
                "expire" => capture.streams.expire(later, &capture.counters),
                "evict" => {
                    capture.feed(second, (5000, 0, 0x02), &[], captured, later);
                }
                _ => {}
            }
            capture.feed(first, (2000, 0, 0x02), &[], captured, later);
            assert!(!capture.streams.flows[&first].reorder_allowed);
            assert!(capture.streams.flows[&first].pending.is_empty());
            assert_eq!(capture.counters.snapshot().rejected_frames, 1);
            // Nonconsecutive local ISN reuse cannot recover queue eligibility.
            capture.feed(first, (1000, 0, 0x02), &[], captured, later);
            assert!(!capture.streams.flows[&first].reorder_allowed);
            assert!(
                capture
                    .feed(first, (1021, 0, 0x18), &hello[20..], captured, later)
                    .is_empty()
            );
            assert!(capture.streams.flows[&first].state == TcpStreamState::Blocked);
            assert_eq!(capture.counters.snapshot().rejected_frames, 2);
        }

        let mut capture = TcpTestCapture::new();
        capture.streams.max_history = 1;
        capture.feed(first, (1000, 0, 0x02), &[], captured, now);
        assert!(capture.streams.flows[&first].reorder_allowed);
        assert!(
            capture
                .feed(first, (1021, 0, 0x18), &hello[20..], captured, now)
                .is_empty()
        );
        // Exhaust exact history without retiring the already eligible queue.
        capture.feed(second, (9000, 0, 0x10), &[], captured, now);
        assert!(!capture.streams.reorder_history_complete);
        capture.feed(first, (1000, 0, 0x02), &[], captured, now);
        assert!(capture.streams.flows[&first].reorder_allowed);
        assert_eq!(
            capture
                .feed(first, (1001, 0, 0x18), &hello[..20], captured, now)
                .len(),
            1
        );
        assert_eq!(capture.counters.snapshot().rejected_frames, 0);
        capture.feed(second, (2000, 0, 0x02), &[], captured, now);
        assert!(!capture.streams.flows[&second].reorder_allowed);
        assert!(
            capture
                .feed(second, (2021, 0, 0x18), &hello[20..], captured, now)
                .is_empty()
        );
        assert!(capture.streams.flows[&second].state == TcpStreamState::Blocked);
        assert_eq!(capture.counters.snapshot().rejected_frames, 1);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_finishes_pending_only_streams_and_frees_completed_tls_queue() {
        let tls = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let dns = reverse_test_flow(flow("203.0.113.53".parse().unwrap(), 53, 53000));
        let hello = build_tls_client_hello("pending-finish.test");
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "pending-finish.test",
            1,
            &[("pending-finish.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for (flow, payload) in [(tls, &hello), (dns, &response)] {
            let mut capture = TcpTestCapture::new();
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            assert!(
                capture
                    .feed(flow, (1101, 0, 0x18), payload, captured, now)
                    .is_empty()
            );
            assert!(capture.streams.flows[&flow].buffer.is_empty());
            assert_eq!(capture.streams.flows[&flow].pending.len(), 1);
            assert!(capture.streams.allocated_bytes > 0);
            capture.streams.finish(&capture.counters);
            assert!(capture.streams.flows.is_empty());
            assert_eq!(capture.streams.allocated_bytes, 0);
            assert_eq!(capture.counters.snapshot().rejected_frames, 1);
            assert_eq!(capture.counters.snapshot().mappings, 0);
            capture.streams.finish(&capture.counters);
            assert_eq!(capture.counters.snapshot().rejected_frames, 1);
        }
        let mut capture = TcpTestCapture::new();
        capture.feed(tls, (1000, 0, 0x02), &[], captured, now);
        assert!(
            capture
                .feed(tls, (9000, 0, 0x18), &[1, 2, 3], captured, now)
                .is_empty()
        );
        assert_eq!(
            capture
                .feed(tls, (1001, 0, 0x18), &hello, captured, now)
                .len(),
            1
        );
        assert!(capture.streams.flows[&tls].state == TcpStreamState::Complete);
        assert!(capture.streams.flows[&tls].pending.is_empty());
        assert_eq!(capture.streams.allocated_bytes, 0);
        capture.streams.finish(&capture.counters);
        assert_eq!(capture.counters.snapshot().rejected_frames, 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_split_tls_header_body_wrap_and_first_byte_time() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("split.test");
        let captured = SystemTime::now() - Duration::from_secs(10);
        let now = Instant::now();
        for syn_sequence in [1000u32, u32::MAX - 2] {
            let mut capture = TcpTestCapture::new();
            assert!(
                capture
                    .feed(flow, (syn_sequence, 0, 0x02), &[], captured, now)
                    .is_empty()
            );
            let mut offset = 0;
            for (index, end) in [1, 4, 32, hello.len()].into_iter().enumerate() {
                let messages = capture.feed(
                    flow,
                    (syn_sequence.wrapping_add(1 + offset as u32), 0, 0x18),
                    &hello[offset..end],
                    captured + Duration::from_secs(index as u64 + 1),
                    now,
                );
                if end == hello.len() {
                    let [
                        PcapMsg::SniMapping {
                            flow: actual,
                            hostname,
                            captured_at,
                            offline,
                        },
                    ] = messages.as_slice()
                    else {
                        panic!("complete segmented ClientHello must emit exactly one SNI mapping")
                    };
                    assert_eq!(*actual, flow);
                    assert_eq!(hostname, "split.test");
                    assert_eq!(*captured_at, captured + Duration::from_secs(1));
                    assert!(*offline);
                } else {
                    assert!(
                        messages.is_empty(),
                        "partial bytes cannot establish a hostname"
                    );
                }
                offset = end;
            }
            assert_eq!(capture.streams.allocated_bytes, 0);
            assert!(capture.streams.flows[&flow].state == TcpStreamState::Complete);
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_joins_tls_records_and_segments_with_first_byte_time() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = fragment_client_hello(
            &build_tls_client_hello("record-stream.test"),
            &[1, 2, 3, 47],
        );
        let captured = SystemTime::now() - Duration::from_secs(10);
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.feed(flow, (u32::MAX - 2, 0, 0x02), &[], captured, now);
        let mut start = 0;
        for (index, end) in [2, 6, 12, 27, hello.len()].into_iter().enumerate() {
            let messages = capture.feed(
                flow,
                ((u32::MAX - 1).wrapping_add(start as u32), 0, 0x18),
                &hello[start..end],
                captured + Duration::from_secs(1 + index as u64),
                now,
            );
            if end == hello.len() {
                assert!(matches!(
                    messages.as_slice(),
                    [PcapMsg::SniMapping { hostname, captured_at, .. }]
                        if hostname == "record-stream.test"
                            && *captured_at == captured + Duration::from_secs(1)
                ));
            } else {
                assert!(messages.is_empty());
                assert!(capture.streams.flows[&flow].state == TcpStreamState::Reading);
            }
            start = end;
        }
        assert_eq!(capture.streams.allocated_bytes, 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_verifies_overlap_across_tls_record_boundaries() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello =
            fragment_client_hello(&build_tls_client_hello("record-overlap.test"), &[20, 35]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for conflicting in [false, true] {
            let mut capture = TcpTestCapture::new();
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            assert!(
                capture
                    .feed(flow, (1001, 0, 0x18), &hello[..31], captured, now)
                    .is_empty()
            );
            let mut overlap = hello[19..46].to_vec();
            if conflicting {
                overlap[0] ^= 1;
            }
            assert!(
                capture
                    .feed(flow, (1020, 0, 0x18), &overlap, captured, now)
                    .is_empty()
            );
            let messages = capture.feed(flow, (1047, 0, 0x18), &hello[46..], captured, now);
            if conflicting {
                assert!(messages.is_empty());
                assert!(capture.streams.flows[&flow].state == TcpStreamState::Blocked);
            } else {
                assert!(
                    matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }]
                    if hostname == "record-overlap.test")
                );
            }
            assert_eq!(capture.streams.allocated_bytes, 0);
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_accounts_for_accumulated_tls_records_in_shared_budget() {
        let first = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let second = FlowKey {
            local_port: 40002,
            ..first
        };
        let hello = fragment_client_hello(&build_tls_client_hello("record-budget.test"), &[30]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.streams.max_bytes = 100;
        for flow in [first, second] {
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            assert!(
                capture
                    .feed(flow, (1001, 0, 0x18), &hello[..35], captured, now)
                    .is_empty()
            );
            assert_eq!(capture.streams.flows[&flow].buffer.len(), 35);
        }
        assert_eq!(capture.streams.allocated_bytes, 70);
        assert!(
            capture
                .feed(first, (1036, 0, 0x18), &hello[35..], captured, now)
                .is_empty()
        );
        assert!(capture.streams.flows[&first].state == TcpStreamState::Blocked);
        assert_eq!(capture.streams.allocated_bytes, 35);
        let messages = capture.feed(second, (1036, 0, 0x18), &hello[35..], captured, now);
        assert!(
            matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }]
            if hostname == "record-budget.test")
        );
        assert_eq!(capture.streams.allocated_bytes, 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_accepts_verified_overlap_and_duplicate_syn_without_reset() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("overlap.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
        assert!(
            capture
                .feed(flow, (1001, 0, 0x18), &hello[..30], captured, now)
                .is_empty()
        );
        assert!(
            capture
                .feed(flow, (1000, 0, 0x02), &[], captured, now)
                .is_empty()
        );
        assert!(
            capture
                .feed(flow, (1011, 0, 0x18), &hello[10..40], captured, now)
                .is_empty()
        );
        assert!(
            capture
                .feed(flow, (1001, 0, 0x18), &hello[..40], captured, now)
                .is_empty()
        );
        let messages = capture.feed(flow, (1041, 0, 0x18), &hello[40..], captured, now);
        assert!(
            matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "overlap.test")
        );
        assert_eq!(capture.counters.rejected_frames.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_fast_open_and_duplicate_syn_ack_preserve_payload() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("fast-open.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        let sequence = u32::MAX - 7;
        let mut capture = TcpTestCapture::new();
        assert!(
            capture
                .feed(flow, (sequence, 0, 0x02), &hello[..12], captured, now)
                .is_empty()
        );
        for _ in 0..2 {
            assert!(
                capture
                    .feed(
                        reverse_test_flow(flow),
                        (7000, sequence.wrapping_add(13), 0x12),
                        &[],
                        captured,
                        now,
                    )
                    .is_empty()
            );
        }
        let messages = capture.feed(
            flow,
            (sequence.wrapping_add(13), 7001, 0x18),
            &hello[12..],
            captured,
            now,
        );
        assert!(
            matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "fast-open.test")
        );
        assert_eq!(capture.counters.rejected_frames.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_conflicts_and_unbounded_gaps_block_fallback_until_new_syn() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("original.test");
        let fresh = build_tls_client_hello("fresh.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for conflict in [false, true] {
            let mut capture = TcpTestCapture::new();
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            capture.feed(flow, (1001, 0, 0x18), &hello[..30], captured, now);
            let (sequence, payload) = if conflict {
                let mut bytes = hello[10..40].to_vec();
                bytes[0] ^= 1;
                (1011, bytes)
            } else {
                (
                    1031 + TCP_REASSEMBLY_MAX_WINDOW as u32 + 1,
                    hello[30..].to_vec(),
                )
            };
            assert!(
                capture
                    .feed(flow, (sequence, 0, 0x18), &payload, captured, now)
                    .is_empty()
            );
            assert!(
                capture
                    .feed(flow, (8000, 0, 0x18), &fresh, captured, now)
                    .is_empty()
            );
            assert!(capture.streams.flows[&flow].state == TcpStreamState::Blocked);
            assert_eq!(capture.streams.allocated_bytes, 0);
            assert_eq!(capture.counters.rejected_frames.load(Ordering::Relaxed), 1);
            capture.feed(flow, (9000, 0, 0x02), &[], captured, now);
            let messages = capture.feed(flow, (9001, 0, 0x18), &fresh, captured, now);
            assert!(
                matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "fresh.test")
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_dns_frames_keep_individual_timestamps_and_stream_past_64k() {
        let flow = reverse_test_flow(flow("203.0.113.53".parse().unwrap(), 53, 53000));
        let first = frame_tcp_dns(&[&dns_response_with_records(
            "first.test",
            1,
            &[("first.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let second = frame_tcp_dns(&[&dns_response_with_records(
            "second.test",
            1,
            &[("second.test", 1, 30, vec![203, 0, 113, 2])],
        )]);
        let captured = SystemTime::now() - Duration::from_secs(10);
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.feed(flow, (5000, 1, 0x12), &[], captured, now);
        assert!(
            capture
                .feed(
                    flow,
                    (5001, 1, 0x18),
                    &first[..1],
                    captured + Duration::from_secs(1),
                    now
                )
                .is_empty()
        );
        let middle = [first[1..].to_vec(), second[..5].to_vec()].concat();
        let messages = capture.feed(
            flow,
            (5002, 1, 0x18),
            &middle,
            captured + Duration::from_secs(2),
            now,
        );
        assert!(
            matches!(messages.as_slice(), [PcapMsg::DnsMapping { hostname, ttl_seconds: 120, captured_at, .. }]
            if hostname == "first.test" && *captured_at == captured + Duration::from_secs(1))
        );
        let sequence = 5002 + middle.len() as u32;
        let messages = capture.feed(
            flow,
            (sequence, 1, 0x18),
            &second[5..],
            captured + Duration::from_secs(3),
            now,
        );
        assert!(
            matches!(messages.as_slice(), [PcapMsg::DnsMapping { hostname, ttl_seconds: 30, captured_at, .. }]
            if hostname == "second.test" && *captured_at == captured + Duration::from_secs(2))
        );
        let mut sequence = sequence + (second.len() - 5) as u32;
        assert!(first.len() * 2000 > 65_537);
        for _ in 0..2000 {
            let messages = capture.feed(
                flow,
                (sequence, 1, 0x18),
                &first,
                captured + Duration::from_secs(4),
                now,
            );
            assert!(
                matches!(messages.as_slice(), [PcapMsg::DnsMapping { hostname, .. }] if hostname == "first.test")
            );
            sequence = sequence.wrapping_add(first.len() as u32);
        }
        assert!(capture.streams.flows[&flow].buffer.is_empty());
        assert_eq!(capture.counters.mappings.load(Ordering::Relaxed), 2002);
        assert_eq!(capture.counters.rejected_frames.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_does_not_extend_unverifiable_discarded_dns_prefix() {
        let flow = reverse_test_flow(flow("203.0.113.53".parse().unwrap(), 53, 53000));
        let first = frame_tcp_dns(&[&dns_response_with_records(
            "first.test",
            1,
            &[("first.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let second = frame_tcp_dns(&[&dns_response_with_records(
            "second.test",
            1,
            &[("second.test", 1, 30, vec![203, 0, 113, 2])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.feed(flow, (5000, 1, 0x12), &[], captured, now);
        assert_eq!(
            capture
                .feed(flow, (5001, 1, 0x18), &first, captured, now)
                .len(),
            1
        );
        assert!(
            capture
                .feed(flow, (5001, 1, 0x18), &first, captured, now)
                .is_empty()
        );
        assert!(
            capture
                .feed(
                    flow,
                    (5001, 1, 0x18),
                    &[first, second.clone()].concat(),
                    captured,
                    now
                )
                .is_empty()
        );
        assert!(capture.streams.flows[&flow].state == TcpStreamState::Blocked);
        assert!(
            capture
                .feed(flow, (9000, 1, 0x18), &second, captured, now)
                .is_empty()
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_new_client_syn_and_changed_syn_ack_invalidate_reverse_epoch() {
        let client = flow("203.0.113.53".parse().unwrap(), 53, 53000);
        let server = reverse_test_flow(client);
        let dns = frame_tcp_dns(&[&dns_response_with_records(
            "epoch.test",
            1,
            &[("epoch.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.feed(client, (1000, 0, 0x02), &[], captured, now);
        capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
        capture.feed(server, (5001, 1001, 0x18), &dns[..10], captured, now);
        capture.feed(client, (1000, 0, 0x02), &[], captured, now);
        assert_eq!(capture.streams.flows[&server].buffer.len(), 10);
        capture.feed(client, (2000, 0, 0x02), &[], captured, now);
        assert!(!capture.streams.flows.contains_key(&server));
        assert!(
            capture
                .feed(server, (5011, 2001, 0x18), &dns[10..], captured, now)
                .is_empty()
        );

        let client = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let server = reverse_test_flow(client);
        let hello = build_tls_client_hello("epoch.test");
        for (server_sequence, acknowledgement) in [(6000, 1001), (5000, 2001)] {
            let mut capture = TcpTestCapture::new();
            capture.feed(client, (1000, 0, 0x02), &[], captured, now);
            capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
            capture.feed(client, (1001, 5001, 0x18), &hello[..20], captured, now);
            capture.feed(
                server,
                (server_sequence, acknowledgement, 0x12),
                &[],
                captured,
                now,
            );
            assert!(!capture.streams.flows.contains_key(&client));
            assert!(
                capture
                    .feed(client, (1021, 0, 0x18), &hello[20..], captured, now)
                    .is_empty()
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_same_server_isn_with_changed_syn_ack_retires_partial_dns() {
        let server = reverse_test_flow(flow("203.0.113.53".parse().unwrap(), 53, 53000));
        let dns = frame_tcp_dns(&[&dns_response_with_records(
            "old-epoch.test",
            1,
            &[("old-epoch.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        // The client SYN need not have been captured. Its distinct sequence is
        // still visible in the server SYN/ACK, even when the server reuses ISN.
        capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
        capture.feed(server, (5001, 1001, 0x18), &dns[..20], captured, now);
        capture.feed(server, (5000, 1001, 0x12), &[], captured, now);
        assert_eq!(capture.streams.flows[&server].buffer.len(), 20);
        capture.feed(server, (5000, 2001, 0x12), &[], captured, now);
        assert!(capture.streams.flows[&server].buffer.is_empty());
        assert!(
            capture
                .feed(server, (5021, 2001, 0x18), &dns[20..], captured, now)
                .is_empty()
        );
        assert!(capture.streams.flows[&server].state == TcpStreamState::Blocked);
        assert_eq!(capture.counters.snapshot().mappings, 0);
        assert!(
            capture
                .feed(server, (5001, 2001, 0x18), &dns, captured, now)
                .is_empty()
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_fin_sequence_bounds_queued_tls_and_dns() {
        let tls = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let dns = reverse_test_flow(flow("203.0.113.53".parse().unwrap(), 53, 53000));
        let hello = build_tls_client_hello("fin-boundary.test");
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "fin-boundary.test",
            1,
            &[("fin-boundary.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for (flow, payload) in [(tls, &hello), (dns, &response)] {
            for syn_sequence in [1000u32, u32::MAX - 10] {
                let first = syn_sequence.wrapping_add(1);
                for buffered in [0usize, 10] {
                    for fin_offset in [0usize, 20, 21, payload.len() - 1, payload.len()] {
                        let mut capture = TcpTestCapture::new();
                        capture.feed(flow, (syn_sequence, 0, 0x02), &[], captured, now);
                        capture.feed(flow, (first, 0, 0x18), &payload[..buffered], captured, now);
                        assert!(
                            capture
                                .feed(
                                    flow,
                                    (first.wrapping_add(20), 0, 0x18),
                                    &payload[20..],
                                    captured,
                                    now,
                                )
                                .is_empty()
                        );
                        // The FIN may precede, split or exactly follow the
                        // queued tail. Only the last case describes one frame
                        // whose complete byte range belongs to this stream.
                        let start = buffered.min(fin_offset);
                        let closing_header = (first.wrapping_add(start as u32), 0, 0x11);
                        let messages = capture.feed(
                            flow,
                            closing_header,
                            &payload[start..fin_offset],
                            captured,
                            now,
                        );
                        let complete = fin_offset == payload.len();
                        assert_eq!(
                            messages.len(),
                            usize::from(complete),
                            "flow={flow:?}, SYN={syn_sequence}, buffered={buffered}, FIN={fin_offset}"
                        );
                        assert!(!capture.streams.flows.contains_key(&flow));
                        assert_eq!(capture.streams.allocated_bytes, 0);
                        assert_eq!(
                            capture.counters.snapshot().rejected_frames,
                            u64::from(!complete)
                        );
                        capture.streams.finish(&capture.counters);
                        assert_eq!(
                            capture.counters.snapshot().rejected_frames,
                            u64::from(!complete)
                        );
                        // Retransmitted FIN payload cannot resurrect the
                        // retired stream or the complete-packet fallback.
                        assert!(
                            capture
                                .feed(
                                    flow,
                                    closing_header,
                                    &payload[start..fin_offset],
                                    captured,
                                    now,
                                )
                                .is_empty()
                        );
                        assert!(
                            capture
                                .feed(flow, (first, 0, 0x18), payload, captured, now)
                                .is_empty()
                        );
                        // Explicit fresh-epoch evidence still recovers the
                        // tuple after a contradictory close.
                        let replacement = syn_sequence.wrapping_add(10_000);
                        capture.feed(flow, (replacement, 0, 0x02), &[], captured, now);
                        assert_eq!(
                            capture
                                .feed(
                                    flow,
                                    (replacement.wrapping_add(1), 0, 0x11),
                                    payload,
                                    captured,
                                    now,
                                )
                                .len(),
                            1
                        );
                    }
                }
                for closing_start in [payload.len() - 1, payload.len()] {
                    let mut capture = TcpTestCapture::new();
                    capture.feed(flow, (syn_sequence, 0, 0x02), &[], captured, now);
                    capture.feed(
                        flow,
                        (first.wrapping_add(20), 0, 0x18),
                        &payload[20..closing_start],
                        captured,
                        now,
                    );
                    let mut messages =
                        capture.feed(flow, (first, 0, 0x18), &payload[..20], captured, now);
                    // Queued bytes can complete before an empty FIN, or leave
                    // one final payload byte on the FIN segment itself.
                    let closing_header = (first.wrapping_add(closing_start as u32), 0, 0x11);
                    messages.extend(capture.feed(
                        flow,
                        closing_header,
                        &payload[closing_start..],
                        captured,
                        now,
                    ));
                    assert_eq!(messages.len(), 1);
                    assert_eq!(capture.counters.snapshot().rejected_frames, 0);
                    assert!(!capture.streams.flows.contains_key(&flow));
                    assert_eq!(capture.streams.allocated_bytes, 0);
                    assert!(
                        capture
                            .feed(
                                flow,
                                closing_header,
                                &payload[closing_start..],
                                captured,
                                now,
                            )
                            .is_empty()
                    );
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn native_capture_fin_sequence_cannot_publish_post_close_bytes() {
        use std::io::Write as _;

        let tls = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let dns = reverse_test_flow(flow("203.0.113.53".parse().unwrap(), 53, 53000));
        let hello = build_tls_client_hello("native-fin.test");
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "native-fin.test",
            1,
            &[("native-fin.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let packet =
            |flow: FlowKey, sequence: u32, acknowledgement: u32, flags: u8, payload: &[u8]| {
                let mut bytes = build_test_tcp_packet_ipv4();
                let (IpAddr::V4(src), IpAddr::V4(dst)) = (flow.local_ip, flow.remote_ip) else {
                    panic!("this fixture uses IPv4")
                };
                bytes[26..30].copy_from_slice(&src.octets());
                bytes[30..34].copy_from_slice(&dst.octets());
                bytes[34..36].copy_from_slice(&flow.local_port.to_be_bytes());
                bytes[36..38].copy_from_slice(&flow.remote_port.to_be_bytes());
                bytes[38..42].copy_from_slice(&sequence.to_be_bytes());
                bytes[42..46].copy_from_slice(&acknowledgement.to_be_bytes());
                bytes[47] = flags;
                bytes.extend_from_slice(payload);
                let total = u16::try_from(bytes.len() - 14).unwrap();
                bytes[16..18].copy_from_slice(&total.to_be_bytes());
                bytes
            };
        for (name, flow, payload) in [("tls", tls, &hello), ("dns", dns, &response)] {
            for syn_sequence in [1000u32, u32::MAX - 10] {
                for complete in [false, true] {
                    let first = syn_sequence.wrapping_add(1);
                    let reverse = reverse_test_flow(flow);
                    let handshake = if name == "tls" {
                        [
                            packet(flow, syn_sequence, 0, 0x02, &[]),
                            packet(reverse, 5000, first, 0x12, &[]),
                        ]
                    } else {
                        [
                            packet(reverse, 5000, 0, 0x02, &[]),
                            packet(flow, syn_sequence, 5001, 0x12, &[]),
                        ]
                    };
                    let fin_offset = if complete { payload.len() } else { 20 };
                    let frames = [
                        handshake[0].clone(),
                        handshake[1].clone(),
                        packet(flow, first, 5001, 0x18, &payload[..10]),
                        packet(flow, first.wrapping_add(20), 5001, 0x18, &payload[20..]),
                        packet(
                            flow,
                            first.wrapping_add(10),
                            5001,
                            0x11,
                            &payload[10..fin_offset],
                        ),
                    ];
                    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                    let path = std::env::temp_dir().join(format!(
                        "rano-tcp-fin-{}-{name}-{syn_sequence}-{complete}-{}.pcap",
                        std::process::id(),
                        timestamp.as_nanos(),
                    ));
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .unwrap();
                    file.write_all(&0xa1b2c3d4u32.to_le_bytes()).unwrap();
                    file.write_all(&2u16.to_le_bytes()).unwrap();
                    file.write_all(&4u16.to_le_bytes()).unwrap();
                    for word in [0u32, 0, 65_535, 1] {
                        file.write_all(&word.to_le_bytes()).unwrap();
                    }
                    for (index, frame) in frames.iter().enumerate() {
                        for word in [
                            timestamp.as_secs() as u32,
                            index as u32,
                            frame.len() as u32,
                            frame.len() as u32,
                        ] {
                            file.write_all(&word.to_le_bytes()).unwrap();
                        }
                        file.write_all(frame).unwrap();
                    }
                    drop(file);
                    let mut capture = pcap::Capture::from_file(&path).unwrap();
                    let link = validate_datalink(capture.get_datalink()).unwrap();
                    capture
                        .filter(&link.filter(DEFAULT_SNI_PORTS), true)
                        .unwrap();
                    let (sender, receiver) = mpsc::sync_channel(8);
                    let stop = Arc::new(AtomicBool::new(false));
                    let counters = Arc::new(CaptureCounters {
                        offline: true,
                        ..CaptureCounters::default()
                    });
                    spawn_capture(
                        capture,
                        link,
                        DEFAULT_SNI_PORTS.to_vec(),
                        sender,
                        stop,
                        counters.clone(),
                    )
                    .join()
                    .unwrap();
                    let messages: Vec<_> = receiver.try_iter().collect();
                    let health = counters.snapshot();
                    assert_eq!(
                        messages.len(),
                        usize::from(complete),
                        "{name}, SYN={syn_sequence}, complete={complete}: {health:?}"
                    );
                    assert_eq!(health.state, "complete");
                    assert_eq!(health.packets, frames.len() as u64);
                    assert_eq!(health.rejected_frames, u64::from(!complete));
                    assert_eq!(health.mappings, u64::from(complete));
                    assert_eq!(health.delivered, u64::from(complete));
                    assert_eq!(health.mapping_lost, 0);
                    assert!(health.error.is_none());
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_fin_and_reset_discard_partial_state_without_stitching() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("close.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for reset in [false, true] {
            let mut capture = TcpTestCapture::new();
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            capture.feed(flow, (1001, 0, 0x18), &hello[..20], captured, now);
            let closing_flow = if reset { reverse_test_flow(flow) } else { flow };
            capture.feed(
                closing_flow,
                (1021, 0, if reset { 0x04 } else { 0x11 }),
                &[],
                captured,
                now,
            );
            assert!(!capture.streams.flows.contains_key(&flow));
            assert_eq!(capture.streams.allocated_bytes, 0);
            assert!(
                capture
                    .feed(flow, (1021, 0, 0x18), &hello[20..], captured, now)
                    .is_empty()
            );
        }
        let mut capture = TcpTestCapture::new();
        capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
        capture.feed(flow, (1001, 0, 0x18), &hello[..20], captured, now);
        let messages = capture.feed(flow, (1021, 0, 0x11), &hello[20..], captured, now);
        assert!(
            matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "close.test")
        );
        assert!(!capture.streams.flows.contains_key(&flow));
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_budgets_count_capacity_and_eviction_cannot_restart_fragments() {
        let first = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let second = FlowKey {
            local_port: 40002,
            ..first
        };
        let third = FlowKey {
            local_port: 40003,
            ..first
        };
        let hello = build_tls_client_hello("bounded.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.streams.max_bytes = 8;
        capture.feed(first, (1000, 0, 0x02), &[], captured, now);
        capture.feed(first, (1001, 0, 0x18), &hello[..3], captured, now);
        capture.feed(first, (1004, 0, 0x18), &hello[3..4], captured, now);
        assert_eq!(capture.streams.flows[&first].buffer.len(), 4);
        assert_eq!(capture.streams.flows[&first].buffer.capacity(), 5);
        capture.feed(second, (2000, 0, 0x02), &[], captured, now);
        capture.feed(second, (2001, 0, 0x18), &hello[..3], captured, now);
        assert_eq!(capture.streams.allocated_bytes, 8);
        assert!(
            capture
                .feed(first, (1005, 0, 0x18), &hello[4..6], captured, now)
                .is_empty()
        );
        assert!(capture.streams.flows[&first].state == TcpStreamState::Blocked);
        assert_eq!(capture.streams.allocated_bytes, 3);
        assert!(
            capture
                .feed(first, (9000, 0, 0x18), &hello, captured, now)
                .is_empty()
        );

        let mut capture = TcpTestCapture::new();
        capture.streams.max_flows = 2;
        for (index, flow) in [first, second, third].into_iter().enumerate() {
            let observed = now + Duration::from_millis(index as u64);
            capture.feed(flow, (1000, 0, 0x02), &hello[..10], captured, observed);
        }
        assert!(!capture.streams.flows.contains_key(&first));
        assert!(
            capture
                .feed(
                    first,
                    (1011, 0, 0x18),
                    &hello[10..],
                    captured,
                    now + Duration::from_millis(3)
                )
                .is_empty()
        );
        assert!(!capture.streams.flows.contains_key(&first));
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_processing_and_capture_clock_expiry_cannot_join_old_fragments() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("expiry.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        for (later_capture, later_processing) in [
            (
                captured + Duration::from_secs(2),
                now + Duration::from_secs(31),
            ),
            (captured + Duration::from_secs(40), now),
            (captured - Duration::from_secs(1), now),
        ] {
            let mut capture = TcpTestCapture::new();
            capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
            capture.feed(
                flow,
                (1001, 0, 0x18),
                &hello[..20],
                captured + Duration::from_secs(1),
                now,
            );
            assert!(
                capture
                    .feed(
                        flow,
                        (1021, 0, 0x18),
                        &hello[20..],
                        later_capture,
                        later_processing
                    )
                    .is_empty()
            );
            assert_eq!(capture.streams.allocated_bytes, 0);
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_requires_syn_for_fragments_but_keeps_complete_packet_fallback() {
        let flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let hello = build_tls_client_hello("untracked.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        assert!(
            capture
                .feed(flow, (1001, 0, 0x18), &hello[..20], captured, now)
                .is_empty()
        );
        assert!(
            capture
                .feed(flow, (1021, 0, 0x18), &hello[20..], captured, now)
                .is_empty()
        );
        assert!(capture.streams.flows.is_empty());
        let messages = capture.feed(flow, (9000, 0, 0x18), &hello, captured, now);
        assert!(
            matches!(messages.as_slice(), [PcapMsg::SniMapping { hostname, .. }] if hostname == "untracked.test")
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_retirement_cannot_restore_complete_packet_fallback() {
        let tls_flow = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let dns_flow = reverse_test_flow(flow("203.0.113.53".parse().unwrap(), 53, 53000));
        let dns = frame_tcp_dns(&[&dns_response_with_records(
            "retired.test",
            1,
            &[("retired.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        for (flow, frame) in [
            (tls_flow, build_tls_client_hello("retired.test")),
            (dns_flow, dns),
        ] {
            for state in ["partial", "pending", "blocked", "complete"] {
                for retirement in ["eviction", "idle", "fin", "reset", "synack", "peer_syn"] {
                    let mut capture = TcpTestCapture::new();
                    capture.streams.max_flows = 1;
                    capture.feed(flow, (1000, 0, 0x02), &[], captured, now);
                    let initial = if state == "complete" {
                        &frame[..]
                    } else if state == "pending" {
                        &frame[20..]
                    } else {
                        &frame[..20]
                    };
                    let initial_sequence = if state == "pending" { 1021 } else { 1001 };
                    assert_eq!(
                        capture
                            .feed(flow, (initial_sequence, 0, 0x18), initial, captured, now)
                            .len(),
                        usize::from(state == "complete"),
                    );
                    if state == "blocked" {
                        let mut conflicting = frame[..20].to_vec();
                        conflicting[0] ^= 1;
                        assert!(
                            capture
                                .feed(flow, (1001, 0, 0x18), &conflicting, captured, now)
                                .is_empty()
                        );
                    }
                    let later_capture = captured + Duration::from_secs(31);
                    let later_processing = if retirement == "idle" {
                        now + Duration::from_secs(31)
                    } else {
                        now + Duration::from_millis(1)
                    };
                    match retirement {
                        "eviction" => {
                            let other = FlowKey {
                                local_port: 41000,
                                ..tls_flow
                            };
                            capture.feed(other, (2000, 0, 0x02), &[], captured, later_processing);
                        }
                        "idle" => capture.streams.expire(later_processing, &capture.counters),
                        "fin" => {
                            capture.feed(
                                flow,
                                (initial_sequence + initial.len() as u32, 0, 0x11),
                                &[],
                                captured,
                                now,
                            );
                        }
                        "reset" => {
                            capture.feed(
                                reverse_test_flow(flow),
                                (5000, 0, 0x04),
                                &[],
                                captured,
                                now,
                            );
                        }
                        "synack" => {
                            capture.feed(
                                reverse_test_flow(flow),
                                (5000, 9001, 0x12),
                                &[],
                                captured,
                                now,
                            );
                        }
                        "peer_syn" => {
                            capture.feed(
                                reverse_test_flow(flow),
                                (5000, 0, 0x02),
                                &[],
                                captured,
                                now,
                            );
                        }
                        _ => unreachable!(),
                    }
                    assert!(
                        !capture.streams.flows.contains_key(&flow),
                        "{state}/{retirement}"
                    );
                    let before = capture.counters.rejected_frames.load(Ordering::Relaxed);
                    assert!(
                        capture
                            .feed(flow, (9000, 0, 0x10), &[], later_capture, later_processing)
                            .is_empty()
                    );
                    assert_eq!(
                        capture.counters.rejected_frames.load(Ordering::Relaxed),
                        before
                    );
                    assert!(
                        capture
                            .feed(
                                flow,
                                (9000, 0, 0x18),
                                &frame,
                                later_capture,
                                later_processing
                            )
                            .is_empty(),
                        "{state}/{retirement}"
                    );
                    assert_eq!(
                        capture.counters.rejected_frames.load(Ordering::Relaxed),
                        before + 1
                    );
                    assert_eq!(
                        capture.counters.mappings.load(Ordering::Relaxed),
                        u64::from(state == "complete")
                    );
                    capture.feed(flow, (10000, 0, 0x02), &[], later_capture, later_processing);
                    assert_eq!(
                        capture
                            .feed(
                                flow,
                                (10001, 0, 0x18),
                                &frame,
                                later_capture,
                                later_processing
                            )
                            .len(),
                        1,
                        "fresh SYN after {state}/{retirement}"
                    );
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_history_overflow_is_bounded_and_fresh_syn_still_recovers() {
        let first = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let unseen = FlowKey {
            local_port: 40002,
            ..first
        };
        let hello = build_tls_client_hello("history.test");
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        capture.streams.max_history = 2;
        capture.streams.max_flows = 2;
        capture.feed(first, (1000, 0, 0x02), &[], captured, now);
        assert_eq!(capture.streams.known_flows.len(), 2);
        capture.feed(first, (1000, 0, 0x02), &[], captured, now);
        assert!(
            capture.streams.history_complete,
            "a repeated SYN does not consume history"
        );
        assert_eq!(
            capture
                .feed(unseen, (9000, 0, 0x18), &hello, captured, now)
                .len(),
            1
        );
        for local_port in 41000..41100 {
            let next = FlowKey {
                local_port,
                ..first
            };
            capture.feed(next, (2000, 0, 0x02), &[], captured, now);
            assert!(capture.streams.flows.len() <= 2);
            assert_eq!(capture.streams.known_flows.len(), 2);
        }
        assert!(!capture.streams.history_complete);
        assert_eq!(capture.streams.allocated_bytes, 0);
        assert_eq!(capture.counters.rejected_frames.load(Ordering::Relaxed), 0);
        let later = now + Duration::from_secs(60);
        capture.streams.expire(later, &capture.counters);
        assert!(
            !capture.streams.history_complete,
            "expiry cannot restore lost history"
        );
        for flow in [first, unseen] {
            assert!(
                capture
                    .feed(flow, (9000, 0, 0x18), &hello, captured, later)
                    .is_empty()
            );
            capture.feed(flow, (10000, 0, 0x02), &[], captured, later);
            assert_eq!(
                capture
                    .feed(flow, (10001, 0, 0x18), &hello, captured, later)
                    .len(),
                1
            );
        }
        assert_eq!(capture.streams.known_flows.len(), 2);
        assert_eq!(capture.counters.rejected_frames.load(Ordering::Relaxed), 2);
        let dns = dns_response_with_records(
            "udp-history.test",
            1,
            &[("udp-history.test", 1, 120, vec![203, 0, 113, 1])],
        );
        capture.streams.handle_packet(
            TransportPacket {
                src_ip: first.remote_ip,
                dst_ip: first.local_ip,
                src_port: DNS_PORT,
                dst_port: 53000,
                proto: TransportProto::Udp,
                tcp_sequence: 0,
                tcp_acknowledgement: 0,
                tcp_flags: 0,
                tcp_timestamp: None,
                payload: &dns,
            },
            captured,
            later,
            &capture.sender,
            &capture.stop,
            &capture.counters,
        );
        let messages: Vec<_> = capture.receiver.try_iter().collect();
        assert!(
            matches!(messages.as_slice(), [PcapMsg::DnsMapping { hostname, .. }] if hostname == "udp-history.test")
        );
        assert_eq!(capture.counters.rejected_frames.load(Ordering::Relaxed), 2);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_unseen_terminal_packets_preserve_half_close_semantics() {
        let server = reverse_test_flow(flow("203.0.113.53".parse().unwrap(), 53, 53000));
        let client = reverse_test_flow(server);
        let dns = frame_tcp_dns(&[&dns_response_with_records(
            "terminal.test",
            1,
            &[("terminal.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        assert_eq!(
            capture
                .feed(server, (1000, 0, 0x11), &dns, captured, now)
                .len(),
            1
        );
        assert!(
            capture
                .feed(server, (2000, 0, 0x18), &dns, captured, now)
                .is_empty()
        );
        assert!(!capture.streams.known_flows.contains(&client));

        // A client may finish its request direction before the resolver replies.
        let mut capture = TcpTestCapture::new();
        let question_end = 2 + 12 + dns_wire_name("terminal.test").len() + 4;
        let mut query = dns[..question_end].to_vec();
        query[..2].copy_from_slice(&((question_end - 2) as u16).to_be_bytes());
        query[4..6].copy_from_slice(&0x0100u16.to_be_bytes());
        query[8..10].copy_from_slice(&0u16.to_be_bytes());
        assert!(
            capture
                .feed(client, (1000, 0, 0x11), &query, captured, now)
                .is_empty()
        );
        assert!(capture.streams.known_flows.contains(&client));
        assert!(!capture.streams.known_flows.contains(&server));
        let messages = capture.feed(server, (2000, 0, 0x18), &dns, captured, now);
        assert!(
            matches!(messages.as_slice(), [PcapMsg::DnsMapping { hostname, .. }] if hostname == "terminal.test")
        );

        let mut capture = TcpTestCapture::new();
        capture.feed(server, (1000, 0, 0x04), &[], captured, now);
        for flow in [server, client] {
            assert!(
                capture
                    .feed(flow, (2000, 0, 0x18), &dns, captured, now)
                    .is_empty()
            );
        }
        assert_eq!(capture.counters.rejected_frames.load(Ordering::Relaxed), 2);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_one_byte_segments_have_bounded_growth_and_protocol_frame_capacity() {
        let captured = SystemTime::now();
        let mut stream = TcpStream::new(
            TcpStreamKind::Dns,
            1000,
            None,
            0,
            None,
            captured,
            Instant::now(),
        );
        let mut frame = vec![0xff, 0xff];
        frame.extend(vec![0; 65_535]);
        let mut growths = 0;
        let mut frames = Vec::new();
        for (offset, byte) in frame.iter().enumerate() {
            let old_capacity = stream.buffer.capacity();
            assert!(stream.accept(
                1001 + offset as u32,
                std::slice::from_ref(byte),
                captured,
                65_537,
                |frame, timestamp| frames.push((frame.len(), timestamp)),
            ));
            growths += usize::from(old_capacity != stream.buffer.capacity());
            assert!(stream.buffer.capacity() <= 65_537);
        }
        assert_eq!(frames, [(65_537, captured)]);
        assert!(
            growths <= 18,
            "one-byte segments must not cause linear reallocations"
        );
        assert!(stream.buffer.is_empty());
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn tcp_reassembly_finish_counts_only_unfinished_protocol_bytes_once() {
        let tls = flow("203.0.113.1".parse().unwrap(), 443, 40001);
        let dns = reverse_test_flow(flow("203.0.113.53".parse().unwrap(), 53, 53000));
        let hello = build_tls_client_hello("finish.test");
        let response = frame_tcp_dns(&[&dns_response_with_records(
            "finish.test",
            1,
            &[("finish.test", 1, 120, vec![203, 0, 113, 1])],
        )]);
        let captured = SystemTime::now();
        let now = Instant::now();
        let mut capture = TcpTestCapture::new();
        for (flow, complete, frame) in [
            (
                tls,
                FlowKey {
                    local_port: 40002,
                    ..tls
                },
                hello.clone(),
            ),
            (
                dns,
                FlowKey {
                    remote_port: 53001,
                    ..dns
                },
                response,
            ),
        ] {
            capture.feed(flow, (1000, 0, 0x02), &frame[..7], captured, now);
            assert_eq!(
                capture
                    .feed(complete, (2000, 0, 0x02), &frame, captured, now)
                    .len(),
                1
            );
        }
        let idle = FlowKey {
            local_port: 40003,
            ..tls
        };
        capture.feed(idle, (3000, 0, 0x02), &[], captured, now);
        let blocked = FlowKey {
            local_port: 40004,
            ..tls
        };
        capture.feed(blocked, (4000, 0, 0x02), &hello[..7], captured, now);
        let mut conflicting = hello[..7].to_vec();
        conflicting[0] ^= 1;
        capture.feed(blocked, (4001, 0, 0x18), &conflicting, captured, now);
        assert_eq!(capture.counters.snapshot().rejected_frames, 1);
        assert!(capture.streams.allocated_bytes > 0);
        let remembered = capture.streams.known_flows.len();

        capture.streams.finish(&capture.counters);
        assert!(capture.streams.flows.is_empty());
        assert_eq!(capture.streams.allocated_bytes, 0);
        assert_eq!(capture.streams.known_flows.len(), remembered);
        let health = capture.counters.snapshot();
        assert_eq!(health.rejected_frames, 3);
        assert_eq!(
            (health.mappings, health.delivered, health.mapping_lost),
            (2, 2, 0)
        );
        capture.streams.finish(&capture.counters);
        assert_eq!(capture.counters.snapshot().rejected_frames, 3);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn native_capture_finalizes_partial_streams_on_eof_error_and_stop() {
        use std::io::Write as _;

        let mut partial = build_test_tcp_packet_ipv4();
        partial[38..42].copy_from_slice(&1000u32.to_be_bytes());
        partial.extend_from_slice(&build_tls_client_hello("unfinished.test")[..20]);
        let ip_len = u16::try_from(partial.len() - 14).unwrap();
        partial[16..18].copy_from_slice(&ip_len.to_be_bytes());
        for terminal in ["eof", "error", "stop"] {
            let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let path = std::env::temp_dir().join(format!(
                "rano-tcp-finish-{}-{terminal}-{}.pcap",
                std::process::id(),
                timestamp.as_nanos(),
            ));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            file.write_all(&0xa1b2c3d4u32.to_le_bytes()).unwrap();
            file.write_all(&2u16.to_le_bytes()).unwrap();
            file.write_all(&4u16.to_le_bytes()).unwrap();
            for word in [0u32, 0, 65_535, 1] {
                file.write_all(&word.to_le_bytes()).unwrap();
            }
            let mut frames = vec![partial.clone()];
            if terminal == "stop" {
                // The second complete DNS packet blocks on a full channel,
                // after the earlier partial TLS stream was retained. This
                // gives cancellation a deterministic boundary before EOF.
                frames.extend([
                    build_test_stacked_vlan_packet(&[]),
                    build_test_stacked_vlan_packet(&[]),
                ]);
            }
            for frame in &frames {
                for word in [
                    timestamp.as_secs() as u32,
                    timestamp.subsec_micros(),
                    frame.len() as u32,
                    frame.len() as u32,
                ] {
                    file.write_all(&word.to_le_bytes()).unwrap();
                }
                file.write_all(frame).unwrap();
            }
            if terminal == "error" {
                // A truncated next packet header is a libpcap read error,
                // distinct from ordinary EOF after the valid partial stream.
                file.write_all(&[1, 2, 3, 4]).unwrap();
            }
            drop(file);
            let mut capture = pcap::Capture::from_file(&path).unwrap();
            let link = validate_datalink(capture.get_datalink()).unwrap();
            capture
                .filter(&link.filter(DEFAULT_SNI_PORTS), true)
                .unwrap();
            let (sender, receiver) = mpsc::sync_channel(1);
            let stop = Arc::new(AtomicBool::new(false));
            let counters = Arc::new(CaptureCounters {
                offline: true,
                ..CaptureCounters::default()
            });
            let worker = spawn_capture(
                capture,
                link,
                DEFAULT_SNI_PORTS.to_vec(),
                sender,
                stop.clone(),
                counters.clone(),
            );
            let mut reached_backpressure = false;
            if terminal == "stop" {
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline {
                    if counters.mappings.load(Ordering::Acquire) == 2 {
                        reached_backpressure = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                stop.store(true, Ordering::Release);
            }
            worker.join().unwrap();
            let health = counters.snapshot();
            assert_eq!(health.rejected_frames, 1, "{terminal}: {health:?}");
            assert_eq!(health.packets, frames.len() as u64, "{health:?}");
            match terminal {
                "eof" => {
                    assert_eq!(health.state, "complete");
                    assert!(!health.unhealthy());
                }
                "error" => {
                    assert_eq!(health.state, "failed");
                    assert!(
                        health
                            .error
                            .as_deref()
                            .unwrap()
                            .contains("pcap read failed")
                    );
                }
                "stop" => {
                    assert!(
                        reached_backpressure,
                        "capture never reached the cancellation boundary"
                    );
                    assert_eq!(health.state, "stopped");
                    assert_eq!(
                        (health.mappings, health.delivered, health.mapping_lost),
                        (2, 1, 1)
                    );
                }
                _ => unreachable!(),
            }
            let messages: Vec<_> = receiver.try_iter().collect();
            assert_eq!(messages.len(), usize::from(terminal == "stop"));
            assert!(
                messages
                    .iter()
                    .all(|message| matches!(message, PcapMsg::DnsMapping { .. }))
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn integration_sni_to_cache() {
        let mut cache = DomainCache::with_max_entries(DEFAULT_CACHE_MAX_ENTRIES);

        // Simulate SNI message
        let msg = PcapMsg::SniMapping {
            flow: flow(IpAddr::V4(Ipv4Addr::new(104, 18, 32, 7)), 443, 12345),
            hostname: "api.anthropic.com".to_string(),
            captured_at: SystemTime::now(),
            offline: false,
        };
        cache.apply_msg(msg);

        // Exact IP+port lookup should resolve
        let evidence = cache.lookup(
            flow(IpAddr::V4(Ipv4Addr::new(104, 18, 32, 7)), 443, 12345),
            1,
            UNIX_EPOCH,
        );
        assert_eq!(evidence.hostname.as_deref(), Some("api.anthropic.com"));
        assert_eq!(evidence.source, Some(DomainSource::Sni));
    }

    // ============================================================
    // Helper functions for building test packets
    // ============================================================

    #[cfg(feature = "pcap")]
    fn build_tls_client_hello(hostname: &str) -> Vec<u8> {
        let hostname_bytes = hostname.as_bytes();
        let sni_ext_len = 5 + hostname_bytes.len(); // type(1) + length(2) + hostname
        let extensions_len = 4 + sni_ext_len; // ext_type(2) + ext_len(2) + sni_ext

        let mut packet = Vec::new();
        // TLS record header
        packet.push(0x16); // Handshake
        packet.extend_from_slice(&[0x03, 0x01]); // TLS 1.0
        let record_len = 4 + 2 + 32 + 1 + 4 + 2 + 2 + extensions_len;
        packet.extend_from_slice(&(record_len as u16).to_be_bytes());

        // Handshake header
        packet.push(0x01); // ClientHello
        let hs_len = record_len - 4;
        packet.push(0);
        packet.extend_from_slice(&(hs_len as u16).to_be_bytes());

        // Version
        packet.extend_from_slice(&[0x03, 0x03]); // TLS 1.2

        // Random (32 bytes)
        packet.extend_from_slice(&[0; 32]);

        // Session ID (0 length)
        packet.push(0);

        // Cipher suites (2 bytes for length, then empty)
        packet.extend_from_slice(&[0x00, 0x02, 0x00, 0x00]);

        // Compression methods (1 byte for length, then null)
        packet.extend_from_slice(&[0x01, 0x00]);

        // Extensions length
        packet.extend_from_slice(&(extensions_len as u16).to_be_bytes());

        // SNI extension (type 0x0000)
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        // SNI list length
        packet.extend_from_slice(&((sni_ext_len - 2) as u16).to_be_bytes());
        // SNI entry: type=0 (hostname), length, hostname
        packet.push(0x00);
        packet.extend_from_slice(&(hostname_bytes.len() as u16).to_be_bytes());
        packet.extend_from_slice(hostname_bytes);

        packet
    }

    #[cfg(feature = "pcap")]
    fn build_tls_client_hello_no_sni() -> Vec<u8> {
        // Minimal ClientHello without SNI extension
        let mut packet = Vec::new();
        // TLS record header
        packet.push(0x16); // Handshake
        packet.extend_from_slice(&[0x03, 0x01]); // TLS 1.0
        let record_len = 4 + 2 + 32 + 1 + 4 + 2 + 2;
        packet.extend_from_slice(&(record_len as u16).to_be_bytes());

        // Handshake header
        packet.push(0x01); // ClientHello
        let hs_len = record_len - 4;
        packet.push(0);
        packet.extend_from_slice(&(hs_len as u16).to_be_bytes());

        // Version
        packet.extend_from_slice(&[0x03, 0x03]);

        // Random (32 bytes)
        packet.extend_from_slice(&[0; 32]);

        // Session ID (0 length)
        packet.push(0);

        // Cipher suites
        packet.extend_from_slice(&[0x00, 0x02, 0x00, 0x00]);

        // Compression methods
        packet.extend_from_slice(&[0x01, 0x00]);

        // Extensions length = 0
        packet.extend_from_slice(&[0x00, 0x00]);

        packet
    }

    #[cfg(feature = "pcap")]
    fn build_test_udp_packet_ipv4() -> Vec<u8> {
        let mut packet = Vec::new();
        // Ethernet header (14 bytes)
        packet.extend_from_slice(&[0; 12]); // MAC addresses
        packet.extend_from_slice(&[0x08, 0x00]); // IPv4 ethertype

        // IPv4 header (20 bytes minimum)
        packet.push(0x45); // Version + IHL
        packet.push(0x00); // DSCP/ECN
        packet.extend_from_slice(&[0x00, 0x24]); // Total length: 20 IPv4 + 8 UDP + 8 payload
        packet.extend_from_slice(&[0x00, 0x00]); // ID
        packet.extend_from_slice(&[0x00, 0x00]); // Flags/Fragment
        packet.push(64); // TTL
        packet.push(17); // Protocol = UDP
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum
        packet.extend_from_slice(&[192, 168, 1, 100]); // Src IP
        packet.extend_from_slice(&[8, 8, 8, 8]); // Dst IP

        // UDP header (8 bytes)
        packet.extend_from_slice(&(12345u16).to_be_bytes()); // Src port
        packet.extend_from_slice(&(53u16).to_be_bytes()); // Dst port
        packet.extend_from_slice(&[0x00, 0x10]); // Length
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum

        // UDP payload
        packet.extend_from_slice(&[0; 8]);

        packet
    }

    #[cfg(feature = "pcap")]
    fn build_test_tcp_packet_ipv4() -> Vec<u8> {
        let mut packet = Vec::new();
        // Ethernet header
        packet.extend_from_slice(&[0; 12]);
        packet.extend_from_slice(&[0x08, 0x00]); // IPv4

        // IPv4 header
        packet.push(0x45); // Version + IHL (20 bytes)
        packet.push(0x00);
        packet.extend_from_slice(&[0x00, 0x28]); // Total length: 20 IPv4 + 20 TCP
        packet.extend_from_slice(&[0x00, 0x00]); // ID
        packet.extend_from_slice(&[0x00, 0x00]); // Flags/Fragment
        packet.push(64); // TTL
        packet.push(6); // Protocol = TCP
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum
        packet.extend_from_slice(&[192, 168, 1, 100]); // Src IP
        packet.extend_from_slice(&[104, 18, 32, 7]); // Dst IP

        // TCP header (20 bytes minimum)
        packet.extend_from_slice(&(54321u16).to_be_bytes()); // Src port
        packet.extend_from_slice(&(443u16).to_be_bytes()); // Dst port
        packet.extend_from_slice(&[0; 4]); // Seq
        packet.extend_from_slice(&[0; 4]); // Ack
        packet.push(0x50); // Data offset (5 * 4 = 20 bytes)
        packet.push(0x02); // Flags (SYN)
        packet.extend_from_slice(&[0xff, 0xff]); // Window
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum
        packet.extend_from_slice(&[0x00, 0x00]); // Urgent pointer

        packet
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn transport_parse_ipv6_with_extension_headers() {
        // Construct IPv6 packet with Hop-by-Hop options -> UDP
        let mut packet = Vec::new();
        // Ethernet header
        packet.extend_from_slice(&[0; 12]);
        packet.extend_from_slice(&[0x86, 0xDD]); // IPv6

        // IPv6 header
        packet.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // Version, Class, Flow
        packet.extend_from_slice(&[0x00, 0x10]); // Payload length (16 bytes: 8 ext + 8 UDP)
        packet.push(0); // Next Header: Hop-by-Hop (0)
        packet.push(64); // Hop Limit
        packet.extend_from_slice(&[0; 16]); // Src IP
        packet.extend_from_slice(&[0; 16]); // Dst IP

        // Hop-by-Hop Options Header
        packet.push(17); // Next Header: UDP (17)
        packet.push(0); // Hdr Ext Len: (0 + 1) * 8 = 8 bytes
        packet.extend_from_slice(&[0; 6]); // Padding

        // UDP Header
        packet.extend_from_slice(&(1234u16).to_be_bytes()); // Src Port
        packet.extend_from_slice(&(53u16).to_be_bytes()); // Dst Port
        packet.extend_from_slice(&[0x00, 0x08]); // Length
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum

        let result = parse_transport_packet(&packet);
        assert!(result.is_some(), "Should parse IPv6 with extension header");
        let tp = result.unwrap();
        assert!(matches!(tp.proto, TransportProto::Udp));
        assert_eq!(tp.dst_port, 53);
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn capture_filter_admits_supported_ipv6_extension_chains_at_each_vlan_depth() {
        let capture = pcap::Capture::dead(pcap::Linktype::ETHERNET).unwrap();
        let filter = capture
            .compile(&CaptureLinkType::Ethernet.filter(DEFAULT_SNI_PORTS), true)
            .unwrap();
        for headers in [
            vec![],
            vec![0],
            vec![43],
            vec![44],
            vec![51],
            vec![60],
            vec![0, 43, 60],
            vec![0, 44],
            vec![0, 51, 60],
        ] {
            for (proto, transport) in [
                (17, build_test_udp_packet_ipv4()[34..].to_vec()),
                (6, build_test_tcp_packet_ipv4()[34..].to_vec()),
            ] {
                let packet = build_ipv6_transport_packet(&headers, proto, &transport);
                for tags in [vec![], vec![0x8100u16], vec![0x88a8, 0x8100]] {
                    let mut tagged = packet[..12].to_vec();
                    for tag in &tags {
                        tagged.extend_from_slice(&tag.to_be_bytes());
                        tagged.extend_from_slice(&100u16.to_be_bytes());
                    }
                    tagged.extend_from_slice(&packet[12..]);
                    assert!(
                        filter.filter(&tagged),
                        "libpcap filtered supported IPv6 headers {headers:?}, protocol {proto}, tags {tags:?} before parsing"
                    );
                    let parsed = parse_transport_packet(&tagged).unwrap();
                    assert_eq!(parsed.dst_port, if proto == 6 { 443 } else { 53 });
                }
            }
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn ipv6_filter_admission_does_not_turn_other_ports_or_fragments_into_evidence() {
        let capture = pcap::Capture::dead(pcap::Linktype::ETHERNET).unwrap();
        let filter = capture
            .compile(&CaptureLinkType::Ethernet.filter(DEFAULT_SNI_PORTS), true)
            .unwrap();
        let dns = build_test_stacked_vlan_packet(&[]);
        let mut other_port = dns[34..].to_vec();
        other_port[..2].copy_from_slice(&40000u16.to_be_bytes());
        other_port[2..4].copy_from_slice(&40001u16.to_be_bytes());
        assert!(!filter.filter(&build_ipv6_transport_packet(&[], 17, &other_port)));

        // Variable extension offsets require a wider BPF admission path, but
        // transport selection still happens before any hostname is extracted.
        let extended = build_ipv6_transport_packet(&[0, 60], 17, &other_port);
        assert!(filter.filter(&extended));
        let (sender, receiver) = mpsc::sync_channel(1);
        let counters = CaptureCounters::default();
        handle_transport_packet(
            parse_transport_packet(&extended).unwrap(),
            DEFAULT_SNI_PORTS,
            SystemTime::now(),
            &sender,
            &AtomicBool::new(false),
            &counters,
        );
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
        assert_eq!(counters.snapshot().mappings, 0);

        let mut fragmented = build_ipv6_transport_packet(&[44], 17, &dns[34..]);
        for field in [1u16, 8, 9] {
            fragmented[56..58].copy_from_slice(&field.to_be_bytes());
            assert!(filter.filter(&fragmented));
            assert!(parse_transport_packet(&fragmented).is_none());
        }
        let excessive = build_ipv6_transport_packet(&[60; 11], 17, &dns[34..]);
        assert!(filter.filter(&excessive));
        assert!(parse_transport_packet(&excessive).is_none());
        let unsupported = build_ipv6_transport_packet(&[], 50, &other_port);
        assert!(!filter.filter(&unsupported));
        assert!(parse_transport_packet(&unsupported).is_none());
    }

    #[cfg(feature = "pcap")]
    fn build_ipv6_transport_packet(headers: &[u8], proto: u8, transport: &[u8]) -> Vec<u8> {
        let mut payload = transport.to_vec();
        let mut next_header = proto;
        for header in headers.iter().rev() {
            let mut extension = vec![next_header, if *header == 51 { 4 } else { 0 }];
            extension.resize(if *header == 51 { 24 } else { 8 }, 0);
            extension.extend_from_slice(&payload);
            payload = extension;
            next_header = *header;
        }
        let mut packet = vec![0; 14 + 40];
        packet[12..14].copy_from_slice(&[0x86, 0xdd]);
        packet[14] = 0x60;
        packet[18..20].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[20] = next_header;
        packet[21] = 64;
        packet[22..38].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet[38..54].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet.extend_from_slice(&payload);
        packet
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn ipv6_authentication_headers_require_fixed_fields_and_eight_byte_alignment() {
        let transport = build_test_udp_packet_ipv4()[34..].to_vec();
        let valid = build_ipv6_transport_packet(&[51], 17, &transport);
        assert_eq!(parse_transport_packet(&valid).unwrap().dst_port, 53);
        let capture = pcap::Capture::dead(pcap::Linktype::ETHERNET).unwrap();
        let filter = capture
            .compile(&CaptureLinkType::Ethernet.filter(DEFAULT_SNI_PORTS), true)
            .unwrap();
        for size in [8usize, 12, 20] {
            let mut packet = valid[..54].to_vec();
            let mut header = vec![17, (size / 4 - 2) as u8];
            header.resize(size, 0);
            packet.extend_from_slice(&header);
            packet.extend_from_slice(&transport);
            packet[18..20].copy_from_slice(&((size + transport.len()) as u16).to_be_bytes());
            assert!(filter.filter(&packet));
            assert!(
                parse_transport_packet(&packet).is_none(),
                "accepted invalid IPv6 AH length {size}"
            );
        }
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn ipv6_atomic_fragments_parse_but_partial_fragments_cannot_supply_payload() {
        let mut packet = vec![0; 14 + 40 + 8 + 8];
        packet[12..14].copy_from_slice(&[0x86, 0xdd]);
        packet[14] = 0x60;
        packet[18..20].copy_from_slice(&16u16.to_be_bytes());
        packet[20] = 44; // Fragment extension, followed by a complete UDP header.
        packet[21] = 64;
        packet[54] = 17;
        packet[62..64].copy_from_slice(&1234u16.to_be_bytes());
        packet[64..66].copy_from_slice(&53u16.to_be_bytes());
        packet[66..68].copy_from_slice(&8u16.to_be_bytes());
        let parsed = parse_transport_packet(&packet).expect("complete atomic fragment");
        assert_eq!(parsed.dst_port, 53);
        assert!(parsed.payload.is_empty());
        for fragment_field in [1u16, 8, 9, 0xfff8] {
            let mut partial = packet.clone();
            partial[56..58].copy_from_slice(&fragment_field.to_be_bytes());
            assert!(
                parse_transport_packet(&partial).is_none(),
                "accepted partial IPv6 fragment field {fragment_field}"
            );
        }
        packet.truncate(61);
        assert!(parse_transport_packet(&packet).is_none());
    }

    #[cfg(feature = "pcap")]
    /// Build an Ethernet frame with the given stack of VLAN tag ethertypes
    /// (outermost first), carrying IPv4/UDP src 53 with a minimal DNS response.
    fn build_test_stacked_vlan_packet(tag_ethertypes: &[u16]) -> Vec<u8> {
        let dns_payload: &[u8] = &[
            0x12, 0x34, // ID
            0x81, 0x80, // Flags: response, recursion available
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            // Question: example.com
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
            0x01, // QTYPE = A
            0x00, 0x01, // QCLASS = IN
            // Answer: example.com -> 93.184.216.34
            0xc0, 0x0c, // Name pointer to offset 12
            0x00, 0x01, // TYPE = A
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x0e, 0x10, // TTL = 3600
            0x00, 0x04, // RDLENGTH = 4
            93, 184, 216, 34, // RDATA
        ];

        let mut packet = Vec::new();
        packet.extend_from_slice(&[0; 12]); // MAC addresses
        for (i, ethertype) in tag_ethertypes.iter().enumerate() {
            packet.extend_from_slice(&ethertype.to_be_bytes());
            // TCI: VLAN ID 100 + i so stacked tags stay distinguishable
            packet.extend_from_slice(&(100u16 + i as u16).to_be_bytes());
        }
        packet.extend_from_slice(&[0x08, 0x00]); // IPv4 ethertype

        // IPv4 header (20 bytes) with correct total length
        let udp_len = 8 + dns_payload.len();
        let ip_total_len = 20 + udp_len;
        packet.push(0x45);
        packet.push(0x00);
        packet.extend_from_slice(&(ip_total_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x00]); // ID
        packet.extend_from_slice(&[0x00, 0x00]); // flags/frag
        packet.push(64);
        packet.push(17); // UDP
        packet.extend_from_slice(&[0x00, 0x00]); // checksum
        packet.extend_from_slice(&[10, 0, 0, 1]);
        packet.extend_from_slice(&[10, 0, 0, 2]);

        // DNS response from the resolver to the client
        packet.extend_from_slice(&(53u16).to_be_bytes());
        packet.extend_from_slice(&(1234u16).to_be_bytes());
        packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x00]); // checksum

        packet.extend_from_slice(dns_payload);
        packet
    }
    #[cfg(feature = "pcap")]
    fn build_test_vlan_packet() -> Vec<u8> {
        let mut packet = Vec::new();
        // Ethernet header with VLAN tag
        packet.extend_from_slice(&[0; 12]); // MAC addresses
        packet.extend_from_slice(&[0x81, 0x00]); // 802.1Q ethertype
        packet.extend_from_slice(&[0x00, 0x64]); // VLAN ID = 100
        packet.extend_from_slice(&[0x08, 0x00]); // IPv4 ethertype

        // IPv4 header
        packet.push(0x45);
        packet.push(0x00);
        packet.extend_from_slice(&[0x00, 0x1c]); // 20 IPv4 + 8 UDP
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.push(64);
        packet.push(17); // UDP
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(&[10, 0, 0, 1]);
        packet.extend_from_slice(&[10, 0, 0, 2]);

        // UDP header
        packet.extend_from_slice(&(1234u16).to_be_bytes());
        packet.extend_from_slice(&(5678u16).to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x08]); // UDP header only
        packet.extend_from_slice(&[0x00, 0x00]);

        packet
    }
}
